use crate::guardrails::{EnforcementGuardrails, GuardrailDecision};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamValue,
    RemediationKind, ResolvedCheck, compute_device_state,
};

/// Boxed async future returned by [`CheckProvider`] methods.
pub type CheckFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome of previewing a remediation action (`dry-run`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewAction {
    /// Human-readable description of what remediation would change.
    pub summary: String,
    /// Specific files, units, or settings that would be modified.
    pub planned_changes: Vec<String>,
}

/// Abstract command runner injected into [`CheckContext`] so unit tests can use fakes.
pub trait CheckCommandRunner: Send + Sync {
    /// Executes `program` with `args` and returns `(exit_code, stdout, stderr)`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic string if spawning or reading the child process fails.
    fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String>;
}

/// Default production command runner invoking `std::process::Command`.
#[derive(Debug, Default)]
pub struct SystemCommandRunner;

impl CheckCommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|err| format!("failed to execute {program}: {err}"))?;
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Ok((code, stdout, stderr))
    }
}

/// Injected execution context for [`CheckProvider`] probes and remediations.
pub struct CheckContext {
    /// Device facts collected by the agent.
    pub facts: BTreeMap<String, String>,
    /// Filesystem root prefix (`/` in production, temp dir in tests).
    pub fs_root: PathBuf,
    /// Injectable clock closure.
    pub now_fn: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    /// Injectable command runner.
    pub cmd: Arc<dyn CheckCommandRunner>,
}

impl CheckContext {
    /// Creates a production [`CheckContext`] rooted at `/`.
    #[must_use]
    pub fn system(facts: BTreeMap<String, String>) -> Self {
        Self {
            facts,
            fs_root: PathBuf::from("/"),
            now_fn: Arc::new(Utc::now),
            cmd: Arc::new(SystemCommandRunner),
        }
    }

    /// Resolves a host-absolute path under [`Self::fs_root`].
    #[must_use]
    pub fn resolve_path(&self, abs_path: &str) -> PathBuf {
        let trimmed = abs_path.trim_start_matches('/');
        if trimmed.is_empty() {
            self.fs_root.clone()
        } else {
            self.fs_root.join(trimmed)
        }
    }

    /// Returns the current timestamp from the injected clock.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.now_fn)()
    }

    /// Returns [`Self::fs_root`] as a [`Path`] reference.
    #[must_use]
    pub fn fs_root(&self) -> &Path {
        &self.fs_root
    }
}

/// Trait implemented by every RFC-0002 security feature provider in `mdm-serviced`.
pub trait CheckProvider: Send + Sync {
    /// Returns all check definitions exposed by this provider.
    fn definitions(&self) -> Vec<CheckDefinition>;

    /// Evaluates a single check read-only. Never mutates system state.
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>>;

    /// Computes a dry-run preview of what remediation would change.
    fn preview<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        let _ = (check_id, params, ctx);
        Box::pin(async {
            Ok(PreviewAction {
                summary: "Manual remediation only".to_owned(),
                planned_changes: Vec::new(),
            })
        })
    }

    /// Applies remediation when `mode == CheckMode::Enforce`.
    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        let _ = (check_id, params, ctx);
        Box::pin(async { Ok(EnforcementOutcome::NotAttempted) })
    }
}

/// Registry and bounded-timeout evaluation loop for [`CheckProvider`] implementations.
pub struct CheckEngine {
    providers: Vec<Arc<dyn CheckProvider>>,
    index: HashMap<CheckId, usize>,
    definitions: Vec<CheckDefinition>,
    guardrails: Arc<Mutex<EnforcementGuardrails>>,
    per_check_timeout: Duration,
}

impl Default for CheckEngine {
    fn default() -> Self {
        Self::new(Duration::from_secs(30))
    }
}

impl std::fmt::Debug for CheckEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckEngine")
            .field("providers_count", &self.providers.len())
            .field("definitions_count", &self.definitions.len())
            .field("per_check_timeout", &self.per_check_timeout)
            .finish_non_exhaustive()
    }
}

impl CheckEngine {
    /// Creates an empty [`CheckEngine`] with the specified per-check timeout.
    #[must_use]
    pub fn new(per_check_timeout: Duration) -> Self {
        Self {
            providers: Vec::new(),
            index: HashMap::new(),
            definitions: Vec::new(),
            guardrails: Arc::new(Mutex::new(EnforcementGuardrails::new())),
            per_check_timeout,
        }
    }

    /// Registers a [`CheckProvider`] and indexes its [`CheckDefinition`] entries.
    pub fn register(&mut self, provider: Arc<dyn CheckProvider>) {
        let provider_idx = self.providers.len();
        for def in provider.definitions() {
            self.index.insert(def.id.clone(), provider_idx);
            self.definitions.push(def);
        }
        self.providers.push(provider);
    }

    /// Returns the full sorted catalog of registered check definitions.
    #[must_use]
    pub fn catalog(&self) -> &[CheckDefinition] {
        &self.definitions
    }

    /// Evaluates all `checks` in order, enforcing per-check timeouts and catching panics.
    pub async fn evaluate_all(
        &self,
        checks: &[ResolvedCheck],
        ctx: &CheckContext,
    ) -> Vec<CheckResult> {
        let mut results = Vec::with_capacity(checks.len());
        for check in checks {
            if check.mode == CheckMode::Off {
                continue;
            }
            let started = Instant::now();
            let now = ctx.now();
            let Some(&provider_idx) = self.index.get(&check.check_id) else {
                results.push(CheckResult {
                    check_id: check.check_id.clone(),
                    status: CheckStatus::Unknown,
                    mode: check.mode,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "agent does not support this check".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
                continue;
            };

            let provider = Arc::clone(&self.providers[provider_idx]);
            let mut result = self
                .run_single_check(provider, check, ctx, started, now)
                .await;
            result.mode = check.mode;
            result.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            results.push(result);
        }
        let _ = compute_device_state(&results);
        results
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Coordinates evaluation, guardrail gates, remediation, re-check, timeout, and panic recovery"
    )]
    async fn run_single_check(
        &self,
        provider: Arc<dyn CheckProvider>,
        check: &ResolvedCheck,
        ctx: &CheckContext,
        started: Instant,
        now: DateTime<Utc>,
    ) -> CheckResult {
        let eval_fut = async {
            let mut res = match provider.evaluate(&check.check_id, &check.params, ctx).await {
                Ok(r) => r,
                Err(err) => {
                    return error_result(&check.check_id, check.mode, now, started, err);
                }
            };
            if res.status == CheckStatus::Fail && check.mode == CheckMode::Enforce {
                let is_manual = self.definitions.iter().any(|d| {
                    d.id == check.check_id && d.remediation_kind == RemediationKind::Manual
                });
                if is_manual {
                    return res;
                }
                let is_opt_in_only = self.definitions.iter().any(|d| {
                    d.id == check.check_id && d.remediation_kind == RemediationKind::AutomaticOptIn
                });
                // A pack version can stay the same when the administrator changes an override.
                let settings_key = serde_json::json!([
                    check.settings_key,
                    check.mode,
                    check.params,
                    check.auto_confirm,
                    check.opt_in_fix,
                ])
                .to_string();

                let preview = provider
                    .preview(&check.check_id, &check.params, ctx)
                    .await
                    .unwrap_or_else(|_| PreviewAction {
                        summary: "Remediation preview".to_owned(),
                        planned_changes: Vec::new(),
                    });

                let decision = {
                    let mut gr = self
                        .guardrails
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if check.confirmed {
                        gr.confirm_enforcement(
                            check.check_id.as_str(),
                            &settings_key,
                            check.opt_in_fix,
                        );
                    }
                    gr.evaluate_gate(
                        check.check_id.as_str(),
                        &settings_key,
                        is_opt_in_only,
                        check.auto_confirm,
                        &preview,
                    )
                };

                match decision {
                    GuardrailDecision::Previewed { changes } => {
                        res.enforcement = EnforcementOutcome::Previewed { changes };
                    }
                    GuardrailDecision::RequiresOptIn => {
                        res.enforcement = EnforcementOutcome::Blocked;
                    }
                    GuardrailDecision::Suspended => {
                        res.enforcement = EnforcementOutcome::Suspended;
                    }
                    GuardrailDecision::Proceed => {
                        match provider
                            .remediate(&check.check_id, &check.params, ctx)
                            .await
                        {
                            Ok(EnforcementOutcome::Applied | EnforcementOutcome::Fixed) => {
                                match provider.evaluate(&check.check_id, &check.params, ctx).await {
                                    Ok(mut recheck) => {
                                        if recheck.status == CheckStatus::Pass {
                                            let mut gr = self
                                                .guardrails
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            gr.record_success(check.check_id.as_str());
                                            recheck.enforcement = EnforcementOutcome::Fixed;
                                        } else {
                                            let mut gr = self
                                                .guardrails
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            let tripped = gr.record_failure(
                                                check.check_id.as_str(),
                                                &settings_key,
                                            );
                                            recheck.enforcement = if tripped {
                                                EnforcementOutcome::Suspended
                                            } else {
                                                EnforcementOutcome::Failed
                                            };
                                        }
                                        res = recheck;
                                    }
                                    Err(err) => {
                                        return error_result(
                                            &check.check_id,
                                            check.mode,
                                            now,
                                            started,
                                            err,
                                        );
                                    }
                                }
                            }
                            Ok(outcome) => res.enforcement = outcome,
                            Err(err) => {
                                let mut gr = self
                                    .guardrails
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let tripped =
                                    gr.record_failure(check.check_id.as_str(), &settings_key);
                                res.enforcement = if tripped {
                                    EnforcementOutcome::Suspended
                                } else {
                                    EnforcementOutcome::Failed
                                };
                                res.details = Some(err);
                            }
                        }
                    }
                }
            }
            res
        };

        let guarded = Box::pin(tokio::time::timeout(self.per_check_timeout, eval_fut));
        match catch_unwind_future(guarded).await {
            Ok(Ok(res)) => res,
            Ok(Err(_elapsed)) => error_result(
                &check.check_id,
                check.mode,
                now,
                started,
                format!(
                    "check timed out after {}s",
                    self.per_check_timeout.as_secs()
                ),
            ),
            Err(()) => error_result(
                &check.check_id,
                check.mode,
                now,
                started,
                "check provider panicked during evaluation".to_owned(),
            ),
        }
    }
}

fn error_result(
    check_id: &CheckId,
    mode: CheckMode,
    now: DateTime<Utc>,
    started: Instant,
    message: String,
) -> CheckResult {
    CheckResult {
        check_id: check_id.clone(),
        status: CheckStatus::Error,
        mode,
        enforcement: EnforcementOutcome::NotAttempted,
        summary: message,
        details: None,
        remediation_hint: None,
        evaluated_at: now,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

async fn catch_unwind_future<F>(mut fut: Pin<Box<F>>) -> Result<F::Output, ()>
where
    F: Future,
{
    std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(std::task::Poll::Ready(val)) => std::task::Poll::Ready(Ok(val)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => std::task::Poll::Ready(Err(())),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zorva_core::{RemediationKind, Severity};

    struct FakeProvider {
        fixed: Arc<AtomicBool>,
        should_panic: bool,
        delay: Duration,
    }

    impl CheckProvider for FakeProvider {
        fn definitions(&self) -> Vec<CheckDefinition> {
            vec![CheckDefinition {
                id: CheckId::parse("fake.control").expect("id"),
                title: "Fake control".to_owned(),
                description: "Test control".to_owned(),
                area: "fake".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Auto-fixed".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: Vec::new(),
            }]
        }

        fn evaluate<'a>(
            &'a self,
            check_id: &'a CheckId,
            _params: &'a BTreeMap<String, ParamValue>,
            ctx: &'a CheckContext,
        ) -> CheckFuture<'a, Result<CheckResult, String>> {
            let fixed = Arc::clone(&self.fixed);
            let should_panic = self.should_panic;
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                assert!(!should_panic, "simulated provider panic");
                let ok = fixed.load(Ordering::SeqCst);
                Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: if ok {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: if ok { "ok" } else { "drift" }.to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: ctx.now(),
                    duration_ms: 0,
                })
            })
        }

        fn remediate<'a>(
            &'a self,
            _check_id: &'a CheckId,
            _params: &'a BTreeMap<String, ParamValue>,
            _ctx: &'a CheckContext,
        ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
            let fixed = Arc::clone(&self.fixed);
            Box::pin(async move {
                fixed.store(true, Ordering::SeqCst);
                Ok(EnforcementOutcome::Applied)
            })
        }
    }

    #[tokio::test]
    async fn fake_provider_exercises_report_and_enforce_paths() {
        let fixed = Arc::new(AtomicBool::new(false));
        let mut engine = CheckEngine::default();
        engine.register(Arc::new(FakeProvider {
            fixed: Arc::clone(&fixed),
            should_panic: false,
            delay: Duration::ZERO,
        }));
        let ctx = CheckContext::system(BTreeMap::new());
        let id = CheckId::parse("fake.control").expect("id");

        let report_res = engine
            .evaluate_all(
                &[ResolvedCheck {
                    check_id: id.clone(),
                    mode: CheckMode::Report,
                    params: BTreeMap::new(),
                    auto_confirm: false,
                    confirmed: false,
                    opt_in_fix: false,
                    settings_key: None,
                    excepted_until: None,
                }],
                &ctx,
            )
            .await;
        assert_eq!(report_res.len(), 1);
        assert_eq!(report_res[0].status, CheckStatus::Fail);
        assert_eq!(report_res[0].enforcement, EnforcementOutcome::NotAttempted);
        assert!(!fixed.load(Ordering::SeqCst));

        // First enforce run previews without mutating until confirmed.
        let preview_res = engine
            .evaluate_all(
                &[ResolvedCheck {
                    check_id: id.clone(),
                    mode: CheckMode::Enforce,
                    params: BTreeMap::new(),
                    auto_confirm: false,
                    confirmed: false,
                    opt_in_fix: false,
                    settings_key: Some("v1".to_owned()),
                    excepted_until: None,
                }],
                &ctx,
            )
            .await;
        assert_eq!(preview_res.len(), 1);
        assert!(matches!(
            preview_res[0].enforcement,
            EnforcementOutcome::Previewed { .. }
        ));
        assert!(!fixed.load(Ordering::SeqCst));

        // An active exception does not disable confirmed local enforcement.
        let enforce_res = engine
            .evaluate_all(
                &[ResolvedCheck {
                    check_id: id.clone(),
                    mode: CheckMode::Enforce,
                    params: BTreeMap::new(),
                    auto_confirm: false,
                    confirmed: true,
                    opt_in_fix: false,
                    settings_key: Some("v1".to_owned()),
                    excepted_until: Some(ctx.now() + chrono::Duration::hours(1)),
                }],
                &ctx,
            )
            .await;
        assert_eq!(enforce_res.len(), 1);
        assert_eq!(enforce_res[0].status, CheckStatus::Pass);
        assert_eq!(enforce_res[0].enforcement, EnforcementOutcome::Fixed);
        assert!(fixed.load(Ordering::SeqCst));

        fixed.store(false, Ordering::SeqCst);
        let changed = engine
            .evaluate_all(
                &[ResolvedCheck {
                    check_id: id,
                    mode: CheckMode::Enforce,
                    params: BTreeMap::from([("fixture".to_owned(), ParamValue::Bool(true))]),
                    auto_confirm: false,
                    confirmed: false,
                    opt_in_fix: false,
                    settings_key: Some("v1".to_owned()),
                    excepted_until: None,
                }],
                &ctx,
            )
            .await;
        assert!(matches!(
            changed[0].enforcement,
            EnforcementOutcome::Previewed { .. }
        ));
        assert!(!fixed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn provider_panic_and_timeout_produce_error_and_unknown_id_returns_unknown() {
        let mut engine = CheckEngine::new(Duration::from_millis(25));
        engine.register(Arc::new(FakeProvider {
            fixed: Arc::new(AtomicBool::new(false)),
            should_panic: true,
            delay: Duration::ZERO,
        }));
        let ctx = CheckContext::system(BTreeMap::new());
        let panic_res = engine
            .evaluate_all(
                &[
                    ResolvedCheck {
                        check_id: CheckId::parse("fake.control").expect("id"),
                        mode: CheckMode::Report,
                        params: BTreeMap::new(),
                        auto_confirm: false,
                        confirmed: false,
                        opt_in_fix: false,
                        settings_key: None,
                        excepted_until: None,
                    },
                    ResolvedCheck {
                        check_id: CheckId::parse("unknown.rule").expect("id"),
                        mode: CheckMode::Report,
                        params: BTreeMap::new(),
                        auto_confirm: false,
                        confirmed: false,
                        opt_in_fix: false,
                        settings_key: None,
                        excepted_until: None,
                    },
                ],
                &ctx,
            )
            .await;
        assert_eq!(panic_res[0].status, CheckStatus::Error);
        assert_eq!(panic_res[1].status, CheckStatus::Unknown);

        let mut timeout_engine = CheckEngine::new(Duration::from_millis(15));
        timeout_engine.register(Arc::new(FakeProvider {
            fixed: Arc::new(AtomicBool::new(false)),
            should_panic: false,
            delay: Duration::from_millis(200),
        }));
        let timeout_res = timeout_engine
            .evaluate_all(
                &[ResolvedCheck {
                    check_id: CheckId::parse("fake.control").expect("id"),
                    mode: CheckMode::Report,
                    params: BTreeMap::new(),
                    auto_confirm: false,
                    confirmed: false,
                    opt_in_fix: false,
                    settings_key: None,
                    excepted_until: None,
                }],
                &ctx,
            )
            .await;
        assert_eq!(timeout_res[0].status, CheckStatus::Error);
    }
}
