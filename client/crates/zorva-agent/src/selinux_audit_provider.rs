//! Report recent `SELinux` denials through the local posture check catalog.

use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, RemediationKind, Severity,
};

const DEFAULT_MAX_DENIALS: i64 = 10;
const CHECK_ID: &str = "selinux.recent_denials";
const PARAM: &str = "max_denials";

/// Counts `SELinux` denial events in the recent Linux audit log.
#[derive(Debug, Default)]
pub struct SelinuxAuditCheckProvider;

impl CheckProvider for SelinuxAuditCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse(CHECK_ID).expect("valid check id"),
            title: "Recent SELinux denials".to_owned(),
            description: "Counts SELinux denial events in the last ten minutes.".to_owned(),
            area: "selinux".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: "Inspect the local SELinux audit log.".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![ParamSpec {
                name: PARAM.to_owned(),
                description: "Maximum number of denial events in ten minutes.".to_owned(),
                kind: ParamType::Int,
                default: ParamValue::Int(DEFAULT_MAX_DENIALS),
                min: Some(0),
                max: None,
                allowed_values: Vec::new(),
            }],
            references: Vec::new(),
        }]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let limit = match params.get(PARAM) {
                Some(ParamValue::Int(limit)) => *limit,
                _ => DEFAULT_MAX_DENIALS,
            };
            let (code, stdout, stderr) = ctx.cmd.run(
                "ausearch",
                &[
                    "--input-logs",
                    "--start",
                    "recent",
                    "-m",
                    "AVC,USER_AVC",
                    "--raw",
                ],
            )?;
            // ausearch exits 1 when no events match. Read failures also exit 1 and
            // emit diagnostics. Keep audit paths and messages out of check results.
            if code != 0 && !(code == 1 && stdout.trim().is_empty() && stderr.trim().is_empty()) {
                return Err("Unable to read the local SELinux audit log with ausearch.".to_owned());
            }

            let count = count_denials(&stdout);
            let threshold_exceeded = i64::try_from(count).unwrap_or(i64::MAX) > limit;
            Ok(CheckResult {
                check_id: check_id.clone(),
                status: if threshold_exceeded {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Pass
                },
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: format!("{count} SELinux denial events in ten minutes (limit {limit})"),
                details: None,
                remediation_hint: threshold_exceeded
                    .then(|| "Inspect the local SELinux audit log.".to_owned()),
                evaluated_at: ctx.now(),
                duration_ms: 0,
            })
        })
    }
}

fn count_denials(records: &str) -> usize {
    use std::collections::HashSet;

    records
        .lines()
        .filter_map(|line| {
            let (kind, event) = line.split_once(" msg=audit(")?;
            if !matches!(kind, "type=AVC" | "type=USER_AVC") {
                return None;
            }
            let (id, message) = event.split_once("):")?;
            let (_, decision) = message.split_once("avc:")?;
            decision.trim_start().starts_with("denied ").then_some(id)
        })
        .collect::<HashSet<_>>()
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;

    struct AuditResponse(i32, &'static str, &'static str);

    impl CheckCommandRunner for AuditResponse {
        fn run(&self, program: &str, _args: &[&str]) -> Result<(i32, String, String), String> {
            assert_eq!(program, "ausearch");
            Ok((self.0, self.1.to_owned(), self.2.to_owned()))
        }
    }

    #[tokio::test]
    async fn reports_distinct_denials_and_distinguishes_missing_audit_data() {
        let mut ctx = CheckContext::system(BTreeMap::new());
        let id = CheckId::parse(CHECK_ID).expect("valid check id");
        let provider = SelinuxAuditCheckProvider;
        let params = BTreeMap::from([(PARAM.to_owned(), ParamValue::Int(1))]);
        ctx.cmd = Arc::new(AuditResponse(
            0,
            "type=AVC msg=audit(42.123:1): avc: denied { read } path=/private\n\
             type=AVC msg=audit(42.123:1): avc: denied { open }\n\
             type=AVC msg=audit(42.123:2): avc: granted { read }\n\
             type=USER_AVC msg=audit(43.123:3): msg='avc: denied { send_msg }'\n",
            "",
        ));
        let result = provider.evaluate(&id, &params, &ctx).await.expect("result");
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "2 SELinux denial events in ten minutes (limit 1)"
        );
        assert_eq!(result.details, None);

        ctx.cmd = Arc::new(AuditResponse(1, "", ""));
        let result = provider.evaluate(&id, &params, &ctx).await.expect("result");
        assert_eq!(result.status, CheckStatus::Pass);

        ctx.cmd = Arc::new(AuditResponse(1, "", "Permission denied"));
        assert!(provider.evaluate(&id, &params, &ctx).await.is_err());
    }
}
