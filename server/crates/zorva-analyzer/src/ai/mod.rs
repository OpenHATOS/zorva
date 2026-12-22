//! Optional opinion of AI models about a report (RFC-0010 section 6.11).
//!
//! The service never sends sample bytes. It sends a reduced document with the fields that
//! [`document`] permits. An opinion can increase the verdict `clean` to `suspicious`. It cannot
//! decrease a verdict. A problem with the provider does not stop a job.

mod client;
mod document;

use std::time::Duration;

use zorva_core::deep_scan::{AiReport, AnalysisReport, RuleReason, StaticReport, Verdict};

use self::client::{AiError, Explanation, OpenRouter};
pub use self::document::document;
use crate::config::{AiConfig, ConfigError};

/// Time limit for the two requests of one report.
const TIME_LIMIT: Duration = Duration::from_mins(1);
/// Confidence from which an opinion can change the verdict.
const MIN_CONFIDENCE_PERCENT: u8 = 70;
const MAX_EXPLANATION_CHARS: usize = 1500;
const MAX_TECHNIQUES: usize = 10;

/// Client for the AI models.
pub struct Ai {
    provider: OpenRouter,
    time_limit: Duration,
}

impl Ai {
    /// Reads the API key and makes the client.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the API key is not usable.
    pub fn new(config: &AiConfig) -> Result<Self, ConfigError> {
        let provider = OpenRouter::new(config, config.read_key()?)
            .map_err(|error| ConfigError::Invalid(format!("ai: {error}")))?;
        Ok(Self {
            provider,
            time_limit: TIME_LIMIT,
        })
    }

    /// Changes the time limit for one report.
    #[must_use]
    pub fn with_time_limit(mut self, limit: Duration) -> Self {
        self.time_limit = limit;
        self
    }

    /// Adds the opinion of the models to a report.
    pub async fn review(&self, mut report: AnalysisReport) -> AnalysisReport {
        let document = document(&report);
        // Each request has its own limit, so that one slow model does not remove the other answer.
        let (opinion, explanation) = tokio::join!(
            self.limited(self.provider.classify(&document)),
            self.limited(self.provider.explain(&document)),
        );
        let explanation = explanation.and_then(check_explanation);
        let mut errors: Vec<String> = [opinion.as_ref().err(), explanation.as_ref().err()]
            .into_iter()
            .flatten()
            .map(ToString::to_string)
            .collect();
        errors.dedup();
        if opinion.as_ref().is_ok_and(|opinion| opinion.truncated) {
            errors.push("the classifier read only the start of the report".to_owned());
        }
        let mut ai = AiReport {
            classifier_model: self.provider.classifier_model.clone(),
            explainer_model: self.provider.explainer_model.clone(),
            error: (!errors.is_empty()).then(|| errors.join("; ")),
            ..AiReport::default()
        };
        if let Some(error) = &ai.error {
            tracing::warn!(%error, "a part of the AI opinion is missing");
        }
        if let Ok((text, techniques)) = explanation {
            ai.explanation = Some(text);
            ai.techniques = techniques;
        }
        if let Ok(opinion) = opinion {
            ai.verdict = Some(opinion.verdict);
            ai.confidence_percent = opinion.confidence_percent;
            ai.behaviors = opinion.behaviors;
        }
        report.ai_verdict = ai.verdict;
        apply(&mut report, &ai);
        if let Some(details) = report.details.as_object_mut() {
            // The type has only text keys, so the conversion cannot fail.
            details.insert(
                "ai".to_owned(),
                serde_json::to_value(ai).unwrap_or_default(),
            );
        }
        report
    }

    async fn limited<T>(
        &self,
        request: impl Future<Output = Result<T, AiError>>,
    ) -> Result<T, AiError> {
        tokio::time::timeout(self.time_limit, request)
            .await
            .unwrap_or(Err(AiError::Timeout))
    }
}

/// Changes `clean` to `suspicious` after a clear opinion. No other change is possible.
fn apply(report: &mut AnalysisReport, ai: &AiReport) {
    let details: StaticReport = serde_json::from_value(report.details.clone()).unwrap_or_default();
    let confidence = ai.confidence_percent.unwrap_or_default();
    let name = match ai.verdict {
        Some(Verdict::Suspicious) => "suspicious",
        Some(Verdict::Malicious) => "malicious",
        _ => return,
    };
    if report.verdict != Verdict::Clean
        || confidence < MIN_CONFIDENCE_PERCENT
        || details.trusted_signature.is_some()
    {
        return;
    }
    let message = format!(
        "the rules found nothing, but the AI opinion is {name} (confidence {confidence} percent)"
    );
    report.verdict = Verdict::Suspicious;
    report.summary = format!("Suspicious: {message}");
    let reason = RuleReason {
        rule_id: "ai.verdict".to_owned(),
        verdict: Verdict::Suspicious,
        message,
    };
    let reasons: Vec<RuleReason> = std::iter::once(reason).chain(details.reasons).collect();
    if let Some(details) = report.details.as_object_mut() {
        details.insert(
            "reasons".to_owned(),
            serde_json::to_value(reasons).unwrap_or_default(),
        );
    }
}

/// Limits the text of the explainer, because a sample can have an effect on it.
fn check_explanation(explanation: Explanation) -> Result<(String, Vec<String>), AiError> {
    let text: String = explanation
        .summary
        .trim()
        .chars()
        .filter(|c| {
            *c == '\n'
                || !c.is_control()
                    && !matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .take(MAX_EXPLANATION_CHARS)
        .collect();
    if text.is_empty() {
        return Err(AiError::Invalid);
    }
    let mut techniques = Vec::new();
    for technique in explanation.techniques {
        if techniques.len() < MAX_TECHNIQUES
            && is_technique(&technique)
            && !techniques.contains(&technique)
        {
            techniques.push(technique);
        }
    }
    Ok((text, techniques))
}

/// Tells if the text is an ATT&CK identifier, for example `T1053` or `T1053.003`.
fn is_technique(text: &str) -> bool {
    let digits =
        |part: &str, count| part.len() == count && part.bytes().all(|byte| byte.is_ascii_digit());
    let Some(text) = text.strip_prefix('T') else {
        return false;
    };
    match text.split_once('.') {
        Some((technique, part)) => digits(technique, 4) && digits(part, 3),
        None => digits(text, 4),
    }
}
