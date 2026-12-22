//! AI step with a local service in place of `OpenRouter`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::{Router, body};
use serde_json::{Value, json};
use zorva_analyzer::ai::Ai;
use zorva_analyzer::config::AiConfig;
use zorva_core::deep_scan::{AiReport, AnalysisReport, StaticReport, Verdict};

const DECISIONS: &str = include_str!("fixtures/openrouter/decisions.json");
const CHAT: &str = include_str!("fixtures/openrouter/chat.json");
const KEY: &str = "sk-or-v1-secret";

#[derive(Clone)]
struct Mock {
    /// Status and body for each route.
    answers: Arc<Mutex<BTreeMap<&'static str, (u16, String)>>>,
    requests: Arc<Mutex<BTreeMap<String, Value>>>,
    delay: Duration,
}

async fn answer(State(mock): State<Mock>, request: Request) -> (StatusCode, String) {
    let path = request.uri().path().to_owned();
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        format!("Bearer {KEY}")
    );
    let bytes = body::to_bytes(request.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap();
    mock.requests.lock().unwrap().insert(path.clone(), value);
    tokio::time::sleep(mock.delay).await;
    let (status, text) = mock.answers.lock().unwrap()[path.as_str()].clone();
    (StatusCode::from_u16(status).unwrap(), text)
}

struct Fixture {
    mock: Mock,
    ai: Ai,
}

fn ai_for(base_url: String, deny: bool) -> Ai {
    let path = std::env::temp_dir().join(format!("zorva-ai-{}", uuid::Uuid::new_v4()));
    std::fs::write(&path, KEY).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ai = Ai::new(&AiConfig {
        api_key_file: path.clone(),
        classifier_model: "a/classifier".to_owned(),
        explainer_model: "b/explainer".to_owned(),
        deny_data_collection: deny,
        base_url,
    });
    std::fs::remove_file(path).unwrap();
    ai.unwrap().with_time_limit(Duration::from_millis(500))
}

async fn fixture_with(delay: Duration, deny: bool) -> Fixture {
    let mock = Mock {
        answers: Arc::new(Mutex::new(BTreeMap::from([
            ("/v1/decisions", (200, DECISIONS.to_owned())),
            ("/v1/chat/completions", (200, CHAT.to_owned())),
        ]))),
        requests: Arc::default(),
        delay,
    };
    let app = Router::new().fallback(answer).with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Fixture {
        mock,
        ai: ai_for(url, deny),
    }
}

async fn fixture() -> Fixture {
    fixture_with(Duration::ZERO, true).await
}

impl Fixture {
    fn set(&self, route: &'static str, status: u16, text: impl Into<String>) {
        let answer = (status, text.into());
        self.mock.answers.lock().unwrap().insert(route, answer);
    }

    fn set_verdict(&self, answer: &Value) {
        let mut decisions: Value = serde_json::from_str(DECISIONS).unwrap();
        decisions["answers"]["verdict"] = answer.clone();
        self.set("/v1/decisions", 200, decisions.to_string());
    }

    fn set_explanation(&self, content: &str) {
        let mut chat: Value = serde_json::from_str(CHAT).unwrap();
        chat["choices"][0]["message"]["content"] = content.into();
        self.set("/v1/chat/completions", 200, chat.to_string());
    }
}

fn report(verdict: Verdict) -> AnalysisReport {
    AnalysisReport {
        verdict,
        rule_verdict: verdict,
        ai_verdict: None,
        summary: "The summary of the rules".to_owned(),
        details: json!({ "notes": ["a note"], "floss": { "static_strings": ["a secret string"],
            "stack_strings": [], "tight_strings": [], "decoded_strings": [] } }),
    }
}

fn opinion(report: &AnalysisReport) -> AiReport {
    let details: StaticReport = serde_json::from_value(report.details.clone()).unwrap();
    assert_eq!(details.notes, ["a note"]);
    details.ai.unwrap()
}

#[tokio::test]
async fn ai_increases_clean_to_suspicious() {
    let f = fixture().await;
    let reviewed = f.ai.review(report(Verdict::Clean)).await;
    assert_eq!(reviewed.verdict, Verdict::Suspicious);
    assert_eq!(reviewed.rule_verdict, Verdict::Clean);
    assert_eq!(reviewed.ai_verdict, Some(Verdict::Malicious));
    assert!(reviewed.summary.contains("AI"), "{}", reviewed.summary);
    assert_eq!(reviewed.details["reasons"][0]["rule_id"], "ai.verdict");
    assert_eq!(
        opinion(&reviewed),
        AiReport {
            classifier_model: "a/classifier".to_owned(),
            explainer_model: "b/explainer".to_owned(),
            verdict: Some(Verdict::Malicious),
            confidence_percent: Some(91),
            behaviors: vec!["persistence".to_owned(), "download_and_start".to_owned()],
            explanation: Some(
                "The program adds a cron entry and starts again each hour.".to_owned()
            ),
            techniques: vec!["T1053.003".to_owned(), "T1105".to_owned()],
            error: None,
        }
    );
}

#[tokio::test]
async fn ai_never_decreases_a_verdict() {
    use Verdict::{Clean, Malicious, Suspicious, Unknown};
    let f = fixture().await;
    let names = [
        (Clean, "clean"),
        (Suspicious, "suspicious"),
        (Malicious, "malicious"),
        (Unknown, "unknown"),
    ];
    for (rule, _) in names {
        for (opinion, name) in names {
            f.set_verdict(&json!({ "type": "choice", "choice": name, "confidence": 1.0 }));
            let reviewed = f.ai.review(report(rule)).await;
            let expected = match (rule, opinion) {
                (Clean, Suspicious | Malicious) => Suspicious,
                _ => rule,
            };
            assert_eq!(reviewed.verdict, expected, "{rule:?} {opinion:?}");
            assert_eq!(reviewed.rule_verdict, rule);
            assert_eq!(reviewed.ai_verdict, Some(opinion));
        }
    }
}

#[tokio::test]
async fn a_weak_opinion_changes_nothing() {
    let f = fixture().await;
    for (answer, percent, expected) in [
        (json!({ "confidence": 0.69 }), Some(69), Verdict::Clean),
        (json!({ "confidence": 0.7 }), Some(70), Verdict::Suspicious),
        // Without a confidence, the probability of the choice counts.
        (
            json!({ "probabilities": { "malicious": 0.8 } }),
            Some(80),
            Verdict::Suspicious,
        ),
        (json!({}), None, Verdict::Clean),
    ] {
        let mut answer = answer;
        answer["type"] = "choice".into();
        answer["choice"] = "malicious".into();
        f.set_verdict(&answer);
        let reviewed = f.ai.review(report(Verdict::Clean)).await;
        assert_eq!(reviewed.verdict, expected, "{answer}");
        assert_eq!(opinion(&reviewed).confidence_percent, percent);
        assert_eq!(reviewed.ai_verdict, Some(Verdict::Malicious));
    }
}

#[tokio::test]
async fn a_trusted_signature_stays_clean() {
    let f = fixture().await;
    let mut signed = report(Verdict::Clean);
    signed.details["trusted_signature"] = "Example".into();
    let reviewed = f.ai.review(signed).await;
    assert_eq!(reviewed.verdict, Verdict::Clean);
    assert_eq!(reviewed.ai_verdict, Some(Verdict::Malicious));
}

#[tokio::test]
async fn requests_deny_data_collection() {
    for deny in [true, false] {
        let f = fixture_with(Duration::ZERO, deny).await;
        f.ai.review(report(Verdict::Clean)).await;
        let requests = f.mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (route, request) in requests.iter() {
            let expected = if deny { "deny" } else { "allow" };
            assert_eq!(request["provider"]["data_collection"], expected, "{route}");
            assert!(!request.to_string().contains("secret"), "{request}");
        }
        assert_eq!(requests["/v1/decisions"]["model"], "a/classifier");
        assert_eq!(requests["/v1/decisions"]["state"]["rule_verdict"], "clean");
        assert_eq!(requests["/v1/chat/completions"]["model"], "b/explainer");
    }
}

#[tokio::test]
async fn each_error_gives_a_report_without_ai() {
    let f = fixture().await;
    let verdict = |answer: Value| json!({ "answers": { "verdict": answer } }).to_string();
    let echo = format!("{{\"error\":{{\"message\":\"bad key {KEY}\"}}}}");
    for (status, text, expected) in [
        (401, echo.clone(), "API key"),
        (403, echo.clone(), "permit"),
        (402, echo.clone(), "credit"),
        (404, echo.clone(), "provider"),
        (429, echo.clone(), "too many"),
        (500, echo.clone(), "500"),
        (302, String::new(), "302"),
        (200, echo, "not valid"),
        (200, "no JSON".to_owned(), "not valid"),
        (200, "x".repeat(2 * 1024 * 1024), "not valid"),
        (200, verdict(json!({ "type": "refusal" })), "refused"),
        (
            200,
            verdict(json!({ "type": "choice", "choice": "safe", "confidence": 1 })),
            "not valid",
        ),
        (
            200,
            verdict(json!({ "type": "choice", "choice": "malicious", "confidence": 2 })),
            "not valid",
        ),
    ] {
        f.set("/v1/decisions", status, text);
        let reviewed = f.ai.review(report(Verdict::Clean)).await;
        assert_eq!(reviewed.verdict, Verdict::Clean, "{expected}");
        assert_eq!(reviewed.ai_verdict, None, "{expected}");
        assert_eq!(reviewed.summary, "The summary of the rules");
        let opinion = opinion(&reviewed);
        let error = opinion.error.unwrap();
        assert!(error.contains(expected), "{expected}: {error}");
        // The key is not in an error, also when the service returns it.
        assert!(!reviewed.details.to_string().contains(KEY));
        // The other model still helps.
        assert!(opinion.explanation.is_some());
    }

    let slow = fixture_with(Duration::from_secs(30), true).await;
    let reviewed = slow.ai.review(report(Verdict::Suspicious)).await;
    assert_eq!(reviewed.verdict, Verdict::Suspicious);
    assert!(opinion(&reviewed).error.unwrap().contains("in time"));

    // The connection closes before the answer.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    let closed = ai_for(url, true).review(report(Verdict::Clean)).await;
    assert_eq!(closed.verdict, Verdict::Clean);
    assert!(opinion(&closed).error.unwrap().contains("connect"));

    // Nothing listens on this port.
    let gone = ai_for("http://127.0.0.1:1/v1".to_owned(), true);
    let reviewed = gone.review(report(Verdict::Clean)).await;
    let opinion = opinion(&reviewed);
    assert!(opinion.error.unwrap().contains("connect"));
    assert_eq!((opinion.verdict, opinion.explanation), (None, None));
}

#[tokio::test]
async fn the_explanation_has_a_limit_and_no_control_characters() {
    let f = fixture().await;
    let text = format!("a\u{1b}[2J\u{202e}\u{0}b\n{}", "é".repeat(5000));
    f.set_explanation(&json!({ "summary": text, "techniques": [] }).to_string());
    let opinion_of = async || opinion(&f.ai.review(report(Verdict::Clean)).await);
    let explanation = opinion_of().await.explanation.unwrap();
    assert_eq!(explanation.chars().count(), 1500);
    assert!(explanation.contains('\n'));
    assert!(!explanation.contains(['\u{1b}', '\u{202e}', '\u{0}']));

    for content in ["", "text", "{}", r#"{"summary":" ","techniques":[]}"#] {
        f.set_explanation(content);
        let opinion = opinion_of().await;
        assert_eq!(opinion.explanation, None, "{content}");
        assert!(opinion.error.unwrap().contains("not valid"));
        assert_eq!(opinion.verdict, Some(Verdict::Malicious));
    }
}

#[tokio::test]
async fn only_valid_technique_identifiers_stay() {
    let f = fixture().await;
    let mut techniques = vec!["T1", "t1059", "T1059.1", "T1059.001x", "TABCD", "T1059.001"];
    let many: Vec<String> = (1000..1050).map(|n| format!("T{n}")).collect();
    techniques.extend(many.iter().map(String::as_str));
    f.set_explanation(&json!({ "summary": "a", "techniques": techniques }).to_string());
    let reviewed = f.ai.review(report(Verdict::Clean)).await;
    let found = opinion(&reviewed).techniques;
    assert_eq!(found.len(), 10);
    assert_eq!(found[..2], ["T1059.001", "T1000"]);
}

#[tokio::test]
async fn a_refusal_and_a_shortened_report_have_a_clear_text() {
    let f = fixture().await;
    let mut chat: Value = serde_json::from_str(CHAT).unwrap();
    for (field, value) in [
        ("refusal", json!("I cannot help")),
        ("finish_reason", json!("content_filter")),
    ] {
        let mut chat = chat.clone();
        if field == "refusal" {
            chat["choices"][0]["message"]["refusal"] = value;
            chat["choices"][0]["message"]["content"] = Value::Null;
        } else {
            chat["choices"][0]["finish_reason"] = value;
        }
        f.set("/v1/chat/completions", 200, chat.to_string());
        let error = opinion(&f.ai.review(report(Verdict::Clean)).await).error;
        assert!(error.unwrap().contains("refused"), "{field}");
    }
    chat["choices"][0]["message"]["refusal"] = Value::Null;
    f.set("/v1/chat/completions", 200, chat.to_string());
    let mut decisions: Value = serde_json::from_str(DECISIONS).unwrap();
    decisions["truncated"] = true.into();
    f.set("/v1/decisions", 200, decisions.to_string());
    let opinion = opinion(&f.ai.review(report(Verdict::Clean)).await);
    assert_eq!(opinion.verdict, Some(Verdict::Malicious));
    assert!(opinion.error.unwrap().contains("only the start"));
}
