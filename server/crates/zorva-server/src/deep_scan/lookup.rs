//! Optional questions to public sources about a hash (RFC-0010 section 6.14).
//!
//! Only the SHA-256 of a file leaves the server. The sources do not get the name of the
//! organization, the device or the path.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zorva_core::DeviceId;
use zorva_core::deep_scan::{ListKind, Sha256Hex};

const CIRCL_URL: &str = "https://hashlookup.circl.lu";
const BAZAAR_URL: &str = "https://mb-api.abuse.ch/api/v1/";
/// Limit for all sources together, because they get the question at the same time.
const TIME_LIMIT: Duration = Duration::from_secs(5);
/// An entry of CIRCL has approximately 10 KB, and of `MalwareBazaar` up to 100 KB.
const MAX_ANSWER_BYTES: usize = 1024 * 1024;
/// Hashes of one device in one hour that go to the sources. All devices of all organizations
/// use the same key, so one device must not use all of its questions.
const MAX_HASHES_PER_HOUR: u32 = 60;

/// Counts the hashes of each device. The server process holds the numbers.
#[derive(Debug, Default)]
pub(crate) struct DeviceLimits {
    /// Start of the hour and the number of hashes.
    devices: Mutex<HashMap<DeviceId, (DateTime<Utc>, u32)>>,
}

impl DeviceLimits {
    /// Counts one hash. Returns `false` when the device is at its limit.
    pub(crate) fn take(&self, device: DeviceId, now: DateTime<Utc>) -> bool {
        let mut devices = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
        devices.retain(|_, (start, _)| now - *start < TimeDelta::hours(1));
        let (_, count) = devices.entry(device).or_insert((now, 0));
        *count += 1;
        *count <= MAX_HASHES_PER_HOUR
    }
}

/// Sources that an owner turned on. It has no `Debug`, because it holds the key.
#[derive(Clone, Default)]
pub(crate) struct LookupConfig {
    /// Whether to ask CIRCL hashlookup.
    pub circl: bool,
    /// Key for `MalwareBazaar`. Without a key, the server does not ask it.
    pub bazaar_key: Option<String>,
}

impl LookupConfig {
    pub(crate) fn is_on(&self) -> bool {
        self.circl || self.bazaar_key.is_some()
    }
}

/// What a public source knows about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hit {
    /// Effect of the list entry.
    pub kind: ListKind,
    /// Text with the name of the source.
    pub note: String,
}

/// Addresses of the public sources.
#[derive(Debug)]
pub(crate) struct Addresses {
    pub circl: String,
    pub bazaar: String,
}

impl Default for Addresses {
    fn default() -> Self {
        Self {
            circl: CIRCL_URL.to_owned(),
            bazaar: BAZAAR_URL.to_owned(),
        }
    }
}

/// Asks the sources that are on about a hash.
///
/// A source that knows malware wins. An `allow` hit needs `allow_permitted`, and an answer from
/// each source that is on.
pub(crate) async fn lookup(
    addresses: &Addresses,
    config: &LookupConfig,
    sha256: &Sha256Hex,
    allow_permitted: bool,
) -> Option<Hit> {
    lookup_in(addresses, config, sha256, allow_permitted, TIME_LIMIT).await
}

async fn lookup_in(
    addresses: &Addresses,
    config: &LookupConfig,
    sha256: &Sha256Hex,
    allow_permitted: bool,
    limit: Duration,
) -> Option<Hit> {
    // CIRCL can only allow a file. Without that permission, there is no question for it.
    let ask_circl = config.circl && allow_permitted;
    if !ask_circl && config.bazaar_key.is_none() {
        return None;
    }
    // A redirect could send the key to a different service.
    let http = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(limit)
        .build()
        .map_err(|error| tracing::warn!(%error, "cannot ask public sources about a hash"))
        .ok()?;
    let circl = async {
        if ask_circl {
            is_trusted(&http, &addresses.circl, sha256).await
        } else {
            Ok(false)
        }
    };
    let bazaar = async {
        match &config.bazaar_key {
            Some(key) => is_malware(&http, &addresses.bazaar, key, sha256).await,
            None => Ok(false),
        }
    };
    let (trusted, malware) = tokio::join!(circl, bazaar);
    for (source, error) in [
        ("CIRCL hashlookup", trusted.as_ref().err()),
        ("MalwareBazaar", malware.as_ref().err()),
    ] {
        if let Some(error) = error {
            tracing::warn!(source, %error, "a public source gave no answer about a hash");
        }
    }
    match (trusted, malware) {
        (_, Ok(true)) => Some(Hit {
            kind: ListKind::Deny,
            note: "MalwareBazaar knows this file as malware".to_owned(),
        }),
        (Ok(true), Ok(false)) => Some(Hit {
            kind: ListKind::Allow,
            note: "CIRCL hashlookup knows this file from more than one source".to_owned(),
        }),
        _ => None,
    }
}

/// Reason that a source gave no answer. It never has the key or the text of the source.
#[derive(Debug, thiserror::Error)]
enum LookupError {
    #[error("no connection, or no answer in the time limit")]
    Connect,
    #[error("the source refused the question with status {0}")]
    Status(u16),
    #[error("the answer is not valid")]
    Invalid,
    #[error("the source refused the question: examine the key")]
    Refused,
}

/// Tells whether CIRCL knows a file from more than one source, and not as malware.
async fn is_trusted(http: &Client, url: &str, sha256: &Sha256Hex) -> Result<bool, LookupError> {
    #[derive(Deserialize)]
    struct Known {
        #[serde(rename = "SHA-256")]
        sha256: String,
        /// 50 means that the service has no opinion.
        #[serde(rename = "hashlookup:trust")]
        trust: Option<f64>,
        /// Name of a source of malware. A file can have it together with a trust of 100.
        #[serde(rename = "KnownMalicious")]
        malicious: Option<serde_json::Value>,
    }
    let request = http.get(format!("{url}/lookup/sha256/{sha256}"));
    match answer::<Known>(request).await {
        Ok(known) if !known.sha256.eq_ignore_ascii_case(sha256.as_str()) => {
            Err(LookupError::Invalid)
        }
        Ok(known) => Ok(known.malicious.is_none() && known.trust.is_some_and(|trust| trust > 50.0)),
        Err(LookupError::Status(404)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Tells whether `MalwareBazaar` has a file.
async fn is_malware(
    http: &Client,
    url: &str,
    key: &str,
    sha256: &Sha256Hex,
) -> Result<bool, LookupError> {
    #[derive(Deserialize)]
    struct Answer {
        query_status: String,
        #[serde(default)]
        data: Vec<Sample>,
    }
    #[derive(Deserialize)]
    struct Sample {
        sha256_hash: String,
    }
    let request = http
        .post(url)
        .header("Auth-Key", key)
        .form(&[("query", "get_info"), ("hash", sha256.as_str())]);
    let answer = answer::<Answer>(request).await?;
    match answer.query_status.as_str() {
        "ok" => {
            let is_same =
                |sample: &Sample| sample.sha256_hash.eq_ignore_ascii_case(sha256.as_str());
            if answer.data.iter().any(is_same) {
                Ok(true)
            } else {
                Err(LookupError::Invalid)
            }
        }
        "hash_not_found" => Ok(false),
        _ => Err(LookupError::Refused),
    }
}

async fn answer<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, LookupError> {
    let mut response = request.send().await.map_err(|_| LookupError::Connect)?;
    if response.status() != StatusCode::OK {
        return Err(LookupError::Status(response.status().as_u16()));
    }
    let mut text = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| LookupError::Connect)? {
        if text.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(LookupError::Invalid);
        }
        text.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&text).map_err(|_| LookupError::Invalid)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use axum::Router;
    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use serde_json::{Value, json};

    use super::*;

    const HASH: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    #[derive(Clone, Default)]
    struct Fake {
        circl: Arc<Mutex<(u16, String)>>,
        bazaar: Arc<Mutex<(u16, String)>>,
        delay: Arc<Mutex<Duration>>,
        /// The complete requests: method, address, headers and body.
        requests: Arc<Mutex<Vec<String>>>,
    }

    async fn answer(State(fake): State<Fake>, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 4096).await.unwrap();
        let mut headers: Vec<_> = parts
            .headers
            .iter()
            .filter(|(name, _)| *name != "host")
            .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
            .collect();
        headers.sort();
        fake.requests.lock().unwrap().push(format!(
            "{} {} [{}] {}",
            parts.method,
            parts.uri,
            headers.join(", "),
            String::from_utf8(body.to_vec()).unwrap()
        ));
        let delay = *fake.delay.lock().unwrap();
        let (status, text) = if parts.method == "GET" {
            tokio::time::sleep(delay).await;
            fake.circl.lock().unwrap().clone()
        } else {
            fake.bazaar.lock().unwrap().clone()
        };
        (StatusCode::from_u16(status).unwrap(), text).into_response()
    }

    /// Part of the real answer of CIRCL from 2026-12-22.
    fn known(trust: u8, malicious: Option<&str>) -> Value {
        let mut answer = json!({ "FileName": "a.txt", "SHA-256": HASH.to_uppercase(),
            "hashlookup:trust": trust, "source": "RDS_2025.03.1_android.db" });
        if let Some(name) = malicious {
            answer["KnownMalicious"] = name.into();
        }
        answer
    }

    fn malware() -> Value {
        json!({ "query_status": "ok", "data": [{ "sha256_hash": HASH, "signature": "Mirai" }] })
    }

    struct Fixture {
        fake: Fake,
        url: String,
    }

    impl Fixture {
        async fn new(circl: (u16, Value), bazaar: (u16, Value)) -> Self {
            let fake = Fake::default();
            *fake.circl.lock().unwrap() = (circl.0, circl.1.to_string());
            *fake.bazaar.lock().unwrap() = (bazaar.0, bazaar.1.to_string());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let app = Router::new().fallback(answer).with_state(fake.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { fake, url }
        }

        async fn ask(&self, circl: bool, bazaar: bool, allow_permitted: bool) -> Option<ListKind> {
            let config = LookupConfig {
                circl,
                bazaar_key: bazaar.then(|| "the-key".to_owned()),
            };
            let addresses = Addresses {
                circl: self.url.clone(),
                bazaar: format!("{}/api/v1/", self.url),
            };
            let hash = HASH.parse::<Sha256Hex>().unwrap();
            let limit = Duration::from_millis(400);
            let hit = lookup_in(&addresses, &config, &hash, allow_permitted, limit).await?;
            let source = match hit.kind {
                ListKind::Allow => "CIRCL hashlookup",
                ListKind::Deny => "MalwareBazaar",
            };
            assert!(hit.note.contains(source), "{}", hit.note);
            Some(hit.kind)
        }
    }

    fn not_found() -> (u16, Value) {
        (200, json!({ "query_status": "hash_not_found" }))
    }

    #[test]
    fn the_limit_of_a_device_ends_after_one_hour() {
        let (limits, now) = (DeviceLimits::default(), Utc::now());
        let (one, two) = (DeviceId::new(), DeviceId::new());
        for _ in 0..60 {
            assert!(limits.take(one, now));
        }
        assert!(!limits.take(one, now + TimeDelta::minutes(59)));
        assert!(limits.take(two, now));
        assert!(limits.take(one, now + TimeDelta::hours(1)));
    }

    #[tokio::test]
    async fn only_the_hash_leaves_the_server() {
        let f = Fixture::new((200, known(100, None)), not_found()).await;
        assert_eq!(f.ask(true, true, true).await, Some(ListKind::Allow));
        let mut requests = f.fake.requests.lock().unwrap().clone();
        requests.sort();
        let body = format!("query=get_info&hash={HASH}");
        assert_eq!(
            requests,
            [
                format!("GET /lookup/sha256/{HASH} [accept: */*] "),
                format!(
                    "POST /api/v1/ [accept: */*, auth-key: the-key, content-length: {}, \
                     content-type: application/x-www-form-urlencoded] {body}",
                    body.len()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn a_known_malicious_file_is_not_allowed() {
        // CIRCL gives the test virus of EICAR the highest trust.
        let f = Fixture::new((200, known(100, Some("malshare.com"))), not_found()).await;
        assert_eq!(f.ask(true, true, true).await, None);
    }

    #[tokio::test]
    async fn a_file_with_low_trust_is_not_allowed() {
        for (trust, expected) in [(0, None), (50, None), (51, Some(ListKind::Allow))] {
            let f = Fixture::new((200, known(trust, None)), not_found()).await;
            assert_eq!(f.ask(true, false, true).await, expected, "{trust}");
        }
        let mut answer = known(100, None);
        answer.as_object_mut().unwrap().remove("hashlookup:trust");
        let f = Fixture::new((200, answer), not_found()).await;
        assert_eq!(f.ask(true, false, true).await, None);
    }

    #[tokio::test]
    async fn a_malware_hit_wins() {
        let f = Fixture::new((200, known(100, None)), (200, malware())).await;
        assert_eq!(f.ask(true, true, true).await, Some(ListKind::Deny));
        assert_eq!(f.ask(true, true, false).await, Some(ListKind::Deny));
        // Without permission for `allow`, the answer of CIRCL has no effect.
        assert_eq!(f.ask(true, false, false).await, None);
    }

    #[tokio::test]
    async fn an_answer_for_another_hash_is_ignored() {
        let mut circl = known(100, None);
        circl["SHA-256"] = "B".repeat(64).into();
        let mut bazaar = malware();
        bazaar["data"][0]["sha256_hash"] = "b".repeat(64).into();
        let f = Fixture::new((200, circl), (200, bazaar)).await;
        assert_eq!(f.ask(true, false, true).await, None);
        assert_eq!(f.ask(false, true, true).await, None);
    }

    #[tokio::test]
    async fn a_source_without_an_answer_permits_nothing() {
        for bazaar in [
            (401, json!({ "error": "Unauthorized" })),
            (200, json!({ "query_status": "user_blacklisted" })),
            (200, json!("x")),
        ] {
            let f = Fixture::new((200, known(100, None)), bazaar).await;
            assert_eq!(f.ask(true, true, true).await, None);
        }
    }

    #[tokio::test]
    async fn a_slow_or_large_answer_is_no_hit() {
        let mut large = known(100, None);
        large["FileName"] = "x".repeat(MAX_ANSWER_BYTES).into();
        let f = Fixture::new((200, large), not_found()).await;
        assert_eq!(f.ask(true, false, true).await, None);

        let f = Fixture::new((200, known(100, None)), (200, malware())).await;
        *f.fake.delay.lock().unwrap() = Duration::from_secs(20);
        let start = Instant::now();
        // The answer of the fast source stays valid.
        assert_eq!(f.ask(true, true, true).await, Some(ListKind::Deny));
        assert_eq!(f.ask(true, false, true).await, None);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn sources_that_are_off_get_no_request() {
        let f = Fixture::new((200, known(100, None)), (200, malware())).await;
        assert_eq!(f.ask(false, false, true).await, None);
        assert_eq!(*f.fake.requests.lock().unwrap(), [] as [String; 0]);
        // CIRCL can only allow a file, so there is no question without that permission.
        assert_eq!(f.ask(true, false, false).await, None);
        assert_eq!(*f.fake.requests.lock().unwrap(), [] as [String; 0]);
    }
}
