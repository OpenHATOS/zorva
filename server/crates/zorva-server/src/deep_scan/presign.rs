//! AWS Signature Version 4 query presigner for an S3-compatible object store.
//!
//! Uses `ring` for HMAC-SHA256 and SHA-256. Only the query presign flow is
//! implemented, because the server never reads or writes sample objects.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use ring::digest::{SHA256, digest};
use ring::hmac;
use zorva_core::deep_scan::{PRESIGN_TTL_SECS, PresignedRequest, Sha256Hex};

/// How the bucket is addressed in the request URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Addressing {
    /// Bucket name in the URL path (`/bucket/key`).
    Path,
    /// Bucket name in the host (`bucket.host/key`).
    VirtualHost,
}

/// Target object store bucket and credential for presigning.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Target {
    /// Endpoint origin, for example `https://s3.example.org` or `http://127.0.0.1:39000`.
    pub endpoint: String,
    /// Signing region, for example `auto` or `us-east-1`.
    pub region: String,
    /// Bucket name.
    pub bucket: String,
    /// Addressing style.
    pub addressing: Addressing,
    /// Access key identifier.
    pub access_key_id: String,
    /// Secret access key; redacted in `Debug`.
    pub secret_access_key: String,
}

impl fmt::Debug for S3Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Target")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("addressing", &self.addressing)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn encode_path(key: &str) -> String {
    key.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = digest(&SHA256, data);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, data).as_ref().to_vec()
}

fn signing_key(secret: &str, date: &str, region: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

struct TargetUrl {
    scheme: String,
    host: String,
    canonical_uri: String,
}

fn target_url(target: &S3Target, key: &str) -> TargetUrl {
    let parsed = reqwest::Url::parse(&target.endpoint).expect("validated object store endpoint");
    let scheme = parsed.scheme().to_owned();
    let hostname = parsed.host_str().unwrap_or_default().to_owned();
    let port = parsed.port();
    let origin_host = match port {
        Some(port) => format!("{hostname}:{port}"),
        None => hostname.clone(),
    };
    let encoded_key = encode_path(key);
    match target.addressing {
        Addressing::Path => TargetUrl {
            scheme,
            host: origin_host,
            canonical_uri: format!("/{}/{}", percent_encode(&target.bucket), encoded_key),
        },
        Addressing::VirtualHost => {
            let host = match port {
                Some(port) => format!("{}.{}:{port}", target.bucket, hostname),
                None => format!("{}.{hostname}", target.bucket),
            };
            TargetUrl {
                scheme,
                host,
                canonical_uri: format!("/{encoded_key}"),
            }
        }
    }
}

/// Builds the canonical header block and the signed header list.
///
/// `SigV4` needs both sorted by lowercase header name. The block ends with a newline.
fn canonical_headers(host: &str, extra_headers: &[(&str, String)]) -> (String, String) {
    let mut headers: Vec<(String, &str)> = vec![("host".to_owned(), host)];
    headers.extend(
        extra_headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str())),
    );
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let block = headers
        .iter()
        .fold(String::new(), |mut block, (name, value)| {
            use std::fmt::Write as _;
            let _ = writeln!(block, "{name}:{}", value.trim());
            block
        });
    let names = headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    (block, names)
}

fn presign(
    target: &S3Target,
    method: &str,
    key: &str,
    extra_headers: &[(&str, String)],
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> PresignedRequest {
    let TargetUrl {
        scheme,
        host,
        canonical_uri,
    } = target_url(target, key);
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date = now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date}/{}/s3/aws4_request", target.region);

    let (canonical_headers, signed_headers) = canonical_headers(&host, extra_headers);

    let mut query: Vec<(String, String)> = vec![
        ("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()),
        (
            "X-Amz-Credential".into(),
            format!("{}/{credential_scope}", target.access_key_id),
        ),
        ("X-Amz-Date".into(), amz_date.clone()),
        ("X-Amz-Expires".into(), ttl_secs.to_string()),
        ("X-Amz-SignedHeaders".into(), signed_headers.clone()),
    ];
    query.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_query = query
        .iter()
        .map(|(name, value)| format!("{}={}", percent_encode(name), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key_bytes = signing_key(&target.secret_access_key, &date, &target.region);
    let signature = hmac_sha256(&key_bytes, string_to_sign.as_bytes());
    let mut signature_hex = String::with_capacity(64);
    for byte in signature {
        use std::fmt::Write as _;
        let _ = write!(signature_hex, "{byte:02x}");
    }

    let url = format!(
        "{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature_hex}"
    );
    let mut headers = BTreeMap::new();
    for (name, value) in extra_headers {
        headers.insert((*name).to_owned(), value.clone());
    }
    PresignedRequest {
        method: method.to_owned(),
        url,
        headers,
        expires_at: now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(i64::MAX)),
    }
}

/// Presigns a `GET` request for an object key.
#[must_use]
pub fn presign_get(
    target: &S3Target,
    key: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> PresignedRequest {
    presign(target, "GET", key, &[], now, ttl_secs)
}

/// Presigns a `DELETE` request for an object key, clamped to the maximum presign lifetime.
#[must_use]
pub fn presign_delete(
    target: &S3Target,
    key: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> PresignedRequest {
    presign(
        target,
        "DELETE",
        key,
        &[],
        now,
        ttl_secs.min(PRESIGN_TTL_SECS),
    )
}

/// Presigns a `PUT` request for an object key.
///
/// Signs `content-length`, `content-type` and `x-amz-checksum-sha256`, and
/// clamps the lifetime to the maximum presign lifetime.
#[must_use]
pub fn presign_put(
    target: &S3Target,
    key: &str,
    content_length: u64,
    checksum_sha256_b64: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> PresignedRequest {
    presign(
        target,
        "PUT",
        key,
        &[
            ("content-length", content_length.to_string()),
            ("content-type", "application/octet-stream".to_owned()),
            ("x-amz-checksum-sha256", checksum_sha256_b64.to_owned()),
        ],
        now,
        ttl_secs.min(PRESIGN_TTL_SECS),
    )
}

/// Presigns a `PUT` request for an analysis artifact.
///
/// The analysis service creates the artifact, so the URL signs the content type only.
#[must_use]
pub fn presign_put_artifact(
    target: &S3Target,
    key: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> PresignedRequest {
    presign(
        target,
        "PUT",
        key,
        &[("content-type", "application/octet-stream".to_owned())],
        now,
        ttl_secs.min(PRESIGN_TTL_SECS),
    )
}

/// Value of one lowercase hexadecimal digit. [`Sha256Hex`] holds only such digits.
fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        _ => byte.wrapping_sub(b'a').wrapping_add(10),
    }
}

/// Encodes a hexadecimal SHA-256 digest as standard Base64.
#[must_use]
pub fn sha256_hex_to_b64(hash: &Sha256Hex) -> String {
    let (pairs, _) = hash.as_str().as_bytes().as_chunks::<2>();
    let bytes: Vec<u8> = pairs
        .iter()
        .map(|[high, low]| (hex_digit(*high) << 4) | hex_digit(*low))
        .collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap()
    }

    fn path_target() -> S3Target {
        S3Target {
            endpoint: "http://127.0.0.1:39000".into(),
            region: "auto".into(),
            bucket: "spike".into(),
            addressing: Addressing::Path,
            access_key_id: "GKEXAMPLE".into(),
            secret_access_key: "SECRET".into(),
        }
    }

    #[test]
    fn matches_the_aws_documented_query_presign_example() {
        let t = S3Target {
            endpoint: "https://s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            addressing: Addressing::VirtualHost,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        };
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let r = presign_get(&t, "test.txt", now, 86_400);
        assert!(
            r.url
                .starts_with("https://examplebucket.s3.amazonaws.com/test.txt?")
        );
        assert!(r.url.ends_with(
            "X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        ));
    }

    #[test]
    fn put_signs_length_type_and_checksum() {
        let r = presign_put(
            &path_target(),
            "samples/ab.age",
            1200,
            "q83vEjRWeJA=",
            fixed_now(),
            900,
        );
        assert_eq!(r.method, "PUT");
        assert!(r.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bx-amz-checksum-sha256"
        ));
        assert_eq!(r.headers["content-length"], "1200");
        assert_eq!(r.headers["content-type"], "application/octet-stream");
        assert_eq!(r.headers["x-amz-checksum-sha256"], "q83vEjRWeJA=");
        assert_eq!(r.expires_at, fixed_now() + Duration::seconds(900));
    }

    #[test]
    fn path_style_puts_bucket_in_path_and_keeps_port() {
        let r = presign_get(&path_target(), "samples/a b.age", fixed_now(), 60);
        assert!(
            r.url
                .starts_with("http://127.0.0.1:39000/spike/samples/a%20b.age?")
        );
    }

    #[test]
    fn canonical_headers_are_sorted_by_name_and_trimmed() {
        let (block, names) = canonical_headers(
            "h:1",
            &[
                ("x-amz-checksum-sha256", "abc=".to_owned()),
                ("Content-Type", " application/octet-stream ".to_owned()),
                ("content-length", "12".to_owned()),
            ],
        );
        assert_eq!(
            block,
            "content-length:12\ncontent-type:application/octet-stream\nhost:h:1\nx-amz-checksum-sha256:abc=\n"
        );
        assert_eq!(
            names,
            "content-length;content-type;host;x-amz-checksum-sha256"
        );
    }

    #[test]
    fn checksum_header_is_the_base64_of_the_digest_bytes() {
        let hash: Sha256Hex = format!("00ff10{}", "ab".repeat(29)).parse().unwrap();
        assert_eq!(
            sha256_hex_to_b64(&hash),
            base64::engine::general_purpose::STANDARD
                .encode([&[0x00, 0xff, 0x10][..], &[0xab; 29][..]].concat())
        );
    }

    #[test]
    fn debug_output_hides_the_secret() {
        assert!(!format!("{:?}", path_target()).contains("SECRET"));
    }
}
