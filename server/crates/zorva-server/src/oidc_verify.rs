//! Pure-`ring` OIDC ID-token signature, JWKS, and claim verification (RFC-0008, #146).
//!
//! Uses only crates already vetted in `server/Cargo.lock` (`ring`, `base64`, `serde_json`,
//! `reqwest`) so the server carries zero unvetted OIDC dependencies and no `RUSTSEC-2023-0071`
//! exposure. Verifies `RS256`, `ES256`, `ES384`, and `EdDSA` ID tokens against provider JWKS,
//! enforces `iss`, `sub`, `aud`, `azp`, `exp`, bounded `iat`, and `nonce`, and supports
//! key-rotation refresh when an unknown `kid` is encountered.

use crate::ApiError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ring::signature;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

const JWKS_RESPONSE_LIMIT: usize = 512 * 1024;
const JWKS_CACHE_TTL_SECS: i64 = 300;
/// Maximum allowed clock skew in seconds for `exp` and future `iat`.
pub(crate) const CLOCK_SKEW_SECS: i64 = 60;
/// Maximum age in seconds of an ID token's `iat` claim (10 minutes).
pub(crate) const MAX_IAT_AGE_SECS: i64 = 600;

/// Verified identity claims extracted from an OIDC ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedIdToken {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
}

/// Parameters required to validate an OIDC ID token.
#[derive(Debug, Clone)]
pub(crate) struct IdTokenValidation<'a> {
    pub expected_issuer: &'a str,
    pub expected_client_id: &'a str,
    pub expected_nonce: &'a str,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    One(String),
    Many(Vec<String>),
}

impl AudienceClaim {
    fn as_vec(&self) -> Vec<&str> {
        match self {
            Self::One(s) => vec![s.as_str()],
            Self::Many(list) => list.iter().map(String::as_str).collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<AudienceClaim>,
    azp: Option<String>,
    exp: Option<i64>,
    iat: Option<i64>,
    nonce: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    name: Option<String>,
}

/// JSON Web Key subset required for OIDC ID-token signature verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    // RSA public modulus & exponent (base64url, unsigned big-endian)
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    // EC / OKP curve & coordinates (base64url)
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

/// JSON Web Key Set document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    issuer: Option<String>,
    jwks_uri: String,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<Jwk>,
    fetched_at: DateTime<Utc>,
}

/// In-memory cache of fetched provider JWKS keyed by `(issuer, explicit_jwks_url)`.
#[derive(Debug, Default)]
pub(crate) struct JwksCache {
    entries: RwLock<HashMap<String, CachedJwks>>,
}

impl JwksCache {
    #[must_use]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    async fn get_cached(&self, cache_key: &str, now: DateTime<Utc>) -> Option<CachedJwks> {
        let guard = self.entries.read().await;
        guard
            .get(cache_key)
            .filter(|entry| (now - entry.fetched_at).num_seconds() < JWKS_CACHE_TTL_SECS)
            .cloned()
    }

    async fn put_cached(&self, cache_key: String, entry: CachedJwks) {
        self.entries.write().await.insert(cache_key, entry);
    }
}

/// Verifies an OIDC ID token using cached provider JWKS, refreshing once on unknown `kid`
/// to support live signing-key rotation.
pub(crate) async fn verify_id_token_with_jwks(
    client: &reqwest::Client,
    cache: &JwksCache,
    configured_issuer: &str,
    explicit_jwks_url: Option<&str>,
    id_token: &str,
    validation: &IdTokenValidation<'_>,
) -> Result<VerifiedIdToken, ApiError> {
    let (header, _, _, _) = split_and_parse_jwt(id_token)?;
    let cache_key = format!(
        "{}|{}",
        configured_issuer,
        explicit_jwks_url.unwrap_or_default()
    );

    if let Some(cached) = cache.get_cached(&cache_key, validation.now).await
        && has_matching_key(&cached.keys, &header)
    {
        return verify_id_token_against_keys(id_token, &cached.keys, validation);
    }

    // Cache miss or unknown `kid`: fetch fresh JWKS (or discover jwks_uri from issuer).
    let jwks_uri = match explicit_jwks_url {
        Some(uri) => uri.to_owned(),
        None => discover_jwks_uri(client, configured_issuer).await?,
    };
    validate_https_or_loopback(&jwks_uri)?;
    let jwks = fetch_jwks(client, &jwks_uri).await?;
    cache
        .put_cached(
            cache_key,
            CachedJwks {
                keys: jwks.keys.clone(),
                fetched_at: validation.now,
            },
        )
        .await;

    verify_id_token_against_keys(id_token, &jwks.keys, validation)
}

/// Verifies a raw compact JWT ID token against an explicit slice of JWKs and claim constraints.
pub(crate) fn verify_id_token_against_keys(
    id_token: &str,
    keys: &[Jwk],
    validation: &IdTokenValidation<'_>,
) -> Result<VerifiedIdToken, ApiError> {
    let (header, claims, signing_input, sig_bytes) = split_and_parse_jwt(id_token)?;
    if header.alg == "none" || !matches!(header.alg.as_str(), "RS256" | "ES256" | "ES384" | "EdDSA")
    {
        return Err(ApiError::Unauthorized(format!(
            "unsupported OIDC ID-token algorithm '{}'",
            header.alg
        )));
    }

    let candidates: Vec<&Jwk> = keys
        .iter()
        .filter(|jwk| jwk_matches_header(jwk, &header))
        .collect();
    if candidates.is_empty() {
        return Err(ApiError::Unauthorized(
            "no matching signing key in OIDC JWKS".to_owned(),
        ));
    }

    let mut verified = false;
    for jwk in candidates {
        if verify_signature_with_jwk(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes).is_ok()
        {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(ApiError::Unauthorized(
            "OIDC ID-token signature verification failed".to_owned(),
        ));
    }

    validate_claims(claims, validation)
}

fn split_and_parse_jwt(id_token: &str) -> Result<(JwtHeader, JwtClaims, &str, Vec<u8>), ApiError> {
    let mut parts = id_token.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| ApiError::Unauthorized("malformed OIDC ID token".to_owned()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| ApiError::Unauthorized("malformed OIDC ID token".to_owned()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| ApiError::Unauthorized("malformed OIDC ID token".to_owned()))?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(ApiError::Unauthorized("malformed OIDC ID token".to_owned()));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC ID-token header".to_owned()))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC ID-token payload".to_owned()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC ID-token signature".to_owned()))?;

    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC ID-token header JSON".to_owned()))?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC ID-token claims JSON".to_owned()))?;

    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &id_token[..signing_input_len];
    Ok((header, claims, signing_input, sig_bytes))
}

fn validate_claims(
    claims: JwtClaims,
    validation: &IdTokenValidation<'_>,
) -> Result<VerifiedIdToken, ApiError> {
    let issuer = claims
        .iss
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC ID token missing iss claim".to_owned()))?;
    if issuer != validation.expected_issuer {
        return Err(ApiError::Unauthorized(
            "OIDC ID token issuer does not match configured issuer".to_owned(),
        ));
    }

    let subject = claims
        .sub
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC ID token missing sub claim".to_owned()))?;

    let aud = claims
        .aud
        .ok_or_else(|| ApiError::Unauthorized("OIDC ID token missing aud claim".to_owned()))?;
    let audiences = aud.as_vec();
    if audiences.is_empty() || !audiences.contains(&validation.expected_client_id) {
        return Err(ApiError::Unauthorized(
            "OIDC ID token audience does not include client_id".to_owned(),
        ));
    }

    if (audiences.len() > 1 || claims.azp.is_some())
        && claims.azp.as_deref() != Some(validation.expected_client_id)
    {
        return Err(ApiError::Unauthorized(
            "OIDC ID token azp claim does not match client_id".to_owned(),
        ));
    }

    let now_ts = validation.now.timestamp();
    let exp = claims
        .exp
        .ok_or_else(|| ApiError::Unauthorized("OIDC ID token missing exp claim".to_owned()))?;
    if exp <= now_ts - CLOCK_SKEW_SECS {
        return Err(ApiError::Unauthorized("OIDC ID token expired".to_owned()));
    }

    let iat = claims
        .iat
        .ok_or_else(|| ApiError::Unauthorized("OIDC ID token missing iat claim".to_owned()))?;
    if iat > now_ts + CLOCK_SKEW_SECS {
        return Err(ApiError::Unauthorized(
            "OIDC ID token iat is in the future".to_owned(),
        ));
    }
    if now_ts - iat > MAX_IAT_AGE_SECS {
        return Err(ApiError::Unauthorized(
            "OIDC ID token issue time exceeds maximum allowed age".to_owned(),
        ));
    }

    if claims.nonce.as_deref() != Some(validation.expected_nonce) {
        return Err(ApiError::Unauthorized(
            "OIDC ID token nonce mismatch".to_owned(),
        ));
    }

    Ok(VerifiedIdToken {
        issuer,
        subject,
        email: claims.email,
        email_verified: claims.email_verified,
        name: claims.name,
    })
}

fn has_matching_key(keys: &[Jwk], header: &JwtHeader) -> bool {
    keys.iter().any(|jwk| jwk_matches_header(jwk, header))
}

fn jwk_matches_header(jwk: &Jwk, header: &JwtHeader) -> bool {
    if let Some(key_use) = jwk.key_use.as_deref()
        && key_use != "sig"
    {
        return false;
    }
    if let Some(jwk_alg) = jwk.alg.as_deref()
        && jwk_alg != header.alg
    {
        return false;
    }
    if let Some(header_kid) = header.kid.as_deref()
        && jwk.kid.as_deref() != Some(header_kid)
    {
        return false;
    }
    match header.alg.as_str() {
        "RS256" => jwk.kty == "RSA",
        "ES256" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-256"),
        "ES384" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-384"),
        "EdDSA" => jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"),
        _ => false,
    }
}

fn verify_signature_with_jwk(
    alg: &str,
    jwk: &Jwk,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), ()> {
    match alg {
        "RS256" => {
            let n = URL_SAFE_NO_PAD
                .decode(jwk.n.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            let e = URL_SAFE_NO_PAD
                .decode(jwk.e.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            let der = encode_rsa_pkcs1_public_key_der(&n, &e);
            signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, der)
                .verify(signing_input, sig_bytes)
                .map_err(|_| ())
        }
        "ES256" => {
            let x = URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            let y = URL_SAFE_NO_PAD
                .decode(jwk.y.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            if x.len() != 32 || y.len() != 32 {
                return Err(());
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, uncompressed)
                .verify(signing_input, sig_bytes)
                .map_err(|_| ())
        }
        "ES384" => {
            let x = URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            let y = URL_SAFE_NO_PAD
                .decode(jwk.y.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            if x.len() != 48 || y.len() != 48 {
                return Err(());
            }
            let mut uncompressed = Vec::with_capacity(97);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, uncompressed)
                .verify(signing_input, sig_bytes)
                .map_err(|_| ())
        }
        "EdDSA" => {
            let x = URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or(())?)
                .map_err(|_| ())?;
            if x.len() != 32 {
                return Err(());
            }
            signature::UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(signing_input, sig_bytes)
                .map_err(|_| ())
        }
        _ => Err(()),
    }
}

/// DER-encodes an unsigned big-endian RSA `(n, e)` pair as PKCS#1 `RSAPublicKey`
/// (`SEQUENCE { INTEGER n, INTEGER e }`) for `ring::signature::RSA_PKCS1_2048_8192_SHA256`.
fn encode_rsa_pkcs1_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq_body = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_positive_integer(&mut seq_body, n);
    push_der_positive_integer(&mut seq_body, e);
    let mut out = Vec::with_capacity(seq_body.len() + 6);
    out.push(0x30); // SEQUENCE
    push_der_length(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    out
}

fn push_der_positive_integer(out: &mut Vec<u8>, unsigned_be: &[u8]) {
    let trimmed = match unsigned_be.iter().position(|b| *b != 0) {
        Some(idx) => &unsigned_be[idx..],
        None => &[0u8],
    };
    let needs_pad = trimmed[0] & 0x80 != 0;
    out.push(0x02); // INTEGER
    push_der_length(out, trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x82);
        out.push(u8::try_from((len >> 8) & 0xff).unwrap_or(0));
        out.push(u8::try_from(len & 0xff).unwrap_or(0));
    }
}

fn validate_https_or_loopback(endpoint: &str) -> Result<(), ApiError> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC endpoint URL".to_owned()))?;
    let loopback = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
    {
        return Err(ApiError::Unauthorized(
            "OIDC discovery/JWKS URL requires HTTPS except on loopback".to_owned(),
        ));
    }
    Ok(())
}

async fn discover_jwks_uri(
    client: &reqwest::Client,
    configured_issuer: &str,
) -> Result<String, ApiError> {
    let base = configured_issuer.trim_end_matches('/');
    let discovery_url = format!("{base}/.well-known/openid-configuration");
    validate_https_or_loopback(&discovery_url)?;
    let resp = client
        .get(&discovery_url)
        .send()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC discovery request failed".to_owned()))?;
    if !resp.status().is_success() {
        return Err(ApiError::Unauthorized(
            "OIDC discovery endpoint rejected request".to_owned(),
        ));
    }
    let doc: OidcDiscoveryDocument = read_bounded_json(resp).await?;
    if let Some(doc_issuer) = doc.issuer.as_deref()
        && doc_issuer != configured_issuer
    {
        return Err(ApiError::Unauthorized(
            "OIDC discovery issuer does not match configured issuer".to_owned(),
        ));
    }
    Ok(doc.jwks_uri)
}

async fn fetch_jwks(client: &reqwest::Client, jwks_uri: &str) -> Result<JwkSet, ApiError> {
    let resp = client
        .get(jwks_uri)
        .send()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC JWKS fetch failed".to_owned()))?;
    if !resp.status().is_success() {
        return Err(ApiError::Unauthorized(
            "OIDC JWKS endpoint rejected request".to_owned(),
        ));
    }
    read_bounded_json(resp).await
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, ApiError> {
    if response
        .content_length()
        .is_some_and(|len| len > JWKS_RESPONSE_LIMIT as u64)
    {
        return Err(ApiError::Unauthorized(
            "OIDC JWKS response is too large".to_owned(),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ApiError::Unauthorized("OIDC JWKS read failed".to_owned()))?
    {
        if chunk.len() > JWKS_RESPONSE_LIMIT.saturating_sub(body.len()) {
            return Err(ApiError::Unauthorized(
                "OIDC JWKS response is too large".to_owned(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|_| ApiError::Unauthorized("invalid OIDC JWKS JSON".to_owned()))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::{Jwk, JwkSet};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    };

    /// Test Ed25519 OIDC signing key pair with JWK export and compact JWT signing.
    pub(crate) struct TestEd25519OidcKey {
        pub kid: String,
        keypair: Ed25519KeyPair,
    }

    impl TestEd25519OidcKey {
        pub(crate) fn generate(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 pkcs8");
            let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 keypair");
            Self {
                kid: kid.to_owned(),
                keypair,
            }
        }

        pub(crate) fn jwk(&self) -> Jwk {
            Jwk {
                kty: "OKP".to_owned(),
                kid: Some(self.kid.clone()),
                key_use: Some("sig".to_owned()),
                alg: Some("EdDSA".to_owned()),
                n: None,
                e: None,
                crv: Some("Ed25519".to_owned()),
                x: Some(URL_SAFE_NO_PAD.encode(self.keypair.public_key().as_ref())),
                y: None,
            }
        }

        pub(crate) fn jwks(&self) -> JwkSet {
            JwkSet {
                keys: vec![self.jwk()],
            }
        }

        pub(crate) fn sign_jwt(&self, claims: &serde_json::Value) -> String {
            let header = serde_json::json!({
                "alg": "EdDSA",
                "typ": "JWT",
                "kid": self.kid,
            });
            let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let signing_input = format!("{header_b64}.{payload_b64}");
            let sig = self.keypair.sign(signing_input.as_bytes());
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
            format!("{signing_input}.{sig_b64}")
        }
    }

    /// Test ES256 (P-256) OIDC signing key pair with JWK export and compact JWT signing.
    pub(crate) struct TestEs256OidcKey {
        pub kid: String,
        keypair: EcdsaKeyPair,
    }

    impl TestEs256OidcKey {
        pub(crate) fn generate(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("es256 pkcs8");
            let keypair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .expect("es256 keypair");
            Self {
                kid: kid.to_owned(),
                keypair,
            }
        }

        pub(crate) fn jwk(&self) -> Jwk {
            let pub_bytes = self.keypair.public_key().as_ref();
            assert_eq!(pub_bytes.len(), 65);
            assert_eq!(pub_bytes[0], 0x04);
            Jwk {
                kty: "EC".to_owned(),
                kid: Some(self.kid.clone()),
                key_use: Some("sig".to_owned()),
                alg: Some("ES256".to_owned()),
                n: None,
                e: None,
                crv: Some("P-256".to_owned()),
                x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
                y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
            }
        }

        pub(crate) fn sign_jwt(&self, claims: &serde_json::Value) -> String {
            let rng = SystemRandom::new();
            let header = serde_json::json!({
                "alg": "ES256",
                "typ": "JWT",
                "kid": self.kid,
            });
            let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let signing_input = format!("{header_b64}.{payload_b64}");
            let sig = self.keypair.sign(&rng, signing_input.as_bytes()).unwrap();
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
            format!("{signing_input}.{sig_b64}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{TestEd25519OidcKey, TestEs256OidcKey};
    use super::*;
    use axum::{Json, Router, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn verifies_eddsa_and_es256_tokens_and_rejects_bad_claims_or_tampered_sigs() {
        let now = Utc::now();
        let validation = IdTokenValidation {
            expected_issuer: "https://idp.example.test",
            expected_client_id: "zorva-console",
            expected_nonce: "nonce-123",
            now,
        };

        let ed_key = TestEd25519OidcKey::generate("ed-1");
        let p256_key = TestEs256OidcKey::generate("ec-1");
        let jwks = vec![ed_key.jwk(), p256_key.jwk()];

        let valid_claims = serde_json::json!({
            "iss": "https://idp.example.test",
            "sub": "user-42",
            "aud": "zorva-console",
            "exp": now.timestamp() + 300,
            "iat": now.timestamp() - 5,
            "nonce": "nonce-123",
            "email": "alice@example.test",
            "email_verified": true,
        });

        let ed_token = ed_key.sign_jwt(&valid_claims);
        let verified_ed = verify_id_token_against_keys(&ed_token, &jwks, &validation).unwrap();
        assert_eq!(verified_ed.subject, "user-42");

        let p256_token = p256_key.sign_jwt(&valid_claims);
        let verified_p256 = verify_id_token_against_keys(&p256_token, &jwks, &validation).unwrap();
        assert_eq!(verified_p256.subject, "user-42");

        // Tampered signature rejected
        let mut tampered = p256_token.clone();
        tampered.pop();
        tampered.push(if p256_token.ends_with('A') { 'B' } else { 'A' });
        assert!(verify_id_token_against_keys(&tampered, &jwks, &validation).is_err());

        // alg=none rejected
        let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let none_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap());
        let none_tok = format!("{none_hdr}.{none_payload}.sig");
        assert!(verify_id_token_against_keys(&none_tok, &jwks, &validation).is_err());

        // Bad issuer, bad audience, missing/wrong azp with multi-aud, expired, stale iat, bad nonce
        let invalid_cases = [
            serde_json::json!({"iss": "https://evil.example.test", "sub": "u", "aud": "zorva-console", "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": "other-client", "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": ["zorva-console", "extra"], "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": ["zorva-console", "extra"], "azp": "extra", "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": "zorva-console", "exp": now.timestamp() - 120, "iat": now.timestamp() - 200, "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": "zorva-console", "exp": now.timestamp() + 300, "iat": now.timestamp() - 700, "nonce": "nonce-123"}),
            serde_json::json!({"iss": "https://idp.example.test", "sub": "u", "aud": "zorva-console", "exp": now.timestamp() + 300, "iat": now.timestamp(), "nonce": "wrong-nonce"}),
        ];
        for case in invalid_cases {
            let tok = ed_key.sign_jwt(&case);
            assert!(
                verify_id_token_against_keys(&tok, &jwks, &validation).is_err(),
                "expected rejection for claims: {case}"
            );
        }

        // Multi-audience WITH matching azp succeeds
        let multi_aud_ok = serde_json::json!({
            "iss": "https://idp.example.test",
            "sub": "user-42",
            "aud": ["zorva-console", "other-service"],
            "azp": "zorva-console",
            "exp": now.timestamp() + 300,
            "iat": now.timestamp(),
            "nonce": "nonce-123",
        });
        let tok_ok = ed_key.sign_jwt(&multi_aud_ok);
        assert!(verify_id_token_against_keys(&tok_ok, &jwks, &validation).is_ok());
    }

    #[tokio::test]
    async fn jwks_cache_refreshes_on_key_rotation() {
        let key1 = Arc::new(TestEd25519OidcKey::generate("kid-v1"));
        let key2 = Arc::new(TestEd25519OidcKey::generate("kid-v2"));
        let phase = Arc::new(AtomicUsize::new(1));

        let k1 = Arc::clone(&key1);
        let k2 = Arc::clone(&key2);
        let p = Arc::clone(&phase);
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let k1 = Arc::clone(&k1);
                let k2 = Arc::clone(&k2);
                let p = Arc::clone(&p);
                async move {
                    if p.load(Ordering::SeqCst) == 1 {
                        Json(k1.jwks())
                    } else {
                        Json(k2.jwks())
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let issuer = format!("http://{addr}");
        let jwks_url = format!("http://{addr}/jwks");
        let client = reqwest::Client::new();
        let cache = JwksCache::new();
        let now = Utc::now();
        let validation = IdTokenValidation {
            expected_issuer: &issuer,
            expected_client_id: "client-a",
            expected_nonce: "n-1",
            now,
        };
        let claims = serde_json::json!({
            "iss": issuer,
            "sub": "sub-1",
            "aud": "client-a",
            "exp": now.timestamp() + 300,
            "iat": now.timestamp(),
            "nonce": "n-1",
        });

        let tok1 = key1.sign_jwt(&claims);
        assert!(
            verify_id_token_with_jwks(
                &client,
                &cache,
                &issuer,
                Some(&jwks_url),
                &tok1,
                &validation
            )
            .await
            .is_ok()
        );

        // Rotate signing key to kid-v2; unknown kid triggers cache refresh.
        phase.store(2, Ordering::SeqCst);
        let tok2 = key2.sign_jwt(&claims);
        assert!(
            verify_id_token_with_jwks(
                &client,
                &cache,
                &issuer,
                Some(&jwks_url),
                &tok2,
                &validation
            )
            .await
            .is_ok()
        );
    }
}
