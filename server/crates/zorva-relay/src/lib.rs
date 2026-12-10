//! Stateless Rust encrypted `WireGuard` relay and STUN service (`zorva-relay`).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::Utc;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
pub use zorva_core::relay::{RelayFrame, RelayRegisterRequest};
use zorva_core::relay::{RelayTicketSigner, valid_relay_key, valid_relay_payload};

const MAX_MAILBOXES: usize = 512;
const MAX_QUEUED_FRAMES: usize = 32;

#[derive(Debug)]
struct Mailbox {
    expires_at: i64,
    frames: VecDeque<RelayFrame>,
}

/// Shared relay state tracking individually authenticated peer mailboxes.
#[derive(Debug, Clone, Default)]
pub struct RelayState {
    signer: Option<RelayTicketSigner>,
    mailboxes: Arc<RwLock<HashMap<String, Mailbox>>>,
}

impl RelayState {
    /// Creates a relay with the shared ticket signing key. Without one, only health checks work.
    #[must_use]
    pub fn new(signer: Option<RelayTicketSigner>) -> Self {
        Self {
            signer,
            ..Self::default()
        }
    }

    fn authorized(&self, headers: &HeaderMap, peer: &str, now: i64) -> Option<i64> {
        let token = headers.get("x-relay-token")?.to_str().ok()?;
        self.signer.as_ref()?.verify(peer, token, now)
    }
}

/// Builds the `zorva-relay` HTTP relay router.
pub fn build_relay_router(state: RelayState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/relay/v1/register", post(register_peer))
        .route("/relay/v1/send", post(forward_frame))
        .route("/relay/v1/recv/{pubkey}", get(drain_frames))
        .layer(axum::extract::DefaultBodyLimit::max(8192))
        .with_state(state)
}

async fn register_peer(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(req): Json<RelayRegisterRequest>,
) -> StatusCode {
    let now = Utc::now().timestamp();
    let Some(expires_at) = state.authorized(&headers, &req.wireguard_pubkey, now) else {
        return StatusCode::UNAUTHORIZED;
    };
    let mut mailboxes = state.mailboxes.write().await;
    mailboxes.retain(|_, mailbox| mailbox.expires_at > now);
    if let Some(existing) = mailboxes.get_mut(&req.wireguard_pubkey) {
        existing.expires_at = existing.expires_at.max(expires_at);
    } else if mailboxes.len() >= MAX_MAILBOXES {
        return StatusCode::SERVICE_UNAVAILABLE;
    } else {
        mailboxes.insert(
            req.wireguard_pubkey,
            Mailbox {
                expires_at,
                frames: VecDeque::new(),
            },
        );
    }
    StatusCode::OK
}

async fn forward_frame(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(frame): Json<RelayFrame>,
) -> StatusCode {
    let now = Utc::now().timestamp();
    if state
        .authorized(&headers, &frame.from_pubkey, now)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED;
    }
    if !valid_relay_key(&frame.to_pubkey) || !valid_relay_payload(&frame.ciphertext_b64) {
        return StatusCode::BAD_REQUEST;
    }
    let mut guard = state.mailboxes.write().await;
    if guard
        .get(&frame.from_pubkey)
        .is_none_or(|mailbox| mailbox.expires_at <= now)
    {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(dest) = guard
        .get_mut(&frame.to_pubkey)
        .filter(|mailbox| mailbox.expires_at > now)
    else {
        return StatusCode::NOT_FOUND;
    };
    if dest.frames.len() >= MAX_QUEUED_FRAMES {
        dest.frames.pop_front();
    }
    dest.frames.push_back(frame);
    StatusCode::ACCEPTED
}

async fn drain_frames(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
) -> Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<Vec<RelayFrame>>,
    ),
    StatusCode,
> {
    let now = Utc::now().timestamp();
    if state.authorized(&headers, &pubkey, now).is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut guard = state.mailboxes.write().await;
    let mailbox = guard
        .get_mut(&pubkey)
        .filter(|mailbox| mailbox.expires_at > now)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(mailbox.frames.drain(..).collect()),
    ))
}

/// Formats a minimal RFC 5389 STUN Binding Response (`XOR-MAPPED-ADDRESS`) for IPv4 peers.
#[must_use]
pub fn format_stun_binding_response(tx_id: &[u8; 12], peer: SocketAddr) -> Option<Vec<u8>> {
    let SocketAddr::V4(v4) = peer else {
        return None;
    };
    let mut out = Vec::with_capacity(32);
    // Message Type: Binding Success Response (0x0101), Length: 12 bytes
    out.extend_from_slice(&0x0101_u16.to_be_bytes());
    out.extend_from_slice(&12_u16.to_be_bytes());
    // Magic Cookie: 0x2112A442
    let cookie: u32 = 0x2112_A442;
    out.extend_from_slice(&cookie.to_be_bytes());
    out.extend_from_slice(tx_id);
    // Attribute: XOR-MAPPED-ADDRESS (0x0020), length 8
    out.extend_from_slice(&0x0020_u16.to_be_bytes());
    out.extend_from_slice(&8_u16.to_be_bytes());
    out.push(0x00);
    out.push(0x01); // IPv4 family
    let xor_port = v4.port() ^ u16::try_from(cookie >> 16).unwrap_or(0x2112);
    out.extend_from_slice(&xor_port.to_be_bytes());
    let xor_ip = u32::from(*v4.ip()) ^ cookie;
    out.extend_from_slice(&xor_ip.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn rejects_unauthenticated_peers_and_forwards_ciphertext() {
        let signer = RelayTicketSigner::from_base64("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
            .expect("key");
        let state = RelayState::new(Some(signer.clone()));
        let app = build_relay_router(state);
        let peer_a = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".to_owned();
        let peer_b = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".to_owned();
        let now = Utc::now().timestamp();
        let token_a = signer.issue(&peer_a, now).expect("ticket A").token;
        let token_b = signer.issue(&peer_b, now).expect("ticket B").token;

        for (peer, token) in [(&peer_a, None), (&peer_b, Some(&token_a))] {
            let mut request =
                Request::post("/relay/v1/register").header("content-type", "application/json");
            if let Some(token) = token {
                request = request.header("x-relay-token", token);
            }
            let response = app
                .clone()
                .oneshot(
                    request
                        .body(Body::from(
                            serde_json::json!({"wireguard_pubkey": peer}).to_string(),
                        ))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        for (p, token) in [(&peer_a, &token_a), (&peer_b, &token_b)] {
            let reg = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/relay/v1/register")
                        .header("content-type", "application/json")
                        .header("x-relay-token", token)
                        .body(Body::from(
                            serde_json::to_vec(&RelayRegisterRequest {
                                wireguard_pubkey: p.clone(),
                            })
                            .expect("ser"),
                        ))
                        .expect("req"),
                )
                .await
                .expect("call");
            assert_eq!(reg.status(), StatusCode::OK);
        }

        let frame = RelayFrame {
            from_pubkey: peer_a.clone(),
            to_pubkey: peer_b.clone(),
            ciphertext_b64: "d2lyZWd1YXJkLWNpcGhlcnRleHQ=".to_owned(),
        };
        let send = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/relay/v1/send")
                    .header("content-type", "application/json")
                    .header("x-relay-token", &token_a)
                    .body(Body::from(serde_json::to_vec(&frame).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(send.status(), StatusCode::ACCEPTED);

        let stolen = app
            .clone()
            .oneshot(
                Request::get(format!("/relay/v1/recv/{peer_b}"))
                    .header("x-relay-token", &token_a)
                    .body(Body::empty())
                    .expect("receive request"),
            )
            .await
            .expect("receive response");
        assert_eq!(stolen.status(), StatusCode::UNAUTHORIZED);

        let recv = app
            .oneshot(
                Request::builder()
                    .uri(format!("/relay/v1/recv/{peer_b}"))
                    .header("x-relay-token", &token_b)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(recv.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(recv.into_body(), 64 * 1024)
            .await
            .expect("body");
        let frames: Vec<RelayFrame> = serde_json::from_slice(&bytes).expect("parse");
        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn formats_valid_stun_xor_mapped_ipv4_response() {
        let tx = [1_u8; 12];
        let addr: SocketAddr = "203.0.113.5:51820".parse().expect("addr");
        let pkt = format_stun_binding_response(&tx, addr).expect("stun packet");
        assert_eq!(pkt.len(), 32);
        assert_eq!(&pkt[0..2], &0x0101_u16.to_be_bytes());
    }
}
