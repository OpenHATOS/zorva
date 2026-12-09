//! Stateless Rust encrypted `WireGuard` relay and STUN service (`mdm-relay`).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Relay registration request keyed by `WireGuard` public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegisterRequest {
    /// Base64 `WireGuard` public key.
    pub wireguard_pubkey: String,
}

/// Opaque encrypted `WireGuard` frame forwarded through the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFrame {
    /// Sender `WireGuard` public key.
    pub from_pubkey: String,
    /// Recipient `WireGuard` public key.
    pub to_pubkey: String,
    /// Opaque `WireGuard` ciphertext bytes encoded as standard Base64.
    pub ciphertext_b64: String,
}

/// Shared relay state tracking authenticated peer mailboxes.
#[derive(Debug, Clone)]
pub struct RelayState {
    auth_token: Option<String>,
    mailboxes: Arc<RwLock<HashMap<String, VecDeque<RelayFrame>>>>,
}

impl Default for RelayState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RelayState {
    /// Creates a new [`RelayState`] requiring `auth_token` when `Some`.
    #[must_use]
    pub fn new(auth_token: Option<String>) -> Self {
        Self {
            auth_token,
            mailboxes: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let Some(ref expected) = self.auth_token else {
            return true;
        };
        headers
            .get("x-relay-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|tok| tok == expected)
    }
}

/// Builds the `mdm-relay` HTTP relay router.
pub fn build_relay_router(state: RelayState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/relay/v1/register", post(register_peer))
        .route("/relay/v1/send", post(forward_frame))
        .route("/relay/v1/recv/{pubkey}", get(drain_frames))
        .with_state(state)
}

async fn register_peer(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(req): Json<RelayRegisterRequest>,
) -> StatusCode {
    if !state.authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    if req.wireguard_pubkey.trim().len() < 32 {
        return StatusCode::BAD_REQUEST;
    }
    state
        .mailboxes
        .write()
        .await
        .entry(req.wireguard_pubkey)
        .or_default();
    StatusCode::OK
}

async fn forward_frame(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(frame): Json<RelayFrame>,
) -> StatusCode {
    if !state.authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let mut guard = state.mailboxes.write().await;
    if !guard.contains_key(&frame.from_pubkey) {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(dest) = guard.get_mut(&frame.to_pubkey) else {
        return StatusCode::NOT_FOUND;
    };
    if dest.len() >= 256 {
        dest.pop_front();
    }
    dest.push_back(frame);
    StatusCode::ACCEPTED
}

async fn drain_frames(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
) -> Result<Json<Vec<RelayFrame>>, StatusCode> {
    if !state.authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut guard = state.mailboxes.write().await;
    let queue = guard.get_mut(&pubkey).ok_or(StatusCode::UNAUTHORIZED)?;
    let frames: Vec<RelayFrame> = queue.drain(..).collect();
    Ok(Json(frames))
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
        let state = RelayState::new(Some("relay-secret".to_owned()));
        let app = build_relay_router(state);
        let peer_a = "A".repeat(44);
        let peer_b = "B".repeat(44);

        // Missing token -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/relay/v1/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&RelayRegisterRequest {
                            wireguard_pubkey: peer_a.clone(),
                        })
                        .expect("ser"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        for p in [&peer_a, &peer_b] {
            let reg = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/relay/v1/register")
                        .header("content-type", "application/json")
                        .header("x-relay-token", "relay-secret")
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
            from_pubkey: peer_a,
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
                    .header("x-relay-token", "relay-secret")
                    .body(Body::from(serde_json::to_vec(&frame).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(send.status(), StatusCode::ACCEPTED);

        let recv = app
            .oneshot(
                Request::builder()
                    .uri(format!("/relay/v1/recv/{peer_b}"))
                    .header("x-relay-token", "relay-secret")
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
