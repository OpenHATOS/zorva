//! Shared wire format and authentication for the `WireGuard` relay.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::hmac;
use serde::{Deserialize, Serialize};

/// Lifetime of a freshly issued relay ticket in seconds.
pub const RELAY_TICKET_LIFETIME_SECS: i64 = 600;

/// Short-lived credential scoped to one relay mailbox.
#[derive(Clone, Serialize, Deserialize)]
pub struct RelayTicket {
    /// Opaque token presented in the `x-relay-token` header.
    pub token: String,
    /// Expiration as a Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Relay registration request keyed by the peer's public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegisterRequest {
    /// Standard Base64-encoded `WireGuard` public key.
    pub wireguard_pubkey: String,
}

/// Opaque `WireGuard` datagram forwarded through the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFrame {
    /// Sender `WireGuard` public key.
    pub from_pubkey: String,
    /// Recipient `WireGuard` public key.
    pub to_pubkey: String,
    /// Encrypted datagram encoded as standard Base64.
    pub ciphertext_b64: String,
}

/// Signs and verifies tickets with a deployment-specific HMAC key.
#[derive(Clone)]
pub struct RelayTicketSigner(hmac::Key);

impl std::fmt::Debug for RelayTicketSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayTicketSigner")
            .finish_non_exhaustive()
    }
}

impl RelayTicketSigner {
    /// Loads a standard Base64-encoded 32-byte shared key.
    #[must_use]
    pub fn from_base64(secret: &str) -> Option<Self> {
        let bytes = STANDARD.decode(secret).ok()?;
        (bytes.len() == 32).then(|| Self(hmac::Key::new(hmac::HMAC_SHA256, &bytes)))
    }

    /// Issues a ticket for a valid `WireGuard` public key.
    #[must_use]
    pub fn issue(&self, peer: &str, now: i64) -> Option<RelayTicket> {
        if !valid_relay_key(peer) {
            return None;
        }
        let expires_at = now.checked_add(RELAY_TICKET_LIFETIME_SECS)?;
        let tag = hmac::sign(&self.0, message(peer, expires_at).as_bytes());
        Some(RelayTicket {
            token: format!("{expires_at}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())),
            expires_at,
        })
    }

    /// Verifies the ticket and returns the expiry for the given peer.
    #[must_use]
    pub fn verify(&self, peer: &str, token: &str, now: i64) -> Option<i64> {
        if token.len() > 64 || !valid_relay_key(peer) {
            return None;
        }
        let (expiry, tag) = token.split_once('.')?;
        let expiry = expiry.parse::<i64>().ok()?;
        if expiry <= now || expiry > now.checked_add(RELAY_TICKET_LIFETIME_SECS)? {
            return None;
        }
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        hmac::verify(&self.0, message(peer, expiry).as_bytes(), &tag).ok()?;
        Some(expiry)
    }
}

/// Checks the canonical standard-Base64 representation of a `WireGuard` public key.
#[must_use]
pub fn valid_relay_key(key: &str) -> bool {
    key.len() == 44 && STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 32)
}

/// Checks whether the opaque payload fits the relay datagram envelope.
#[must_use]
pub fn valid_relay_payload(payload: &str) -> bool {
    const MAX_DATAGRAM: usize = 4096;
    payload.len() <= MAX_DATAGRAM.div_ceil(3) * 4
        && STANDARD
            .decode(payload)
            .is_ok_and(|bytes| !bytes.is_empty() && bytes.len() <= MAX_DATAGRAM)
}

fn message(peer: &str, expires_at: i64) -> String {
    format!("zorva-relay-v1\n{peer}\n{expires_at}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ticket_is_bound_to_one_peer_and_expires() {
        let signer = RelayTicketSigner::from_base64(&STANDARD.encode([1; 32])).expect("key");
        let peer = STANDARD.encode([2; 32]);
        let other = STANDARD.encode([3; 32]);
        let ticket = signer.issue(&peer, 100).expect("ticket");
        assert_eq!(
            signer.verify(&peer, &ticket.token, 101),
            Some(ticket.expires_at)
        );
        assert_eq!(signer.verify(&peer, &ticket.token, ticket.expires_at), None);
        assert_eq!(signer.verify(&other, &ticket.token, 101), None);
    }
}
