//! Loopback UDP endpoints for relayed `WireGuard` traffic.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Url, header::HeaderValue};
use tokio::{net::UdpSocket, sync::watch, task::JoinSet};
use zorva_core::{
    MeshNodeConfig,
    relay::{RelayFrame, RelayRegisterRequest, RelayTicket, valid_relay_payload},
};

/// Owns the local UDP relay tasks for the applied peer map.
#[derive(Debug)]
pub struct MeshRelay {
    tasks: JoinSet<()>,
}

impl MeshRelay {
    /// Registers the relay mailbox and assigns loopback endpoints to peers.
    ///
    /// # Errors
    /// Returns an error if registration or local UDP setup fails.
    pub async fn start(
        relay: Client,
        origin: &Url,
        management: Client,
        ticket_url: String,
        own_key: String,
        port: u16,
        peers: &mut [MeshNodeConfig],
    ) -> Result<Self, String> {
        let recv_url = url(origin, &["recv", &own_key]);
        let send_url = url(origin, &["send"]);
        let register_url = url(origin, &["register"]);
        let registration = RelayRegisterRequest {
            wireguard_pubkey: own_key.clone(),
        };
        let header = register(
            &relay,
            &register_url,
            &registration,
            &management,
            &ticket_url,
        )
        .await
        .ok_or_else(|| "could not register mesh relay mailbox".to_owned())?;
        let (token_tx, token_rx) = watch::channel(header);
        let mut sockets = HashMap::with_capacity(peers.len());
        let mut tasks = JoinSet::new();
        for peer in peers {
            let socket = Arc::new(
                UdpSocket::bind(("127.0.0.1", 0))
                    .await
                    .map_err(|err| err.to_string())?,
            );
            socket
                .connect(("127.0.0.1", port))
                .await
                .map_err(|err| err.to_string())?;
            peer.endpoints = vec![
                socket
                    .local_addr()
                    .map_err(|err| err.to_string())?
                    .to_string(),
            ];
            sockets.insert(peer.wireguard_pubkey.clone(), Arc::clone(&socket));
            tasks.spawn(send_datagrams(
                socket,
                relay.clone(),
                send_url.clone(),
                own_key.clone(),
                peer.wireguard_pubkey.clone(),
                token_rx.clone(),
            ));
        }
        tasks.spawn(receive_datagrams(
            relay.clone(),
            recv_url,
            own_key,
            sockets,
            token_rx,
        ));
        tasks.spawn(async move {
            let mut delay = Duration::from_secs(120);
            loop {
                tokio::time::sleep(delay).await;
                if let Some(header) = register(
                    &relay,
                    &register_url,
                    &registration,
                    &management,
                    &ticket_url,
                )
                .await
                {
                    if token_tx.send(header).is_err() {
                        return;
                    }
                    delay = Duration::from_secs(120);
                } else {
                    delay = Duration::from_secs(15);
                }
            }
        });
        Ok(Self { tasks })
    }
}

impl Drop for MeshRelay {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

fn url(origin: &Url, suffix: &[&str]) -> Url {
    let mut url = origin.clone();
    if let Ok(mut segments) = url.path_segments_mut() {
        segments
            .pop_if_empty()
            .extend(["relay", "v1"])
            .extend(suffix);
    }
    url
}

async fn register(
    relay: &Client,
    register_url: &Url,
    registration: &RelayRegisterRequest,
    management: &Client,
    ticket_url: &str,
) -> Option<HeaderValue> {
    let ticket: RelayTicket = management
        .post(ticket_url)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    let mut header: HeaderValue = ticket.token.parse().ok()?;
    header.set_sensitive(true);
    relay
        .post(register_url.clone())
        .header("x-relay-token", header.clone())
        .json(registration)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    Some(header)
}

async fn send_datagrams(
    socket: Arc<UdpSocket>,
    relay: Client,
    url: Url,
    own_key: String,
    peer_key: String,
    token: watch::Receiver<HeaderValue>,
) {
    let mut buffer = [0; 4097];
    while let Ok(length) = socket.recv(&mut buffer).await {
        if length == 0 || length == buffer.len() {
            continue;
        }
        let frame = RelayFrame {
            from_pubkey: own_key.clone(),
            to_pubkey: peer_key.clone(),
            ciphertext_b64: STANDARD.encode(&buffer[..length]),
        };
        let header = token.borrow().clone();
        let _ = relay
            .post(url.clone())
            .header("x-relay-token", header)
            .json(&frame)
            .send()
            .await;
    }
}

async fn receive_datagrams(
    relay: Client,
    url: Url,
    own_key: String,
    sockets: HashMap<String, Arc<UdpSocket>>,
    token: watch::Receiver<HeaderValue>,
) {
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let header = token.borrow().clone();
        let Ok(result) = relay
            .get(url.clone())
            .header("x-relay-token", header)
            .send()
            .await
        else {
            continue;
        };
        let Ok(result) = result.error_for_status() else {
            continue;
        };
        let Ok(frames) = result.json::<Vec<RelayFrame>>().await else {
            continue;
        };
        for frame in frames {
            if frame.to_pubkey == own_key
                && let Some(socket) = sockets.get(&frame.from_pubkey)
                && valid_relay_payload(&frame.ciphertext_b64)
                && let Ok(packet) = STANDARD.decode(frame.ciphertext_b64)
            {
                let _ = socket.send(&packet).await;
            }
        }
    }
}
