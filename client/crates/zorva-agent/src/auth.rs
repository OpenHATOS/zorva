//! Local IPC peer credential extraction (`SO_PEERCRED`) and Polkit authorization.

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use std::process::Command;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

/// Unix socket peer credentials obtained via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective user ID of the peer process.
    pub uid: u32,
    /// Effective group ID of the peer process.
    pub gid: u32,
    /// Process ID of the peer process, when reported by the kernel.
    pub pid: Option<i32>,
}

/// Axum connection metadata carrying optional [`PeerCredentials`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerConnectInfo {
    /// Extracted Unix peer credentials (`None` for TCP fallback listeners).
    pub peer: Option<PeerCredentials>,
}

#[cfg(unix)]
impl Connected<IncomingStream<'_, UnixListener>> for PeerConnectInfo {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        let peer = stream.io().peer_cred().ok().map(|cred| PeerCredentials {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
        });
        Self { peer }
    }
}

impl Connected<IncomingStream<'_, TcpListener>> for PeerConnectInfo {
    fn connect_info(_stream: IncomingStream<'_, TcpListener>) -> Self {
        Self { peer: None }
    }
}

/// Mutating local IPC actions guarded by Polkit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolkitAction {
    /// Enroll or reconfigure the remote `zorva-server` endpoint (`org.openhatos.zorva.enroll`).
    Enroll,
    /// Trigger an immediate sync with `zorva-server` (`org.openhatos.zorva.sync`).
    Sync,
    /// Unenroll the device using a server-issued, time-bound token (`org.openhatos.zorva.unenroll`).
    Unenroll,
    /// Trigger an immediate local check re-evaluation (`org.openhatos.zorva.checks.run`).
    ChecksRun,
    /// Confirm check enforcement remediation (`org.openhatos.zorva.checks.confirm`).
    ChecksConfirm,
}

impl PolkitAction {
    /// Returns the Polkit action ID string.
    #[must_use]
    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Enroll => "org.openhatos.zorva.enroll",
            Self::Sync => "org.openhatos.zorva.sync",
            Self::Unenroll => "org.openhatos.zorva.unenroll",
            Self::ChecksRun => "org.openhatos.zorva.checks.run",
            Self::ChecksConfirm => "org.openhatos.zorva.checks.confirm",
        }
    }
}

/// Authorizes local IPC mutations based on peer credentials and Polkit policy.
pub trait LocalAuthorizer: Send + Sync + std::fmt::Debug {
    /// Checks whether `peer` is authorized to perform `action`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable denial reason if authorization fails.
    fn authorize(&self, peer: Option<PeerCredentials>, action: PolkitAction) -> Result<(), String>;
}

/// Production [`LocalAuthorizer`] using `SO_PEERCRED` + `pkcheck` (Polkit).
#[derive(Debug, Clone, Copy, Default)]
pub struct PolkitAuthorizer {
    /// When `true` (Unix domain socket mode), requests without `SO_PEERCRED` are rejected.
    pub require_peer_cred: bool,
}

impl LocalAuthorizer for PolkitAuthorizer {
    fn authorize(&self, peer: Option<PeerCredentials>, action: PolkitAction) -> Result<(), String> {
        let Some(creds) = peer else {
            if self.require_peer_cred {
                return Err("missing SO_PEERCRED peer credentials".to_owned());
            }
            return Ok(());
        };

        if creds.uid == 0 {
            return Ok(());
        }

        let Some(pid) = creds.pid else {
            return Err("peer PID unavailable for Polkit authorization".to_owned());
        };

        let pid_str = pid.to_string();
        let output = Command::new("pkcheck")
            .args([
                "--action-id",
                action.action_id(),
                "--process",
                &pid_str,
                "--allow-user-interaction",
            ])
            .output()
            .map_err(|err| format!("Polkit authorization unavailable: {err}"))?;

        if output.status.success() {
            Ok(())
        } else {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if detail.is_empty() {
                Err(format!(
                    "Polkit denied action '{}' for uid {} (pid {pid})",
                    action.action_id(),
                    creds.uid
                ))
            } else {
                Err(format!(
                    "Polkit denied action '{}': {detail}",
                    action.action_id()
                ))
            }
        }
    }
}

/// Permissive authorizer for unit tests that do not test authorization denial.
#[derive(Debug, Default)]
pub struct AllowAllAuthorizer;

impl LocalAuthorizer for AllowAllAuthorizer {
    fn authorize(
        &self,
        _peer: Option<PeerCredentials>,
        _action: PolkitAction,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Denying authorizer for unit tests verifying fail-closed `403 Forbidden` behavior.
#[derive(Debug, Default)]
pub struct DenyAllAuthorizer;

impl LocalAuthorizer for DenyAllAuthorizer {
    fn authorize(
        &self,
        _peer: Option<PeerCredentials>,
        action: PolkitAction,
    ) -> Result<(), String> {
        Err(format!("denied action '{}'", action.action_id()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polkit_authorizer_allows_root_and_rejects_missing_peer_cred_when_required() {
        let auth = PolkitAuthorizer {
            require_peer_cred: true,
        };
        assert!(auth.authorize(None, PolkitAction::Enroll).is_err());
        assert!(
            auth.authorize(
                Some(PeerCredentials {
                    uid: 0,
                    gid: 0,
                    pid: Some(1),
                }),
                PolkitAction::Sync
            )
            .is_ok()
        );
    }

    #[test]
    fn polkit_authorizer_allows_tcp_fallback_when_peer_cred_not_required() {
        let auth = PolkitAuthorizer {
            require_peer_cred: false,
        };
        assert!(auth.authorize(None, PolkitAction::Enroll).is_ok());
    }
}
