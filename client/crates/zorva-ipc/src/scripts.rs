//! Checks of install scripts for `zorva-cli run-script`.

use serde::{Deserialize, Serialize};
use zorva_core::deep_scan::{ScriptDownload, Sha256Hex, UnknownScriptAction, Verdict};

use crate::{CHECK_OPERATION_TIMEOUT, IpcError, LocalServiceClient, parse_json_response};

/// Largest script, in bytes.
pub const MAX_SCRIPT_BYTES: usize = 5 * 1024 * 1024;

/// Names a script by its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptQuery {
    /// SHA-256 of the script.
    pub sha256: Sha256Hex,
}

/// Entry of the hash lists for a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptList {
    /// The script must not start.
    Deny,
    /// The script is known to be good.
    Allow,
    /// The script is on no list.
    None,
}

/// What the lists and the policy say about a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptCheck {
    /// Entry of the hash lists.
    pub list: ScriptList,
    /// Note of the list entry.
    pub note: Option<String>,
    /// Action for a script without a verdict.
    pub unknown_script: UnknownScriptAction,
    /// How long to wait for a verdict, in seconds.
    pub wait_secs: u32,
    /// The device is enrolled and the policy permits the upload of scripts.
    pub can_submit: bool,
}

/// A script for analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSubmission {
    /// SHA-256 of the script.
    pub sha256: Sha256Hex,
    /// The script in Base64.
    pub content_b64: String,
    /// Address of the script. The agent removes the parts that can contain secrets.
    pub source_url: Option<String>,
    /// Interpreter that the user selected. Without it, the first line of the script decides.
    pub interpreter: Option<String>,
}

/// State of the analysis of a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ScriptAnswer {
    /// The analysis is complete.
    Verdict {
        /// Result of the analysis.
        verdict: Verdict,
        /// Files that the script downloaded in the analysis.
        downloads: Vec<ScriptDownload>,
    },
    /// The server has the script. There is no verdict yet.
    Waiting,
    /// The server did not get the script, or it did not answer.
    NotSent {
        /// Reason, for the user.
        reason: String,
    },
}

impl LocalServiceClient {
    /// Asks what the hash lists and the policy say about a script.
    ///
    /// # Errors
    /// Returns an IPC error if the agent does not answer.
    pub async fn check_script(&self, sha256: Sha256Hex) -> Result<ScriptCheck, IpcError> {
        let url = format!("{}/v1/scripts/check", self.base_url);
        let request = self.http.post(url).json(&ScriptQuery { sha256 });
        parse_json_response(request.send().await?).await
    }

    /// Sends a script to the analysis of the server, if the policy permits it.
    ///
    /// # Errors
    /// Returns an IPC error if the agent does not answer or refuses the script.
    pub async fn submit_script(&self, script: &ScriptSubmission) -> Result<ScriptAnswer, IpcError> {
        let url = format!("{}/v1/scripts/submit", self.base_url);
        let request = self.http.post(url).timeout(CHECK_OPERATION_TIMEOUT);
        parse_json_response(request.json(script).send().await?).await
    }

    /// Asks for the verdict of a script that the server has.
    ///
    /// # Errors
    /// Returns an IPC error if the agent does not answer.
    pub async fn script_verdict(&self, sha256: Sha256Hex) -> Result<ScriptAnswer, IpcError> {
        let url = format!("{}/v1/scripts/verdict", self.base_url);
        let request = self.http.post(url).json(&ScriptQuery { sha256 });
        parse_json_response(request.send().await?).await
    }
}
