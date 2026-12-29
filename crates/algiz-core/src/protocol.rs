//! Socket protocol: NDJSON over Unix domain sockets, one request per
//! connection, one response, then close (DESIGN.md "Socket protocol").
//!
//! - `stats.sock` accepts only `ping`, `stats`, `profiles.list`.
//! - `control.sock` accepts everything; mutating commands require the peer
//!   uid (via `getpeereid`) to be 0 or the owner uid.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd")]
pub enum Request {
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "stats")]
    Stats,
    #[serde(rename = "profiles.list")]
    ProfilesList,
    #[serde(rename = "profile.put")]
    ProfilePut { profile: String },
    #[serde(rename = "profile.delete")]
    ProfileDelete { name: String },
    #[serde(rename = "sandbox.set")]
    SandboxSet { name: String, on: bool },
    #[serde(rename = "sandbox.test")]
    SandboxTest { name: String },
    /// Phase 2 (Forseti interop): daemon-mediated sandboxed exec.
    #[serde(rename = "sandbox.exec")]
    SandboxExec {
        name: String,
        #[serde(default)]
        argv: Vec<String>,
    },
    /// Worktree management: commit the sandbox's changes and publish them
    /// on a branch in the host repo (explicit export — never automatic).
    #[serde(rename = "worktree.export")]
    WorktreeExport {
        name: String,
        message: String,
        #[serde(default)]
        into: Option<String>,
    },
    /// Agent support: copy the known agent's config + credentials from the
    /// owner's home into the sandbox home (explicit, owner-invoked,
    /// audit-logged — never automatic).
    #[serde(rename = "agent.provision")]
    AgentProvision { name: String },
    /// Install the root-owned pi agent copy from an npm prefix
    /// (owner/root peer, audit-logged): copies <prefix>/bin/node and
    /// <prefix>/lib/node_modules/@earendil-works/pi-coding-agent into
    /// /Library/Algiz/agents/pi. Used by `algiz agent install pi`.
    #[serde(rename = "agent.install-pi")]
    AgentInstallPi { prefix: String },
}

impl Request {
    /// Commands that change system state and therefore require the peer uid
    /// to be 0 or the owner uid on the control socket.
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Request::Ping | Request::Stats | Request::ProfilesList
        )
    }

    /// Commands the read-only stats socket will serve.
    pub fn is_stats_socket_command(&self) -> bool {
        matches!(
            self,
            Request::Ping | Request::Stats | Request::ProfilesList
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(error.into()),
        }
    }

    /// Encode as one NDJSON line.
    pub fn to_line(&self) -> String {
        let mut line = serde_json::to_string(self).expect("Response serializes");
        line.push('\n');
        line
    }
}

/// Parse one request line. Unknown commands and malformed JSON are errors —
/// the daemon answers `{"ok":false,...}` and never guesses.
pub fn parse_request(line: &str) -> Result<Request, String> {
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid request: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_command() {
        assert_eq!(
            parse_request("{\"cmd\":\"ping\"}").unwrap(),
            Request::Ping
        );
        assert_eq!(
            parse_request("{\"cmd\":\"sandbox.set\",\"name\":\"x\",\"on\":true}").unwrap(),
            Request::SandboxSet {
                name: "x".into(),
                on: true
            }
        );
        assert_eq!(
            parse_request("{\"cmd\":\"profile.put\",\"profile\":\"name = \\\"x\\\"\"}").unwrap(),
            Request::ProfilePut {
                profile: "name = \"x\"".into()
            }
        );
        assert_eq!(
            parse_request("{\"cmd\":\"sandbox.exec\",\"name\":\"x\"}").unwrap(),
            Request::SandboxExec {
                name: "x".into(),
                argv: vec![]
            }
        );
        assert_eq!(
            parse_request("{\"cmd\":\"worktree.export\",\"name\":\"x\",\"message\":\"m\"}").unwrap(),
            Request::WorktreeExport {
                name: "x".into(),
                message: "m".into(),
                into: None
            }
        );
        assert_eq!(
            parse_request("{\"cmd\":\"agent.provision\",\"name\":\"x\"}").unwrap(),
            Request::AgentProvision { name: "x".into() }
        );
        assert_eq!(
            parse_request("{\"cmd\":\"agent.install-pi\",\"prefix\":\"/opt/npm\"}").unwrap(),
            Request::AgentInstallPi {
                prefix: "/opt/npm".into()
            }
        );
        assert!(Request::WorktreeExport {
            name: "x".into(),
            message: "m".into(),
            into: None
        }
        .is_mutating());
    }

    #[test]
    fn rejects_unknown_and_malformed() {
        assert!(parse_request("{\"cmd\":\"self.destruct\"}").is_err());
        assert!(parse_request("not json").is_err());
        assert!(parse_request("{\"cmd\":\"sandbox.set\",\"name\":\"x\"}").is_err()); // missing "on"
    }

    #[test]
    fn mutating_classification() {
        assert!(!Request::Ping.is_mutating());
        assert!(!Request::Stats.is_mutating());
        assert!(!Request::ProfilesList.is_mutating());
        assert!(Request::ProfileDelete { name: "x".into() }.is_mutating());
        assert!(Request::SandboxSet { name: "x".into(), on: true }.is_mutating());
        assert!(Request::SandboxExec { name: "x".into(), argv: vec![] }.is_mutating());
        assert!(Request::Ping.is_stats_socket_command());
        assert!(!Request::SandboxTest { name: "x".into() }.is_stats_socket_command());
    }

    #[test]
    fn response_round_trip() {
        let ok = Response::ok(serde_json::json!({"jail": true}));
        let line = ok.to_line();
        assert!(line.ends_with('\n'));
        let parsed: Response = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(parsed, ok);

        let err = Response::err("permission denied: peer uid 501 is not the owner");
        let parsed: Response = serde_json::from_str(err.to_line().trim()).unwrap();
        assert_eq!(parsed, err);
        assert!(!parsed.to_line().contains("\"data\""));
    }
}
