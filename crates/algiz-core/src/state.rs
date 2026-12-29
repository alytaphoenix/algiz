//! Daemon state types (persisted to `/var/db/algiz/state.json`, root:wheel
//! 0600, atomic tmp+rename saves — shape ported from aegir's StateStore).

use serde::{Deserialize, Serialize};

/// One active sandbox as persisted in the state file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSandboxRecord {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonState {
    #[serde(default, alias = "activeSandboxes")]
    pub active_sandboxes: Vec<ActiveSandboxRecord>,
    /// Whether the daemon itself enabled pf (`pfctl -E`); only then may it
    /// disable pf again (`pfctl -X`) — pf is reference-counted on macOS and
    /// the daemon must never tear down someone else's pf usage.
    #[serde(default, alias = "pfEnabledByUs")]
    pub pf_enabled_by_us: bool,
}

impl DaemonState {
    pub fn is_active(&self, name: &str) -> bool {
        self.active_sandboxes.iter().any(|s| s.name == name)
    }

    pub fn active(&self, name: &str) -> Option<&ActiveSandboxRecord> {
        self.active_sandboxes.iter().find(|s| s.name == name)
    }
}

/// One enacted profile as reported by `profiles.list` and `stats`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub name: String,
    pub description: String,
    pub service_user: String,
    /// Numeric uid of the service account, if it exists.
    pub uid: Option<u32>,
    pub active: bool,
    pub network_mode: String,
    pub egress_rules: usize,
    pub binary: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trip() {
        let state = DaemonState {
            active_sandboxes: vec![ActiveSandboxRecord {
                name: "research-agent".into(),
                uid: 401,
                gid: 401,
            }],
            pf_enabled_by_us: true,
        };
        let json = serde_json::to_string(&state).unwrap();
        let parsed: DaemonState = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, state);
        assert!(parsed.is_active("research-agent"));
        assert!(!parsed.is_active("other"));
    }

    #[test]
    fn default_state_is_empty() {
        let parsed: DaemonState = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, DaemonState::default());
        assert!(!parsed.pf_enabled_by_us);
    }
}
