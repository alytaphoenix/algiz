//! Persists DaemonState to /var/db/algiz/state.json (root:wheel 0600).
//! Saves are atomic (temp file + rename) and all access is serialized on
//! one mutex, so concurrent stats reads never see a half-written state —
//! shape ported from aegir's StateStore.

use std::sync::Mutex;

use algiz_core::paths;
use algiz_core::state::DaemonState;

use crate::fsutil;
use crate::logger::Logger;

pub struct StateStore {
    state: Mutex<DaemonState>,
    logger: Logger,
}

impl StateStore {
    pub fn load(logger: Logger) -> Self {
        let state = match std::fs::read_to_string(paths::STATE_FILE) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                logger.daemon(&format!(
                    "WARNING: {} is corrupt ({e}); starting from default state",
                    paths::STATE_FILE
                ));
                DaemonState::default()
            }),
            Err(_) => DaemonState::default(),
        };
        Self {
            state: Mutex::new(state),
            logger,
        }
    }

    /// A snapshot of the current state.
    pub fn snapshot(&self) -> DaemonState {
        self.state.lock().unwrap().clone()
    }

    /// Mutate the state and persist it atomically. Returns the new state.
    pub fn update(
        &self,
        body: impl FnOnce(&mut DaemonState),
    ) -> Result<DaemonState, String> {
        let mut guard = self.state.lock().unwrap();
        body(&mut guard);
        self.save_locked(&guard)?;
        Ok(guard.clone())
    }

    fn save_locked(&self, state: &DaemonState) -> Result<(), String> {
        let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
        fsutil::write_file_atomic(paths::STATE_FILE, &(json + "\n"), 0o600, 0, 0)
            .map_err(|e| format!("state error: {e}"))
    }
}

impl Drop for StateStore {
    fn drop(&mut self) {
        let _ = &self.logger; // logger outlives the store in practice
    }
}
