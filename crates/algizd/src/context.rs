//! Shared daemon services (shape ported from aegir's DaemonContext).

use std::sync::Arc;
use std::time::Instant;

use crate::accounts::Accounts;
use crate::logger::Logger;
use crate::profile_store::ProfileStore;
use crate::sandbox_manager::SandboxManager;
use crate::state_store::StateStore;
use crate::stats_provider::StatsProvider;

pub struct DaemonContext {
    pub started: Instant,
    pub logger: Logger,
    pub state: Arc<StateStore>,
    pub accounts: Arc<Accounts>,
    pub profiles: Arc<ProfileStore>,
    pub sandboxes: Arc<SandboxManager>,
    pub stats: Arc<StatsProvider>,
}

impl DaemonContext {
    pub fn uptime_seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// The installing user's uid, recorded in /var/db/algiz/owner.
    pub fn owner_uid(&self) -> Option<u32> {
        crate::accounts::owner_uid()
    }
}
