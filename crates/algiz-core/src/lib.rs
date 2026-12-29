//! Shared types and pure logic for Algiz.
//!
//! Everything security-deciding lives here as pure, unit-tested functions:
//! profile validation ([`profile`]), fail-closed pf ruleset generation
//! ([`pf`]), launcher spec generation ([`launcherspec`]), and the socket
//! protocol ([`protocol`]). The daemon and CLIs do I/O; this crate decides.

pub mod client;
pub mod launcherspec;
pub mod paths;
pub mod pf;
pub mod pfctl;
pub mod profile;
pub mod protocol;
pub mod state;
pub mod stats;

pub use profile::{Profile, validate};

/// Reported by `algiz`/`algizd` (defined once, per DESIGN.md).
pub const ALGIZ_VERSION: &str = "0.1.0";
