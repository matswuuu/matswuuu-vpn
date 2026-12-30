//! Block checks from the device: whether a domain, an address, a subnet or an AS is blocked in
//! Russia, by the block lists and by probes from the network the device is on (see
//! [`vpn_blockcheck`]). The lists are downloaded into `blocklists/` of the app's data
//! directory when a check first needs them, and again once they are older than
//! [`MAX_AGE`].
//!
//! The probes go out like the rest of the app's traffic: through the VPN while a connection is
//! up on the desktop (its TUN), where they show the VPN's path instead of the device's network.
//! The DPI probes need raw sockets, which only a desktop app running as root (or with
//! `CAP_NET_RAW` on Linux) has; elsewhere they find nothing.

use std::path::Path;
use std::time::Duration;

use vpn_blockcheck::{BlockChecker, CheckError, Report};
use vpn_i18n::tr;

/// How old the lists may get before a check downloads them again.
const MAX_AGE: Duration = Duration::from_secs(6 * 60 * 60);

/// The device's block checker (Tauri state).
pub(crate) struct BlockCheck(BlockChecker);

impl BlockCheck {
    /// A checker keeping its lists under `data_dir`; nothing is loaded yet.
    pub(crate) fn new(data_dir: &Path) -> Self {
        Self(BlockChecker::new(data_dir.join("blocklists")))
    }

    /// Check `target` (a domain or URL, an address, a subnet or `AS<n>`) against the block
    /// lists and, for a domain or an address, with probes from this device. The lists are
    /// brought up to date first; older ones are used if that fails. Probing can take a couple
    /// of minutes the first time on a network.
    #[expect(
        dead_code,
        reason = "the entry point for block checks on the device, not wired to a command or \
                  the UI yet"
    )]
    pub(crate) async fn check(&self, target: &str) -> Result<Report, CheckError> {
        if let Err(e) = self.0.refresh(MAX_AGE).await {
            if self.0.lists_updated().is_none() {
                return Err(CheckError::Failed(e));
            }
            crate::logs::warn(&tr!("the block lists are not up to date: {e}"));
        }
        self.0.check(target).await
    }
}
