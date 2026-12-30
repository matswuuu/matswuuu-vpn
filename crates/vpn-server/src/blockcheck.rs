//! Block checks from the server: whether an address is blocked in Russia, by the block lists
//! and by probes from the server's own network (see [`vpn_blockcheck`]). Pools check their
//! servers' addresses this way (see [`crate::pool::BlockLists`]). The lists are downloaded into
//! `blocklists/` of the data directory and kept up to date while the server runs. The DPI probes
//! need raw sockets: they work when the server runs as root (or with `CAP_NET_RAW`).

use std::time::{Duration, SystemTime};

use crate::http::Shared;

/// How old the lists may get.
const REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
/// The next try after a failed download.
const RETRY: Duration = Duration::from_secs(5 * 60);

/// Keep the lists up to date: those on disk at once (downloaded if there are none), then
/// downloaded again as they get old.
pub(crate) fn spawn(server: Shared) {
    tokio::spawn(async move {
        loop {
            let wait = match server.refresh_block_lists(REFRESH).await {
                Ok(updated) => until_old(updated, SystemTime::now()),
                Err(e) => {
                    eprintln!("vpn-server: block lists: {e}");
                    RETRY
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

/// How long until lists downloaded at `updated` get old, at least [`RETRY`].
fn until_old(updated: Option<SystemTime>, now: SystemTime) -> Duration {
    updated
        .and_then(|updated| now.duration_since(updated).ok())
        .map_or(REFRESH, |age| REFRESH.saturating_sub(age))
        .max(RETRY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_downloaded_again_once_old() {
        let now = SystemTime::now();
        let hour = Duration::from_secs(60 * 60);
        assert_eq!(until_old(Some(now), now), REFRESH);
        assert_eq!(until_old(Some(now - hour), now), REFRESH - hour);
        assert_eq!(until_old(Some(now - REFRESH), now), RETRY);
        assert_eq!(until_old(None, now), REFRESH);
    }
}
