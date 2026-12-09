use serde::{Deserialize, Serialize};

/// What counting traffic now did (`POST /traffic/collect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCollected {
    /// Protocol users whose counters were read.
    pub users: usize,
}
