use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Xray,
    SingBox,
    AmneziaWg,
}

/// What a backend hands back for a newly added user.
pub trait ClientConfig: Send + Sync {
    fn name(&self) -> &str;
    fn protocol(&self) -> Protocol;
    /// Single string the user can import into a client app to connect,
    /// e.g. a `vless://` link.
    fn share_string(&self) -> String;
}
