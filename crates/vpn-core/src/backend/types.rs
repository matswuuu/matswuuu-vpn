use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Xray,
    SingBox,
    AmneziaWg,
}

impl Protocol {
    pub const ALL: [Self; 3] = [Self::Xray, Self::SingBox, Self::AmneziaWg];

    /// The backend's name, as its [`VpnBackend::name`](super::VpnBackend::name) and in
    /// messages: `xray`, `sing-box` or `amneziawg`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
            Self::AmneziaWg => "amneziawg",
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What a backend hands back for a newly added user.
pub trait ClientConfig: Send + Sync {
    fn name(&self) -> &str;
    fn protocol(&self) -> Protocol;
    /// Single string the user can import into a client app to connect,
    /// e.g. a `vless://` link.
    fn share_string(&self) -> String;
}
