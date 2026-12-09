use serde::{Deserialize, Serialize};

use vpn_api::{AddUserRequest, AddUserResponse, ClientConfig};
/// A VPN user on one protocol of a node. Owned by an account, it is one of that account's
/// subscriptions and shows up in its subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUser {
    pub id: String,
    pub node: String,
    /// [`NodeProtocol::id`].
    pub protocol: String,
    pub name: String,
    #[serde(default)]
    pub account: Option<String>,
    pub config: AddUserResponse,
    /// Bytes counted for it so far.
    #[serde(default)]
    pub usage: u64,
}

impl ProtocolUser {
    pub fn link(&self) -> String {
        self.config.share_string()
    }

    /// Whether this is one of `account`'s subscriptions.
    pub fn owned_by(&self, account: &str) -> bool {
        self.account.as_deref() == Some(account)
    }
}

/// Add a protocol user. `request` must be of the protocol's backend; its user name defaults
/// to the account's name and is always the account's name for non-admins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewProtocolUser {
    pub node: String,
    pub protocol: String,
    #[serde(default)]
    pub account: Option<String>,
    pub request: AddUserRequest,
}

/// Valid account and protocol user names: what the backends accept as user names.
pub fn valid_user_name(name: &str) -> bool {
    vpn_api::is_valid_user_name(name)
}

/// The characters [`valid_user_name`] accepts, for error messages.
pub const USER_NAME_CHARS: &str = "letters, digits, '.', '_', '@' and '-'";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names() {
        assert!(valid_user_name("alice@phone_1.x-y"));
        assert!(!valid_user_name(""));
        assert!(!valid_user_name("a b"));
        assert!(!valid_user_name("ü"));
    }
}
