use serde::{Deserialize, Serialize};

use vpn_api::{AddUserRequest, AddUserResponse, ClientConfig};
/// An account's identity on one protocol of a node: one of its subscriptions, shown in its
/// subscription. Its `name` is the account's name.
///
/// Unowned ones (`account: null`) are only made by split routing for its exits; they belong
/// to no person and are never listed as a user to manage.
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

/// Add a subscription of `account` on a protocol. `request` must be of the protocol's
/// backend; its user name is ignored, since the account's name is the user name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewProtocolUser {
    pub node: String,
    pub protocol: String,
    /// The account it is for; non-admins may only add their own.
    pub account: String,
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
