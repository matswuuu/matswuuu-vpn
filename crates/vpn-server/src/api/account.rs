use serde::{Deserialize, Serialize};

use super::{double_option, Migration};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub version: String,
    /// Public base URL of the server, if configured; subscription URLs use it.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Set while the server moves to another machine, and after it moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Migration>,
}

/// `GET /me`: who the key belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub account: Account,
    pub server: ServerInfo,
}

/// An identity of the server: what logs in, and the user name of its subscriptions on the
/// protocols ([`ProtocolUser`]s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    /// Letters, digits, `.`, `_`, `@` and `-`; the user name of its protocol users.
    pub name: String,
    /// Admins manage nodes, protocols, every protocol user and the accounts.
    pub admin: bool,
    /// Ids of the nodes this account may subscribe to (admins may use all of them).
    pub nodes: Vec<String>,
    /// `/sub/<token>`: relative to the server's URL. The token is secret.
    pub subscription_path: String,
    /// Full subscription URL, if the server knows its public URL.
    #[serde(default)]
    pub subscription_url: Option<String>,
    /// Total bytes it may use across all nodes; `None` is unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Bytes counted for it so far, over all its protocol users and nodes.
    #[serde(default)]
    pub usage: u64,
}

impl Account {
    /// Subscription URL, using `base_url` (the URL the client reaches the server at) when the
    /// server didn't say.
    pub fn subscription_url_from(&self, base_url: &str) -> String {
        self.subscription_url.clone().unwrap_or_else(|| {
            format!(
                "{}{}",
                base_url.trim_end_matches('/'),
                self.subscription_path
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSpec {
    pub name: String,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Total bytes it may use across all nodes. `null` or `0` removes the limit; left out,
    /// the stored one stays.
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<Option<u64>>,
}

/// A new account and its key. The key is shown only once: the server keeps a hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAccount {
    pub account: Account,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewKey {
    pub key: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_url_falls_back_to_base() {
        let mut a = Account {
            id: "1".into(),
            name: "alice".into(),
            admin: false,
            nodes: vec![],
            subscription_path: "/sub/tok".into(),
            subscription_url: None,
            limit: None,
            usage: 0,
        };
        assert_eq!(
            a.subscription_url_from("https://h:8443/"),
            "https://h:8443/sub/tok"
        );
        a.subscription_url = Some("https://vpn.example.com/sub/tok".into());
        assert_eq!(
            a.subscription_url_from("https://h:8443"),
            "https://vpn.example.com/sub/tok"
        );
    }
}
