//! sing-box server config templates: a real sing-box `config.json` in which string values can
//! be placeholders (see [`PLACEHOLDERS`](crate::backend::template::PLACEHOLDERS)) that `install`
//! replaces with fresh random values.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::template::{self, UserLayout};
use crate::error::BackendError;

/// Protocol users have a `name`; socks/http/mixed inbound users a `username`.
const USERS: UserLayout = UserLayout {
    users: "/users",
    names: &["name", "username"],
};

/// Server settings for `SingBoxBackend::install`: a complete sing-box server `config.json`,
/// optionally containing placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SingBoxServerSettings {
    config: Value,
}

impl SingBoxServerSettings {
    pub fn from_value(config: Value) -> Self {
        Self { config }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, BackendError> {
        serde_json::from_slice(bytes)
            .map(Self::from_value)
            .map_err(|e| BackendError::Config(format!("sing-box settings: {e}")))
    }

    pub fn config(&self) -> &Value {
        &self.config
    }

    /// Structural checks that don't need the server; sing-box itself validates the rest
    /// (`sing-box check`) before the config goes live.
    pub fn validate(&self) -> Result<(), BackendError> {
        template::validate(&self.config, "sing-box")
    }

    /// The config with every placeholder replaced, reusing values from `previous` for inbounds
    /// with the same tag (users matched by `name`, or `username` for socks/http/mixed).
    pub(crate) fn resolve(&self, previous: Option<&Value>) -> Result<Value, BackendError> {
        template::resolve(&self.config, previous, USERS)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::backend::template::{RANDOM_BASE64_16, RANDOM_REALITY_PRIVATE_KEY};

    fn template() -> Value {
        json!({
            "inbounds": [{
                "type": "shadowsocks",
                "tag": "ss",
                "listen_port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "password": RANDOM_BASE64_16,
                "users": [{ "name": "seed", "password": RANDOM_BASE64_16 }]
            }, {
                "type": "trojan",
                "tag": "tr",
                "listen_port": 443,
                "users": [],
                "tls": { "enabled": true, "reality": { "enabled": true, "private_key": RANDOM_REALITY_PRIVATE_KEY } }
            }]
        })
    }

    #[test]
    fn resolve_reuses_values_by_tag_and_user_name() {
        let s = SingBoxServerSettings::from_value(template());
        let mut first = s.resolve(None).unwrap();
        assert!(!first.to_string().contains("{{"));
        first["inbounds"][0]["users"] =
            json!([{ "name": "alice", "password": "a" }, { "name": "seed", "password": "s" }]);
        let second = s.resolve(Some(&first)).unwrap();
        assert_eq!(
            second["inbounds"][0]["password"],
            first["inbounds"][0]["password"]
        );
        assert_eq!(
            second["inbounds"][0]["users"],
            json!([{ "name": "seed", "password": "s" }])
        );
        assert_eq!(second["inbounds"][1]["tls"], first["inbounds"][1]["tls"]);
    }

    #[test]
    fn socks_users_reuse_by_username() {
        let s = SingBoxServerSettings::from_value(json!({
            "inbounds": [{
                "type": "socks",
                "tag": "socks-in",
                "listen_port": 1080,
                "users": [{ "username": "admin", "password": crate::backend::template::RANDOM_PASSWORD }]
            }]
        }));
        let first = s.resolve(None).unwrap();
        assert_eq!(s.resolve(Some(&first)).unwrap(), first);
    }

    #[test]
    fn validate() {
        SingBoxServerSettings::from_value(template())
            .validate()
            .unwrap();
        let mut bad = template();
        bad["inbounds"][1]["users"] = json!([{ "name": "x", "password": "{{RANDOM_PW}}" }]);
        assert!(SingBoxServerSettings::from_value(bad).validate().is_err());
        let dup = json!({ "inbounds": [{ "tag": "a" }, { "tag": "a" }] });
        assert!(SingBoxServerSettings::from_value(dup).validate().is_err());
        assert!(SingBoxServerSettings::from_value(json!({ "inbounds": [] }))
            .validate()
            .is_err());
    }
}
