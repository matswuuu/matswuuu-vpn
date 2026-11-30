//! Xray server config templates: a real xray `config.json` in which string values can be
//! placeholders (see [`PLACEHOLDERS`]) that `install` replaces with fresh random values.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::template::{self, UserLayout};
use crate::error::BackendError;

pub use crate::backend::template::{
    resolve_placeholder, PLACEHOLDERS, RANDOM_BASE64_16, RANDOM_BASE64_32, RANDOM_HEX,
    RANDOM_PASSWORD, RANDOM_PATH, RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID,
};

const USERS: UserLayout = UserLayout {
    users: "/settings/clients",
    names: &["email"],
};

/// Server settings for `XrayBackend::install`: a complete xray server `config.json`,
/// optionally containing placeholders (see [`PLACEHOLDERS`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct XrayServerSettings {
    config: Value,
}

impl XrayServerSettings {
    pub fn from_value(config: Value) -> Self {
        Self { config }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, BackendError> {
        serde_json::from_slice(bytes)
            .map(Self::from_value)
            .map_err(|e| BackendError::Config(format!("xray settings: {e}")))
    }

    pub fn config(&self) -> &Value {
        &self.config
    }

    /// Structural checks that don't need the server; xray itself validates the rest
    /// (`xray run -test`) before the config goes live.
    pub fn validate(&self) -> Result<(), BackendError> {
        template::validate(&self.config, "xray")
    }

    /// The config with every placeholder replaced. A placeholder inside an inbound reuses the
    /// value found at the same place in `previous`'s inbound with the same tag, so reinstalling
    /// keeps REALITY keys, short ids, paths and so on (and with them existing client links).
    /// Clients are matched by email.
    pub(crate) fn resolve(&self, previous: Option<&Value>) -> Result<Value, BackendError> {
        template::resolve(&self.config, previous, USERS)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::backend::keys;
    use uuid::Uuid;

    fn settings(v: Value) -> XrayServerSettings {
        XrayServerSettings::from_value(v)
    }

    fn reality_template() -> Value {
        json!({
            "inbounds": [{
                "tag": "in",
                "port": 443,
                "protocol": "vless",
                "settings": { "clients": [{ "id": RANDOM_UUID, "email": "seed" }], "decryption": "none" },
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": { "path": RANDOM_PATH },
                    "security": "reality",
                    "realitySettings": {
                        "target": "example.com:443",
                        "serverNames": ["example.com"],
                        "privateKey": RANDOM_REALITY_PRIVATE_KEY,
                        "shortIds": [RANDOM_SHORT_ID, ""]
                    }
                }
            }]
        })
    }

    #[test]
    fn resolve_fills_every_placeholder() {
        let resolved = settings(reality_template()).resolve(None).unwrap();
        let text = resolved.to_string();
        assert!(!text.contains("{{"), "{text}");
        let reality = &resolved["inbounds"][0]["streamSettings"]["realitySettings"];
        keys::reality_public_key(reality["privateKey"].as_str().unwrap()).unwrap();
        assert_eq!(reality["shortIds"][0].as_str().unwrap().len(), 16);
        assert_eq!(reality["shortIds"][1], "");
        let path = resolved["inbounds"][0]["streamSettings"]["xhttpSettings"]["path"]
            .as_str()
            .unwrap();
        assert!(path.starts_with('/') && path.len() == 17);
        Uuid::parse_str(
            resolved["inbounds"][0]["settings"]["clients"][0]["id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn resolve_generates_distinct_values() {
        let s = settings(reality_template());
        let a = s.resolve(None).unwrap();
        let b = s.resolve(None).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn resolve_reuses_previous_values_for_same_tag() {
        let s = settings(reality_template());
        let first = s.resolve(None).unwrap();
        let second = s.resolve(Some(&first)).unwrap();
        assert_eq!(first, second);

        let mut renamed = reality_template();
        renamed["inbounds"][0]["tag"] = json!("other");
        let third = settings(renamed).resolve(Some(&first)).unwrap();
        assert_ne!(
            third["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"],
            first["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
        );
    }

    #[test]
    fn client_placeholders_reuse_by_email() {
        let mut previous = settings(reality_template()).resolve(None).unwrap();
        previous["inbounds"][0]["settings"]["clients"] =
            json!([{ "id": "alice-id", "email": "alice" }, { "id": "seed-id", "email": "seed" }]);
        let mut v = reality_template();
        v["inbounds"][0]["settings"]["clients"] =
            json!([{ "id": RANDOM_UUID, "email": "seed" }, { "id": RANDOM_UUID }]);
        let resolved = settings(v).resolve(Some(&previous)).unwrap();
        let clients = &resolved["inbounds"][0]["settings"]["clients"];
        assert_eq!(clients[0]["id"], "seed-id");
        Uuid::parse_str(clients[1]["id"].as_str().unwrap()).unwrap();
    }

    #[test]
    fn literal_values_are_kept() {
        let mut v = reality_template();
        v["inbounds"][0]["streamSettings"]["realitySettings"]["shortIds"] = json!(["abcd"]);
        let resolved = settings(v).resolve(None).unwrap();
        assert_eq!(
            resolved["inbounds"][0]["streamSettings"]["realitySettings"]["shortIds"],
            json!(["abcd"])
        );
    }

    #[test]
    fn validate_rejects_unknown_placeholder() {
        let mut v = reality_template();
        v["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"] =
            json!("{{RANDOM_KEY}}");
        let err = settings(v).validate().unwrap_err();
        assert!(err.to_string().contains("RANDOM_KEY"), "{err}");
    }

    #[test]
    fn validate_rejects_bad_structure() {
        assert!(settings(json!([])).validate().is_err());
        assert!(settings(json!({})).validate().is_err());
        assert!(settings(json!({ "inbounds": [] })).validate().is_err());
        let dup = json!({ "inbounds": [{ "tag": "a" }, { "tag": "a" }] });
        assert!(settings(dup).validate().is_err());
        settings(reality_template()).validate().unwrap();
    }
}
