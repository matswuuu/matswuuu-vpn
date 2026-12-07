//! Server config templates: a backend's real `config.json` in which string values can be
//! placeholders (e.g. `"{{RANDOM_UUID}}"`) that `install` replaces with fresh random values.

use std::collections::HashSet;
use std::fmt::Write;

use serde_json::Value;
use uuid::Uuid;

use super::keys;
use crate::error::{config_err, BackendError};

/// x25519 private key for a REALITY private key (base64url, like `xray x25519`).
pub const RANDOM_REALITY_PRIVATE_KEY: &str = "{{RANDOM_REALITY_PRIVATE_KEY}}";
/// 16 hex chars, for REALITY short ids.
pub const RANDOM_SHORT_ID: &str = "{{RANDOM_SHORT_ID}}";
/// UUIDv4, e.g. a vless/vmess client id.
pub const RANDOM_UUID: &str = "{{RANDOM_UUID}}";
/// 32 hex chars, e.g. a trojan password.
pub const RANDOM_PASSWORD: &str = "{{RANDOM_PASSWORD}}";
/// `/` followed by 16 hex chars, for ws/httpupgrade/xhttp `path`.
pub const RANDOM_PATH: &str = "{{RANDOM_PATH}}";
/// 16 hex chars, e.g. a grpc service name.
pub const RANDOM_HEX: &str = "{{RANDOM_HEX}}";
/// 16 random bytes in base64, e.g. a `2022-blake3-aes-128-gcm` shadowsocks key.
pub const RANDOM_BASE64_16: &str = "{{RANDOM_BASE64_16}}";
/// 32 random bytes in base64, e.g. a `2022-blake3-aes-256-gcm` shadowsocks key.
pub const RANDOM_BASE64_32: &str = "{{RANDOM_BASE64_32}}";

pub const PLACEHOLDERS: [&str; 8] = [
    RANDOM_REALITY_PRIVATE_KEY,
    RANDOM_SHORT_ID,
    RANDOM_UUID,
    RANDOM_PASSWORD,
    RANDOM_PATH,
    RANDOM_HEX,
    RANDOM_BASE64_16,
    RANDOM_BASE64_32,
];

/// xray only: `realitySettings.target` of a REALITY inbound, replaced on install with
/// `<site>:443` for a site picked by probing candidates from the server (see
/// `xray::discover`).
pub const AUTO_REALITY_TARGET: &str = "{{AUTO_REALITY_TARGET}}";
/// xray only: an entry of `realitySettings.serverNames`, replaced with the site picked for
/// [`AUTO_REALITY_TARGET`].
pub const AUTO_REALITY_SERVER_NAME: &str = "{{AUTO_REALITY_SERVER_NAME}}";

/// Placeholders the xray backend fills by probing the server rather than from random values.
pub const XRAY_DISCOVERED: [&str; 2] = [AUTO_REALITY_TARGET, AUTO_REALITY_SERVER_NAME];

/// Whether `s` looks like a placeholder, known or not.
pub(crate) fn is_placeholder_like(s: &str) -> bool {
    s.starts_with("{{") && s.ends_with("}}")
}

fn unknown_placeholder(s: &str) -> BackendError {
    config_err(format!(
        "unknown placeholder {s:?}; known: {}",
        PLACEHOLDERS.join(", ")
    ))
}

/// Defines the server settings type of a JSON-configured backend: a complete server
/// `config.json`, optionally containing placeholders, that `install` resolves.
///
/// `$backend` names the backend in messages, `$users` is its [`UserLayout`] and `$extra` lists
/// placeholders beyond [`PLACEHOLDERS`] that the backend resolves itself before `resolve`.
macro_rules! json_server_settings {
    ($(#[$meta:meta])* $name:ident, $backend:literal, $users:expr) => {
        $crate::backend::template::json_server_settings!(
            $(#[$meta])* $name, $backend, $users, &[]
        );
    };
    ($(#[$meta:meta])* $name:ident, $backend:literal, $users:expr, $extra:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        pub struct $name {
            config: serde_json::Value,
        }

        impl $name {
            pub fn from_value(config: serde_json::Value) -> Self {
                Self { config }
            }

            pub fn from_json(bytes: &[u8]) -> Result<Self, $crate::error::BackendError> {
                serde_json::from_slice(bytes)
                    .map(Self::from_value)
                    .map_err(|e| $crate::error::config_err(format!(concat!($backend, " settings: {}"), e)))
            }

            pub fn config(&self) -> &serde_json::Value {
                &self.config
            }

            pub(crate) fn config_mut(&mut self) -> &mut serde_json::Value {
                &mut self.config
            }

            /// Structural checks that don't need the server; the backend itself validates the
            /// rest before the config goes live.
            pub fn validate(&self) -> Result<(), $crate::error::BackendError> {
                $crate::backend::template::validate(&self.config, $backend, $extra)
            }

            /// The config with every placeholder replaced. A placeholder inside an inbound
            /// reuses the value found at the same place in `previous`'s inbound with the same
            /// tag, so reinstalling keeps REALITY keys, short ids, paths and so on (and with
            /// them existing client links). Users are matched by name.
            pub(crate) fn resolve(
                &self,
                previous: Option<&serde_json::Value>,
            ) -> Result<serde_json::Value, $crate::error::BackendError> {
                $crate::backend::template::resolve(&self.config, previous, $users)
            }
        }
    };
}
pub(crate) use json_server_settings;

fn generate(placeholder: &str) -> Result<String, BackendError> {
    Ok(match placeholder {
        RANDOM_REALITY_PRIVATE_KEY => keys::generate_reality_private_key()?,
        RANDOM_SHORT_ID | RANDOM_HEX => keys::random_hex::<8>()?,
        RANDOM_UUID => Uuid::new_v4().to_string(),
        RANDOM_PASSWORD => keys::random_password()?,
        RANDOM_PATH => format!("/{}", keys::random_hex::<8>()?),
        RANDOM_BASE64_16 => keys::random_base64::<16>()?,
        RANDOM_BASE64_32 => keys::random_base64::<32>()?,
        other => return Err(config_err(format!("unknown placeholder {other:?}"))),
    })
}

/// `value` with a placeholder (see [`PLACEHOLDERS`]) replaced by a fresh value; other strings
/// are returned as they are, except unknown `{{...}}` placeholders, which are rejected.
pub fn resolve_placeholder(value: &str) -> Result<String, BackendError> {
    if PLACEHOLDERS.contains(&value) {
        generate(value)
    } else if is_placeholder_like(value) {
        Err(unknown_placeholder(value))
    } else {
        Ok(value.to_string())
    }
}

/// Where a backend keeps an inbound's users and what identifies one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UserLayout {
    /// JSON pointer from the inbound to its users array, e.g. `/settings/clients`.
    pub users: &'static str,
    /// Fields naming a user, e.g. `email`; the first one a user has identifies them.
    pub names: &'static [&'static str],
}

/// Structural checks that don't need the server: a JSON object with a non-empty `inbounds`
/// array, unique inbound tags and only known placeholders ([`PLACEHOLDERS`] and `extra`).
/// `backend` names it in messages.
pub(crate) fn validate(config: &Value, backend: &str, extra: &[&str]) -> Result<(), BackendError> {
    if !config.is_object() {
        return Err(config_err(format!(
            "{backend} settings must be a JSON object"
        )));
    }
    let inbounds = config
        .get("inbounds")
        .and_then(Value::as_array)
        .filter(|i| !i.is_empty())
        .ok_or_else(|| {
            config_err(format!(
                "{backend} settings need a non-empty \"inbounds\" array"
            ))
        })?;
    let mut tags = HashSet::new();
    for inbound in inbounds {
        if let Some(tag) = inbound.get("tag").and_then(Value::as_str) {
            if !tags.insert(tag) {
                return Err(config_err(format!("duplicate inbound tag {tag:?}")));
            }
        }
    }
    check_placeholders(config, extra)
}

/// `config` with every placeholder replaced. A placeholder inside an inbound reuses the value
/// found at the same place in `previous`'s inbound with the same tag, so reinstalling keeps
/// REALITY keys, short ids, paths and so on (and with them existing client links). Users are
/// matched by name instead of by position; a user without one gets fresh values.
pub(crate) fn resolve(
    config: &Value,
    previous: Option<&Value>,
    layout: UserLayout,
) -> Result<Value, BackendError> {
    let mut config = config.clone();
    let old_inbounds = previous
        .and_then(|p| p.get("inbounds"))
        .and_then(Value::as_array);
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds {
            let old = inbound
                .get("tag")
                .and_then(Value::as_str)
                .and_then(|tag| super::inbound::find_tagged(old_inbounds?, tag));
            if let Some(users) = inbound
                .pointer_mut(layout.users)
                .and_then(Value::as_array_mut)
            {
                for user in users {
                    let old_user = old_user(old, user, layout);
                    substitute(user, old_user, &mut String::new())?;
                }
            }
            substitute(inbound, old, &mut String::new())?;
        }
    }
    substitute(&mut config, None, &mut String::new())?;
    Ok(config)
}

fn old_user<'a>(
    old_inbound: Option<&'a Value>,
    user: &Value,
    layout: UserLayout,
) -> Option<&'a Value> {
    let (key, name) = layout
        .names
        .iter()
        .find_map(|key| Some((*key, user.get(*key)?.as_str()?)))?;
    old_inbound?
        .pointer(layout.users)?
        .as_array()?
        .iter()
        .find(|u| u.get(key).and_then(Value::as_str) == Some(name))
}

fn check_placeholders(v: &Value, extra: &[&str]) -> Result<(), BackendError> {
    match v {
        Value::String(s)
            if is_placeholder_like(s)
                && !PLACEHOLDERS.contains(&s.as_str())
                && !extra.contains(&s.as_str()) =>
        {
            Err(unknown_placeholder(s))
        }
        Value::Array(items) => items.iter().try_for_each(|i| check_placeholders(i, extra)),
        Value::Object(map) => map.values().try_for_each(|i| check_placeholders(i, extra)),
        _ => Ok(()),
    }
}

/// Replace placeholders in `v`, preferring the string at the same JSON pointer in `old`.
fn substitute(
    v: &mut Value,
    old: Option<&Value>,
    pointer: &mut String,
) -> Result<(), BackendError> {
    match v {
        Value::String(s) if PLACEHOLDERS.contains(&s.as_str()) => {
            let reused = old
                .and_then(|o| o.pointer(pointer))
                .and_then(Value::as_str)
                .filter(|o| !o.is_empty() && !is_placeholder_like(o));
            *s = match reused {
                Some(value) => value.to_string(),
                None => generate(s)?,
            };
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                let len = pointer.len();
                let _ = write!(pointer, "/{i}");
                substitute(item, old, pointer)?;
                pointer.truncate(len);
            }
        }
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let len = pointer.len();
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                substitute(item, old, pointer)?;
                pointer.truncate(len);
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_placeholder_generates_or_passes_through() {
        assert_eq!(resolve_placeholder("plain").unwrap(), "plain");
        assert_eq!(resolve_placeholder(RANDOM_PASSWORD).unwrap().len(), 32);
        assert_eq!(resolve_placeholder(RANDOM_BASE64_16).unwrap().len(), 24);
        assert_eq!(resolve_placeholder(RANDOM_BASE64_32).unwrap().len(), 44);
        assert!(resolve_placeholder("{{NOPE}}").is_err());
    }
}
