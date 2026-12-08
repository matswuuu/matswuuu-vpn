//! Server config templates: a backend's real `config.json` in which string values can be
//! placeholders (e.g. `"{{RANDOM_UUID}}"`) that `install` replaces with fresh random values.

use std::collections::HashSet;
use std::fmt::Write;
use vpn_i18n::tr;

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

/// XHTTP anti-pattern tuning placeholders; rendered per instance, reused on reinstall.
/// `XHTTP_X_PADDING_BYTES` is Xray `xPaddingBytes` / sing-box `x_padding_bytes`.
pub const XHTTP_X_PADDING_BYTES: &str = "{{XHTTP_X_PADDING_BYTES}}";
pub const XHTTP_X_PADDING_OBFS_MODE: &str = "{{XHTTP_X_PADDING_OBFS_MODE}}";
pub const XHTTP_X_PADDING_KEY: &str = "{{XHTTP_X_PADDING_KEY}}";
pub const XHTTP_X_PADDING_HEADER: &str = "{{XHTTP_X_PADDING_HEADER}}";
pub const XHTTP_X_PADDING_PLACEMENT: &str = "{{XHTTP_X_PADDING_PLACEMENT}}";
pub const XHTTP_X_PADDING_METHOD: &str = "{{XHTTP_X_PADDING_METHOD}}";
pub const XHTTP_SC_MAX_EACH_POST_BYTES: &str = "{{XHTTP_SC_MAX_EACH_POST_BYTES}}";
pub const XHTTP_SC_MIN_POSTS_INTERVAL_MS: &str = "{{XHTTP_SC_MIN_POSTS_INTERVAL_MS}}";
pub const XHTTP_SC_MAX_BUFFERED_POSTS: &str = "{{XHTTP_SC_MAX_BUFFERED_POSTS}}";
pub const XHTTP_SC_STREAM_UP_SERVER_SECS: &str = "{{XHTTP_SC_STREAM_UP_SERVER_SECS}}";
pub const XHTTP_XMUX_MAX_CONCURRENCY: &str = "{{XHTTP_XMUX_MAX_CONCURRENCY}}";
pub const XHTTP_XMUX_C_MAX_REUSE_TIMES: &str = "{{XHTTP_XMUX_C_MAX_REUSE_TIMES}}";
pub const XHTTP_XMUX_H_MAX_REQUEST_TIMES: &str = "{{XHTTP_XMUX_H_MAX_REQUEST_TIMES}}";
pub const XHTTP_XMUX_H_MAX_REUSABLE_SECS: &str = "{{XHTTP_XMUX_H_MAX_REUSABLE_SECS}}";
pub const XHTTP_XMUX_H_KEEP_ALIVE_PERIOD: &str = "{{XHTTP_XMUX_H_KEEP_ALIVE_PERIOD}}";

/// XHTTP placeholders rendered as `"min-max"` range strings.
pub const XHTTP_RANGE_PLACEHOLDERS: [&str; 8] = [
    XHTTP_X_PADDING_BYTES,
    XHTTP_SC_MAX_EACH_POST_BYTES,
    XHTTP_SC_MIN_POSTS_INTERVAL_MS,
    XHTTP_SC_STREAM_UP_SERVER_SECS,
    XHTTP_XMUX_MAX_CONCURRENCY,
    XHTTP_XMUX_C_MAX_REUSE_TIMES,
    XHTTP_XMUX_H_MAX_REQUEST_TIMES,
    XHTTP_XMUX_H_MAX_REUSABLE_SECS,
];

/// XHTTP placeholders rendered as plain numbers (not ranges in pinned cores).
pub const XHTTP_NUMBER_PLACEHOLDERS: [&str; 2] =
    [XHTTP_SC_MAX_BUFFERED_POSTS, XHTTP_XMUX_H_KEEP_ALIVE_PERIOD];

/// XHTTP placeholders rendered as strings; reused on reinstall.
pub const XHTTP_STRING_PLACEHOLDERS: [&str; 4] = [
    XHTTP_X_PADDING_KEY,
    XHTTP_X_PADDING_HEADER,
    XHTTP_X_PADDING_PLACEMENT,
    XHTTP_X_PADDING_METHOD,
];

pub const PLACEHOLDERS: [&str; 23] = [
    RANDOM_REALITY_PRIVATE_KEY,
    RANDOM_SHORT_ID,
    RANDOM_UUID,
    RANDOM_PASSWORD,
    RANDOM_PATH,
    RANDOM_HEX,
    RANDOM_BASE64_16,
    RANDOM_BASE64_32,
    XHTTP_X_PADDING_BYTES,
    XHTTP_X_PADDING_OBFS_MODE,
    XHTTP_X_PADDING_KEY,
    XHTTP_X_PADDING_HEADER,
    XHTTP_X_PADDING_PLACEMENT,
    XHTTP_X_PADDING_METHOD,
    XHTTP_SC_MAX_EACH_POST_BYTES,
    XHTTP_SC_MIN_POSTS_INTERVAL_MS,
    XHTTP_SC_MAX_BUFFERED_POSTS,
    XHTTP_SC_STREAM_UP_SERVER_SECS,
    XHTTP_XMUX_MAX_CONCURRENCY,
    XHTTP_XMUX_C_MAX_REUSE_TIMES,
    XHTTP_XMUX_H_MAX_REQUEST_TIMES,
    XHTTP_XMUX_H_MAX_REUSABLE_SECS,
    XHTTP_XMUX_H_KEEP_ALIVE_PERIOD,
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

/// Self-steal REALITY: where the inbound borrows its TLS handshake from, the server's own site
/// on loopback. xray `realitySettings.target` becomes `127.0.0.1:<local port>`; sing-box
/// `tls.reality.handshake.server` becomes `127.0.0.1` (and `server_port` the local port).
/// Filled by `set_self_steal` (see [`self_steal`](super::self_steal)); `install` refuses a
/// config still holding it.
pub const SELF_STEAL_REALITY_TARGET: &str = "{{SELF_STEAL_REALITY_TARGET}}";
/// Self-steal REALITY: the server's own domain, as xray `realitySettings.serverNames[]` or
/// sing-box `tls.server_name`. Filled with [`SELF_STEAL_REALITY_TARGET`].
pub const SELF_STEAL_REALITY_SERVER_NAME: &str = "{{SELF_STEAL_REALITY_SERVER_NAME}}";

/// Placeholders filled from the self-steal settings (the own domain and local site port).
pub const SELF_STEAL_PLACEHOLDERS: [&str; 2] =
    [SELF_STEAL_REALITY_TARGET, SELF_STEAL_REALITY_SERVER_NAME];

/// Placeholders an xray template may use beyond [`PLACEHOLDERS`].
pub(crate) const XRAY_EXTRA: [&str; 4] = [
    AUTO_REALITY_TARGET,
    AUTO_REALITY_SERVER_NAME,
    SELF_STEAL_REALITY_TARGET,
    SELF_STEAL_REALITY_SERVER_NAME,
];

/// Whether `s` looks like a placeholder, known or not.
pub(crate) fn is_placeholder_like(s: &str) -> bool {
    s.starts_with("{{") && s.ends_with("}}")
}

fn unknown_placeholder(s: &str) -> BackendError {
    config_err(tr!(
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
                    .map_err(|e| $crate::error::config_err(::vpn_i18n::tr!("{} settings: {}", $backend, e)))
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
                $crate::backend::template::validate(&self.config, $backend, $extra)?;
                $crate::backend::validate_template_fingerprints(&self.config)?;
                Ok(())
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

fn render_range(r: Option<crate::backend::xhttp::RangeU32>) -> String {
    match r {
        Some(r) => match r.render() {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            _ => unreachable!(),
        },
        None => String::new(),
    }
}

fn generate(placeholder: &str) -> Result<String, BackendError> {
    Ok(match placeholder {
        RANDOM_REALITY_PRIVATE_KEY => keys::generate_reality_private_key()?,
        RANDOM_SHORT_ID | RANDOM_HEX => keys::random_hex::<8>()?,
        RANDOM_UUID => Uuid::new_v4().to_string(),
        RANDOM_PASSWORD => keys::random_password()?,
        RANDOM_PATH => format!("/{}", keys::random_hex::<8>()?),
        RANDOM_BASE64_16 => keys::random_base64::<16>()?,
        RANDOM_BASE64_32 => keys::random_base64::<32>()?,
        XHTTP_X_PADDING_BYTES
        | XHTTP_SC_MAX_EACH_POST_BYTES
        | XHTTP_SC_MIN_POSTS_INTERVAL_MS
        | XHTTP_SC_STREAM_UP_SERVER_SECS
        | XHTTP_XMUX_MAX_CONCURRENCY
        | XHTTP_XMUX_C_MAX_REUSE_TIMES
        | XHTTP_XMUX_H_MAX_REQUEST_TIMES
        | XHTTP_XMUX_H_MAX_REUSABLE_SECS => {
            let t = crate::backend::xhttp::XHttpTuning::non_patterned();
            match placeholder {
                XHTTP_X_PADDING_BYTES => render_range(t.x_padding_bytes),
                XHTTP_SC_MAX_EACH_POST_BYTES => render_range(t.sc_max_each_post_bytes),
                XHTTP_SC_MIN_POSTS_INTERVAL_MS => render_range(t.sc_min_posts_interval_ms),
                XHTTP_SC_STREAM_UP_SERVER_SECS => render_range(t.sc_stream_up_server_secs),
                XHTTP_XMUX_MAX_CONCURRENCY => render_range(t.xmux.and_then(|x| x.max_concurrency)),
                XHTTP_XMUX_C_MAX_REUSE_TIMES => {
                    render_range(t.xmux.and_then(|x| x.c_max_reuse_times))
                }
                XHTTP_XMUX_H_MAX_REQUEST_TIMES => {
                    render_range(t.xmux.and_then(|x| x.h_max_request_times))
                }
                XHTTP_XMUX_H_MAX_REUSABLE_SECS => {
                    render_range(t.xmux.and_then(|x| x.h_max_reusable_secs))
                }
                _ => unreachable!(),
            }
        }
        other => return Err(config_err(tr!("unknown placeholder {other:?}"))),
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
        return Err(config_err(tr!("{backend} settings must be a JSON object")));
    }
    let inbounds = config
        .get("inbounds")
        .and_then(Value::as_array)
        .filter(|i| !i.is_empty())
        .ok_or_else(|| {
            config_err(tr!(
                "{backend} settings need a non-empty \"inbounds\" array"
            ))
        })?;
    let mut tags = HashSet::new();
    for inbound in inbounds {
        if let Some(tag) = inbound.get("tag").and_then(Value::as_str) {
            if !tags.insert(tag) {
                return Err(config_err(tr!("duplicate inbound tag {tag:?}")));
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
            if let Some(old) = old {
                carry_xhttp_tuning(inbound, old);
            }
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

/// Reinstalling a template over an existing XHTTP inbound keeps tuning the template doesn't
/// mention; explicitly rendered placeholders/values in the template still win. `substitute`
/// separately restores placeholder values from `old`. Both Xray and sing-box XHTTP keys.
fn carry_xhttp_tuning(inbound: &mut Value, old: &Value) {
    // Xray
    let new_xhttp = inbound.pointer_mut("/streamSettings/xhttpSettings");
    let old_xhttp = old.pointer("/streamSettings/xhttpSettings");
    if let (Some(Value::Object(new_xhttp)), Some(Value::Object(old_xhttp))) = (new_xhttp, old_xhttp)
    {
        for (key, value) in old_xhttp {
            if key != "path" && key != "host" && key != "mode" && !new_xhttp.contains_key(key) {
                new_xhttp.insert(key.clone(), value.clone());
            }
        }
    }

    // sing-box-extended
    let new_transport = inbound.pointer_mut("/transport");
    let old_transport = old.pointer("/transport");
    if let (Some(Value::Object(new_t)), Some(Value::Object(old_t))) = (new_transport, old_transport)
    {
        let new_xhttp = new_t.get("type").and_then(Value::as_str) == Some("xhttp");
        let old_xhttp = old_t.get("type").and_then(Value::as_str) == Some("xhttp");
        if new_xhttp && old_xhttp {
            for (key, value) in old_t {
                match key.as_str() {
                    "type" | "path" | "host" | "mode" => {}
                    _ if !new_t.contains_key(key) => {
                        new_t.insert(key.clone(), value.clone());
                    }
                    _ => {}
                }
            }
        }
    }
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
        Value::String(s) if s == XHTTP_X_PADDING_OBFS_MODE => {
            let reused = old
                .and_then(|o| o.pointer(pointer))
                .and_then(Value::as_bool);
            *v = Value::Bool(reused.unwrap_or(false));
        }
        Value::String(s) if XHTTP_STRING_PLACEHOLDERS.contains(&s.as_str()) => {
            let placeholder = s.clone();
            let reused = old
                .and_then(|o| o.pointer(pointer))
                .and_then(Value::as_str)
                .filter(|o| !o.is_empty() && !is_placeholder_like(o));
            let generated = match placeholder.as_str() {
                XHTTP_X_PADDING_KEY => "x_padding",
                XHTTP_X_PADDING_HEADER => "X-Padding",
                XHTTP_X_PADDING_PLACEMENT => "queryInHeader",
                XHTTP_X_PADDING_METHOD => "repeat-x",
                _ => unreachable!(),
            };
            *v = Value::String(reused.unwrap_or(generated).to_string());
        }
        Value::String(s) if XHTTP_RANGE_PLACEHOLDERS.contains(&s.as_str()) => {
            let placeholder = s.clone();
            let reused = old.and_then(|o| o.pointer(pointer)).filter(|o| match o {
                Value::String(s) => !s.is_empty() && !is_placeholder_like(s),
                Value::Number(_) => true,
                _ => false,
            });
            *v = match reused {
                Some(value) => value.clone(),
                None => Value::String(generate(&placeholder)?),
            };
        }
        Value::String(s) if XHTTP_NUMBER_PLACEHOLDERS.contains(&s.as_str()) => {
            let placeholder = s.clone();
            let reused = old
                .and_then(|o| o.pointer(pointer))
                .and_then(Value::as_u64)
                .filter(|n| u32::try_from(*n).is_ok());
            let generated = if placeholder == XHTTP_SC_MAX_BUFFERED_POSTS {
                crate::backend::xhttp::XHttpTuning::non_patterned()
                    .sc_max_buffered_posts
                    .unwrap_or(30)
            } else {
                crate::backend::xhttp::XHttpTuning::non_patterned()
                    .xmux
                    .and_then(|x| x.h_keep_alive_period)
                    .unwrap_or(30)
            };
            *v = Value::from(reused.unwrap_or_else(|| u64::from(generated)));
        }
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
