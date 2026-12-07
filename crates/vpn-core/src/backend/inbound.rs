//! The inbounds of xray and sing-box JSON configs and the users in them.

use serde_json::{json, Map, Value};
use vpn_i18n::tr;

use super::template::UserLayout;
use super::xray::{Flow, VISION_FLOW};
use crate::error::{config_err, BackendError};

fn tag(inbound: &Value) -> Option<&str> {
    inbound.get("tag").and_then(Value::as_str)
}

/// The inbound tagged `tag`.
pub(crate) fn find_tagged<'a>(inbounds: &'a [Value], tag_: &str) -> Option<&'a Value> {
    inbounds.iter().find(|i| tag(i) == Some(tag_))
}

/// Index of the inbound tagged `tag`.
pub(crate) fn position_tagged(inbounds: &[Value], tag_: &str) -> Result<usize, BackendError> {
    inbounds
        .iter()
        .position(|i| tag(i) == Some(tag_))
        .ok_or_else(|| config_err(tr!("inbound with tag {tag_:?} not found")))
}

/// The config's `inbounds` array.
pub(crate) fn inbounds_mut(root: &mut Value) -> Result<&mut Vec<Value>, BackendError> {
    root.get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| config_err(tr!("config has no inbounds array")))
}

impl UserLayout {
    /// The name of user `entry`: its first naming field (e.g. `email`, or `name` and then
    /// `username` in sing-box) it has.
    fn name_of(self, entry: &Value) -> Option<&str> {
        self.names.iter().find_map(|key| entry.get(*key)?.as_str())
    }

    /// Whether `entry` is the user named `user`.
    pub fn is_user(self, entry: &Value, user: &str) -> bool {
        self.name_of(entry) == Some(user)
    }

    /// The users array of `inbound`, if it has one.
    pub fn users_mut(self, inbound: &mut Value) -> Option<&mut Vec<Value>> {
        inbound
            .pointer_mut(self.users)
            .and_then(Value::as_array_mut)
    }

    /// The users array of `inbound`, created (with the objects leading to it) if missing.
    pub fn users_or_insert(self, inbound: &mut Value) -> Result<&mut Vec<Value>, BackendError> {
        let not_object = |what: &str| config_err(tr!("inbound {what} must be an object"));
        let mut segments = self.users.trim_start_matches('/').split('/').peekable();
        let mut map: &mut Map<String, Value> =
            inbound.as_object_mut().ok_or_else(|| not_object("entry"))?;
        while let Some(segment) = segments.next() {
            if segments.peek().is_none() {
                return map
                    .entry(segment)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or_else(|| config_err(tr!("inbound {segment} must be an array")));
            }
            map = map
                .entry(segment)
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| not_object(segment))?;
        }
        unreachable!("a user layout points at least one level into the inbound")
    }

    /// Remove `user` from every inbound that `holds_users`; whether any was removed.
    pub fn remove_user(
        self,
        inbounds: &mut [Value],
        user: &str,
        holds_users: impl Fn(&Value) -> bool,
    ) -> bool {
        let mut removed = false;
        for inbound in inbounds.iter_mut().filter(|i| holds_users(i)) {
            if let Some(users) = self.users_mut(inbound) {
                let before = users.len();
                users.retain(|u| !self.is_user(u, user));
                removed |= users.len() != before;
            }
        }
        removed
    }

    /// Keep the users of inbounds whose tag is unchanged and that `same_kind` says still take
    /// them: old users are appended unless the config already lists a user with the same name.
    /// The vision flow is dropped from users of an inbound that no longer `supports_vision`.
    pub fn carry_users(
        self,
        config: &mut Value,
        previous: &Value,
        same_kind: impl Fn(&Value, &Value) -> bool,
        supports_vision: impl Fn(&Value) -> bool,
    ) -> Result<(), BackendError> {
        let Some(old_inbounds) = previous.get("inbounds").and_then(Value::as_array) else {
            return Ok(());
        };
        let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) else {
            return Ok(());
        };
        for inbound in inbounds {
            let Some(old) = tag(inbound).and_then(|t| find_tagged(old_inbounds, t)) else {
                continue;
            };
            if !same_kind(inbound, old) {
                continue;
            }
            let vision = supports_vision(inbound);
            let old_users = old
                .pointer(self.users)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let users = self.users_or_insert(inbound)?;
            for mut user in old_users {
                let listed = self
                    .name_of(&user)
                    .is_some_and(|name| users.iter().any(|u| self.is_user(u, name)));
                if listed {
                    continue;
                }
                if !vision {
                    if let Some(obj) = user.as_object_mut() {
                        obj.remove("flow");
                    }
                }
                users.push(user);
            }
        }
        Ok(())
    }
}

/// The flow for a new user of inbound `tag`: `requested`, or vision where it is supported.
/// `requirement` says what vision needs, for the error when it is requested but unsupported.
pub(crate) fn resolve_flow(
    tag: &str,
    supports_vision: bool,
    requested: Option<Flow>,
    requirement: &str,
) -> Result<Option<&'static str>, BackendError> {
    match requested {
        Some(Flow::None) => Ok(None),
        Some(Flow::Vision) if !supports_vision => Err(config_err(tr!(
            "inbound {tag:?} does not support the vision flow (needs {requirement})"
        ))),
        Some(Flow::Vision) => Ok(Some(VISION_FLOW)),
        None => Ok(supports_vision.then_some(VISION_FLOW)),
    }
}

/// The REALITY short id for a client: `requested` if the inbound lists it (in `field`),
/// otherwise the inbound's first one.
pub(crate) fn pick_short_id(
    requested: Option<&String>,
    short_ids: &[String],
    field: &str,
) -> Result<Option<String>, BackendError> {
    match requested {
        Some(id) if !short_ids.contains(id) => Err(config_err(tr!(
            "short id {id:?} is not in the inbound's reality {field}"
        ))),
        Some(id) => Ok(Some(id.clone())),
        None => Ok(short_ids.first().cloned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XRAY: UserLayout = UserLayout {
        users: "/settings/clients",
        names: &["email"],
    };

    #[test]
    fn users_or_insert_creates_the_path() {
        let mut inbound = json!({ "tag": "in" });
        XRAY.users_or_insert(&mut inbound)
            .unwrap()
            .push(json!({ "email": "a" }));
        assert_eq!(inbound["settings"]["clients"], json!([{ "email": "a" }]));
        assert!(XRAY
            .users_or_insert(&mut json!({ "settings": [] }))
            .is_err());
        assert!(XRAY
            .users_or_insert(&mut json!({ "settings": { "clients": {} } }))
            .is_err());
    }

    #[test]
    fn remove_and_carry_users() {
        let mut inbounds = vec![
            json!({ "tag": "in", "settings": { "clients": [{ "email": "a" }, { "email": "b" }] } }),
        ];
        assert!(XRAY.remove_user(&mut inbounds, "a", |_| true));
        assert!(!XRAY.remove_user(&mut inbounds, "a", |_| true));

        let previous = json!({ "inbounds": [{ "tag": "in", "settings": { "clients": [
            { "email": "a", "flow": VISION_FLOW }, { "email": "b" }
        ] } }] });
        let mut config = json!({ "inbounds": [{ "tag": "in", "settings": { "clients": [{ "email": "b", "id": 1 }] } }] });
        XRAY.carry_users(&mut config, &previous, |_, _| true, |_| false)
            .unwrap();
        assert_eq!(
            config["inbounds"][0]["settings"]["clients"],
            json!([{ "email": "b", "id": 1 }, { "email": "a" }])
        );
    }

    #[test]
    fn flow_and_short_id() {
        assert_eq!(
            resolve_flow("t", true, None, "x").unwrap(),
            Some(VISION_FLOW)
        );
        assert_eq!(resolve_flow("t", false, None, "x").unwrap(), None);
        assert!(resolve_flow("t", false, Some(Flow::Vision), "x").is_err());
        let ids = ["ab".to_string(), "cd".to_string()];
        assert_eq!(
            pick_short_id(None, &ids, "shortIds").unwrap().as_deref(),
            Some("ab")
        );
        let cd = "cd".to_string();
        assert_eq!(
            pick_short_id(Some(&cd), &ids, "shortIds")
                .unwrap()
                .as_deref(),
            Some("cd")
        );
        assert!(pick_short_id(Some(&"ef".to_string()), &ids, "shortIds").is_err());
    }
}
