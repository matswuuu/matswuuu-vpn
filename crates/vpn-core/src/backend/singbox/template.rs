//! sing-box server config templates: a real sing-box `config.json` in which string values can
//! be placeholders (see [`PLACEHOLDERS`](crate::backend::template::PLACEHOLDERS)) that `install`
//! replaces with fresh random values.

use crate::backend::template::{json_server_settings, UserLayout, SELF_STEAL_PLACEHOLDERS};

/// Protocol users have a `name`; socks/http/mixed inbound users a `username`.
pub(super) const USERS: UserLayout = UserLayout {
    users: "/users",
    names: &["name", "username"],
};

json_server_settings!(
    /// Server settings for `SingBoxBackend::install`: a complete sing-box server
    /// `config.json`, optionally containing placeholders (including
    /// [`SELF_STEAL_PLACEHOLDERS`]). sing-box itself checks the config (`sing-box check`)
    /// before it goes live.
    SingBoxServerSettings,
    "sing-box",
    USERS,
    &SELF_STEAL_PLACEHOLDERS
);

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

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
    fn reinstall_preserves_xhttp_tuning_and_is_idempotent() {
        let path = crate::test_support::example_config("sing-box/vless-reality-xhttp.json");
        let shipped = SingBoxServerSettings::from_json(&std::fs::read(path).unwrap()).unwrap();
        let first = shipped.resolve(None).unwrap();
        assert_eq!(shipped.resolve(Some(&first)).unwrap(), first);

        let mut customized = first;
        let t = customized["inbounds"][0]["transport"]
            .as_object_mut()
            .unwrap();
        t.insert("x_padding_bytes".into(), json!("222-333"));
        t.insert("x_padding_obfs_mode".into(), json!(true));
        t.insert("x_padding_key".into(), json!("xp"));
        t.insert("x_padding_header".into(), json!("X-Pad"));
        t.insert("x_padding_placement".into(), json!("header"));
        t.insert("x_padding_method".into(), json!("tokenish"));
        t.insert("sc_max_each_post_bytes".into(), json!("1100000-1200000"));
        t.insert("sc_min_posts_interval_ms".into(), json!("31-62"));
        t.insert("sc_max_buffered_posts".into(), json!(33));
        t.insert("sc_stream_up_server_secs".into(), json!("21-79"));
        t.insert(
            "xmux".into(),
            json!({"max_concurrency": "17-33", "h_max_request_times": "601-899"}),
        );
        let reapply = shipped.resolve(Some(&customized)).unwrap();
        let got = &reapply["inbounds"][0]["transport"];
        for key in [
            "x_padding_bytes",
            "x_padding_obfs_mode",
            "x_padding_key",
            "x_padding_header",
            "x_padding_placement",
            "x_padding_method",
            "sc_max_each_post_bytes",
            "sc_min_posts_interval_ms",
            "sc_max_buffered_posts",
            "sc_stream_up_server_secs",
        ] {
            let want = customized["inbounds"][0]["transport"][key].clone();
            assert_eq!(got[key], want, "{key}");
        }
        assert_eq!(
            got["xmux"]["max_concurrency"],
            customized["inbounds"][0]["transport"]["xmux"]["max_concurrency"]
        );
        assert_eq!(
            got["xmux"]["h_max_request_times"],
            customized["inbounds"][0]["transport"]["xmux"]["h_max_request_times"]
        );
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
