use serde_json::json;

use super::*;
use crate::backend::xray::XHttpMode;

#[test]
fn range_numeric_and_min_max() {
    let r = RangeU32::parse(&json!(5), "x").unwrap();
    assert_eq!(r, RangeU32::fixed(5));
    assert_eq!(r.render(), json!(5));
    let r = RangeU32::parse(&json!("10-20"), "x").unwrap();
    assert_eq!(r, RangeU32::new(10, 20).unwrap());
    assert_eq!(r.render(), json!("10-20"));
    let r = RangeU32::parse_str("7-7", "x").unwrap();
    assert_eq!(r, RangeU32::fixed(7));
    // object range syntax accepted by cores but we render strings/numbers; repo rejects it
    assert!(RangeU32::parse(&json!({"from":1,"to":2}), "x").is_err());
    assert!(RangeU32::parse(&json!("10 - 20"), "x").is_ok()); // trimmed
}

#[test]
fn range_rejects_negative_reversed_overflow_invalid() {
    for bad in [
        json!(-1),
        json!(-5),
        json!("-1"),
        json!("-1-5"),
        json!("1--5"),
        json!("5-1"),   // reversed
        json!("5-5x"),  // invalid
        json!("x"),     // invalid
        json!(""),      // empty
        json!("a-b"),   // invalid
        json!("1-2-3"), // invalid
        json!("1-"),    // invalid
        json!("-1-5"),
        json!(1.5),  // not integer
        json!(null), // invalid
        json!(true), // invalid
        json!([1]),  // invalid
    ] {
        assert!(RangeU32::parse(&bad, "x").is_err(), "{bad}");
    }
    // overflow
    assert!(RangeU32::parse(&json!(u64::MAX), "x").is_err());
    assert!(RangeU32::parse(&json!((u32::MAX as u64) + 1), "x").is_err());
    assert!(RangeU32::parse_str("99999999999999999999", "x").is_err());
    assert!(RangeU32::parse_str("0-99999999999999999999", "x").is_err());
    assert!(RangeU32::new(9, 1).is_err());
    // serde rejects invalid
    assert!(serde_json::from_value::<RangeU32>(json!("9-1")).is_err());
    assert!(serde_json::from_value::<RangeU32>(json!("x")).is_err());
    assert!(serde_json::from_value::<RangeU32>(json!(-1)).is_err());
}

#[test]
fn serde_roundtrip() {
    let r = RangeU32::new(100, 1000).unwrap();
    let s = serde_json::to_string(&r).unwrap();
    assert_eq!(s, r#""100-1000""#);
    let back: RangeU32 = serde_json::from_str(&s).unwrap();
    assert_eq!(r, back);
    let back: RangeU32 = serde_json::from_str("1000").unwrap(); // numeric accepted
    assert_eq!(back, RangeU32::fixed(1000));
}

#[test]
fn validate_accepts_conservative_ranges() {
    let t = XHttpTuning {
        x_padding_bytes: Some(RangeU32::new(100, 1000).unwrap()),
        sc_max_each_post_bytes: Some(RangeU32::new(1_000_000, 1_500_000).unwrap()),
        sc_min_posts_interval_ms: Some(RangeU32::new(30, 60).unwrap()),
        sc_max_buffered_posts: Some(30),
        sc_stream_up_server_secs: Some(RangeU32::new(20, 80).unwrap()),
        xmux: Some(XMux {
            max_concurrency: Some(RangeU32::new(16, 32).unwrap()),
            c_max_reuse_times: Some(RangeU32::new(64, 128).unwrap()),
            h_max_request_times: Some(RangeU32::new(600, 900).unwrap()),
            h_max_reusable_secs: Some(RangeU32::new(1800, 3000).unwrap()),
            h_keep_alive_period: Some(30),
            ..XMux::default()
        }),
        ..XHttpTuning::default()
    };
    t.validate(XHttpMode::PacketUp).unwrap();
    t.validate(XHttpMode::Auto).unwrap();
}

#[test]
fn validate_rejects_bad_padding_fields() {
    // placement / method come through serde only; construct invalid via serde
    let bad_placement = serde_json::from_value::<XHttpTuning>(json!({
        "x_padding_placement": "middle"
    }));
    assert!(bad_placement.is_err());
    let bad_method = serde_json::from_value::<XHttpTuning>(json!({"x_padding_method": "space"}));
    assert!(bad_method.is_err());

    let key = XHttpTuning {
        x_padding_key: Some("bad key".into()),
        ..XHttpTuning::default()
    };
    assert!(key.validate(XHttpMode::Auto).is_err());
    let key = XHttpTuning {
        x_padding_key: Some(String::new()),
        ..XHttpTuning::default()
    };
    assert!(key.validate(XHttpMode::Auto).is_err());
    let key = XHttpTuning {
        x_padding_key: Some("x\r\nInjected".into()),
        ..XHttpTuning::default()
    };
    assert!(key.validate(XHttpMode::Auto).is_err());
    let header = XHttpTuning {
        x_padding_header: Some("X Padding".into()),
        ..XHttpTuning::default()
    };
    assert!(header.validate(XHttpMode::Auto).is_err());
    let header = XHttpTuning {
        x_padding_header: Some("X-Padding\r\n".into()),
        ..XHttpTuning::default()
    };
    assert!(header.validate(XHttpMode::Auto).is_err());
    let pad = XHttpTuning {
        x_padding_bytes: Some(RangeU32::fixed(0)),
        ..XHttpTuning::default()
    };
    assert!(pad.validate(XHttpMode::Auto).is_err());
}

#[test]
fn validate_mode_fields() {
    let packet_only = XHttpTuning {
        sc_max_each_post_bytes: Some(RangeU32::fixed(100_000)),
        sc_min_posts_interval_ms: Some(RangeU32::fixed(30)),
        sc_max_buffered_posts: Some(30),
        sc_stream_up_server_secs: Some(RangeU32::fixed(30)),
        ..XHttpTuning::default()
    };
    packet_only.validate(XHttpMode::PacketUp).unwrap();
    packet_only.validate(XHttpMode::Auto).unwrap();
    // stream-one: no incompatible packet-up fields
    let err = packet_only.validate(XHttpMode::StreamOne).unwrap_err();
    assert!(err.to_string().contains("stream-one"), "{err}");
    // a stream-one-only rendering is fine
    XHttpTuning::default()
        .validate(XHttpMode::StreamOne)
        .unwrap();
    // stream-up only scStreamUpServerSecs
    let stream_up = XHttpTuning {
        sc_stream_up_server_secs: Some(RangeU32::new(20, 80).unwrap()),
        ..XHttpTuning::default()
    };
    stream_up.validate(XHttpMode::StreamUp).unwrap();
    stream_up.validate(XHttpMode::PacketUp).unwrap(); // packet-up can render stream-up reserve
    let err = stream_up.validate(XHttpMode::StreamOne).unwrap_err();
    assert!(err.to_string().contains("scStreamUpServerSecs"), "{err}");
    let packet_on_stream_up = XHttpTuning {
        sc_min_posts_interval_ms: Some(RangeU32::new(30, 60).unwrap()),
        ..XHttpTuning::default()
    };
    assert!(packet_on_stream_up.validate(XHttpMode::StreamUp).is_err());
}

#[test]
fn validate_xmux_conflicts_and_zeros() {
    let both = XMux {
        max_concurrency: Some(RangeU32::fixed(16)),
        max_connections: Some(RangeU32::fixed(4)),
        ..XMux::default()
    };
    let t = XHttpTuning {
        xmux: Some(both),
        ..XHttpTuning::default()
    };
    let err = t.validate(XHttpMode::Auto).unwrap_err();
    assert!(err.to_string().contains("maxConcurrency"), "{err}");

    let zero = XMux {
        max_concurrency: Some(RangeU32::fixed(0)),
        ..XMux::default()
    };
    let t = XHttpTuning {
        xmux: Some(zero),
        ..XHttpTuning::default()
    };
    assert!(t.validate(XHttpMode::Auto).is_err());

    let sc_zero = XHttpTuning {
        sc_max_buffered_posts: Some(0),
        ..XHttpTuning::default()
    };
    assert!(sc_zero.validate(XHttpMode::Auto).is_err());
    let sc_zero = XHttpTuning {
        sc_max_each_post_bytes: Some(RangeU32::fixed(0)),
        ..XHttpTuning::default()
    };
    assert!(sc_zero.validate(XHttpMode::Auto).is_err());
}

#[test]
fn non_patterned_is_per_instance_randomized_safe_ranges() {
    let a = XHttpTuning::non_patterned();
    let b = XHttpTuning::non_patterned();
    a.validate(XHttpMode::Auto).unwrap();
    b.validate(XHttpMode::Auto).unwrap();
    assert!(a != b, "per-instance randomized");
    let pad = a.x_padding_bytes.unwrap();
    assert!(pad.min < pad.max, "not a fixed interval");
    assert!(pad.min >= 100 && pad.max <= 1000);
    let sc = a.sc_min_posts_interval_ms.unwrap();
    assert!(sc.min < sc.max);
    let xmux = a.xmux.unwrap();
    assert!(xmux.max_connections.is_none());
    let conc = xmux.max_concurrency.unwrap();
    assert!(conc.min < conc.max);
    assert!(xmux.h_max_request_times.unwrap().min < xmux.h_max_request_times.unwrap().max);
    assert!(xmux.h_max_reusable_secs.unwrap().min < xmux.h_max_reusable_secs.unwrap().max);
    let _ = XMux::is_empty(&xmux);
}

#[test]
fn default_is_backwards_compatible_and_empty() {
    let d = XHttpTuning::default();
    assert!(d.is_empty());
    d.validate(XHttpMode::Auto).unwrap();
    let t: XHttpTuning = serde_json::from_str("{}").unwrap();
    assert_eq!(t, XHttpTuning::default());
    // unknown fields rejected where denied... plain serde keeps unknown; check repo parses.
}
