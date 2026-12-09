//! Shared XHTTP anti-pattern tuning for Xray + sing-box-extended, and a `u32` range.
//!
//! Field names follow Xray-core's `xhttpSettings` (`xPaddingBytes`, `scMaxEachPostBytes`, ...)
//! and sing-box-extended's `transport` (`x_padding_bytes`, `sc_max_each_post_bytes`, ...);
//! both accept `"min-max"` range strings, a plain number and (sing-box) `{from,to}`. We render
//! `"min-max"` when `min != max`, a plain number when `min == max`. Ranges must satisfy
//! `min <= max`; negative, reversed, overflow and invalid strings are rejected. Real Xray
//! would silently swap a reversed range and would treat `0` as "unset" in some places; we
//! reject instead. Nothing here invents core fields: every rendered key exists in pinned
//! Xray-core 26.11.9 / sing-box-extended 1.14.6-extended-2.7.4.
//!
//! Field sides (checked against pinned sources):
//! - `xPadding*` / `x_padding_*`: both client and server read them (padding on requests and
//!   responses, matching `xPaddingBytes` range on both ends).
//! - `scMaxEachPostBytes`, `scMaxBufferedPosts`, `scStreamUpServerSecs`, `scMinPostsIntervalMs`:
//!   per-connection packet-up/stream-up tuning; `scMinPostsIntervalMs` is client pacing,
//!   `scMaxBufferedPosts`, `scStreamUpServerSecs`, `scMaxEachPostBytes` (server clamp) read on
//!   the server, `scMaxEachPostBytes`, `scMinPostsIntervalMs` read on the client.
//! - `xmux`: client-side only; server renders nothing.
//!
//! `sc*` fields are only rendered for `packet-up` / `stream-up` where the core reads them;
//! `mode=stream-one` emits no packet-up fields; `mode=packet-up` renders packet-up pacing +
//! stream-up server reserve where set; `mode=stream-up` renders `scStreamUpServerSecs`.
//! `mode=auto` leaves which applies to the core. Incompatible combinations are rejected.

use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

use crate::backend::xray::XHttpMode;
use crate::error::{config_err, BackendError};

/// `"min-max"`, a number, or object `{from,to}` in core; we render `"min-max"` / number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RangeU32 {
    pub min: u32,
    pub max: u32,
}

impl Serialize for RangeU32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.min == self.max {
            serializer.serialize_u32(self.min)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl RangeU32 {
    /// `min..=max`; `min <= max`. `0` is only allowed where the field itself permits it.
    pub fn new(min: u32, max: u32) -> Result<Self, BackendError> {
        if min > max {
            return Err(config_err(tr!(
                "reversed range {min}-{max}: min must not exceed max"
            )));
        }
        Ok(Self { min, max })
    }

    /// Fixed `n` (min == max).
    pub fn fixed(n: u32) -> Self {
        Self { min: n, max: n }
    }

    /// Rendered value: a plain number when `min == max`, else `"min-max"`.
    pub fn render(&self) -> serde_json::Value {
        if self.min == self.max {
            serde_json::json!(self.min)
        } else {
            serde_json::json!(format!("{}-{}", self.min, self.max))
        }
    }

    /// Parse a number or `"min-max"`; reject negative, reversed, overflow, invalid strings.
    pub fn parse(value: &serde_json::Value, what: &str) -> Result<Self, BackendError> {
        match value {
            serde_json::Value::Number(n) => {
                let n = n.as_u64().ok_or_else(|| invalid_range(what, value))?;
                let n = u32::try_from(n).map_err(|_| invalid_range(what, value))?;
                Ok(Self::fixed(n))
            }
            serde_json::Value::String(s) => Self::parse_str(s, what),
            _ => Err(invalid_range(what, value)),
        }
    }

    /// Parse `"n"` or `"min-max"` strings; reject negative, reversed, overflow, invalid.
    pub fn parse_str(s: &str, what: &str) -> Result<Self, BackendError> {
        let err = || invalid_range(what, &serde_json::json!(s));
        let s = s.trim();
        if s.is_empty() {
            return Err(err());
        }
        fn digits(s: &str) -> bool {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
        }
        match s.split_once('-') {
            None => {
                if !digits(s) {
                    return Err(err());
                }
                let n: u32 = s.parse().map_err(|_| err())?;
                Ok(Self::fixed(n))
            }
            Some((a, b)) => {
                let a = a.trim();
                let b = b.trim();
                if !digits(a) || !digits(b) {
                    return Err(err());
                }
                let min: u32 = a.parse().map_err(|_| err())?;
                let max: u32 = b.parse().map_err(|_| err())?;
                if min > max {
                    return Err(err());
                }
                Ok(Self { min, max })
            }
        }
    }

    fn validate_min(self, what: &str, min: u32) -> Result<Self, BackendError> {
        if self.min < min {
            return Err(config_err(tr!(
                "invalid {what}: minimum {} but {min} required",
                self.min
            )));
        }
        Ok(self)
    }
}

fn invalid_range(what: &str, value: &serde_json::Value) -> BackendError {
    config_err(tr!(
        "invalid {what} {value}: expected a number or \"min-max\" range, 0 <= min <= max, no overflow"
    ))
}

impl<'de> Deserialize<'de> for RangeU32 {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(d)?;
        // Negative numbers deserialize into `Number`, then fail `as_u64`.
        match &value {
            serde_json::Value::Number(n) if n.as_i64().is_some_and(|x| x < 0) => {
                return Err(serde::de::Error::custom(invalid_range("range", &value)))
            }
            _ => {}
        }
        Self::parse(&value, "range").map_err(serde::de::Error::custom)
    }
}

/// Where XHTTP padding is placed. Xray/sing-box `xPaddingPlacement`. Default `queryInHeader`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum XPaddingPlacement {
    #[default]
    #[serde(rename = "queryInHeader")]
    QueryInHeader,
    #[serde(rename = "query")]
    Query,
    #[serde(rename = "header")]
    Header,
    #[serde(rename = "cookie")]
    Cookie,
}

impl XPaddingPlacement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueryInHeader => "queryInHeader",
            Self::Query => "query",
            Self::Header => "header",
            Self::Cookie => "cookie",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "queryInHeader" => Some(Self::QueryInHeader),
            "query" => Some(Self::Query),
            "header" => Some(Self::Header),
            "cookie" => Some(Self::Cookie),
            _ => None,
        }
    }
}

/// XHTTP padding generation method. Xray/sing-box `xPaddingMethod`. Default `repeat-x`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum XPaddingMethod {
    #[default]
    #[serde(rename = "repeat-x")]
    RepeatX,
    #[serde(rename = "tokenish")]
    Tokenish,
}

impl XPaddingMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RepeatX => "repeat-x",
            Self::Tokenish => "tokenish",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "repeat-x" => Some(Self::RepeatX),
            "tokenish" => Some(Self::Tokenish),
            _ => None,
        }
    }
}

/// XMUX: per-client-connection multiplexing; **client only**; renders `xmux`. Conflicting
/// `max_concurrency` + `max_connections` are rejected (core rejects both non-zero). `0` is not
/// rendered; ranges require `min >= 1`. `h_keep_alive_period` is seconds (no range).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XMux {
    /// `maxConcurrency` / `max_concurrency`. Competes with `max_connections`; don't set both.
    pub max_concurrency: Option<RangeU32>,
    /// `maxConnections` / `max_connections`. Competes with `max_concurrency`; don't set both.
    pub max_connections: Option<RangeU32>,
    /// `cMaxReuseTimes` / `c_max_reuse_times`. `0` in core would mean unset; not rendered.
    pub c_max_reuse_times: Option<RangeU32>,
    /// `hMaxRequestTimes` / `h_max_request_times`. `0` in core would mean unset; not rendered.
    pub h_max_request_times: Option<RangeU32>,
    /// `hMaxReusableSecs` / `h_max_reusable_secs`. `0` in core would mean unset; not rendered.
    pub h_max_reusable_secs: Option<RangeU32>,
    /// `hKeepAlivePeriod` / `h_keep_alive_period`. `0` would inherit a core default; `-1`
    /// (core: disable) isn't rendered; not rendered when `None`.
    pub h_keep_alive_period: Option<u32>,
}

impl XMux {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn validate(&self) -> Result<(), BackendError> {
        if let (Some(_), Some(_)) = (&self.max_concurrency, &self.max_connections) {
            return Err(config_err(tr!(
                "xmux maxConcurrency cannot be specified together with maxConnections"
            )));
        }
        let ranges = [
            ("maxConcurrency", self.max_concurrency),
            ("maxConnections", self.max_connections),
            ("cMaxReuseTimes", self.c_max_reuse_times),
            ("hMaxRequestTimes", self.h_max_request_times),
            ("hMaxReusableSecs", self.h_max_reusable_secs),
        ];
        for (name, range) in ranges {
            if let Some(range) = range {
                range.validate_min(name, 1)?;
            }
        }
        Ok(())
    }
}

/// Validated XHTTP anti-pattern tuning; `Default` renders nothing (backwards compatible).
/// Ranges are preferred over fixed values; ranges are picked per connection inside `[min,max]`.
/// `XHttpTuning::non_patterned()` returns per-instance randomized safe in-range bounds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XHttpTuning {
    /// `xPaddingBytes` / `x_padding_bytes`. Request+response padding length `[min,max]` bytes.
    pub x_padding_bytes: Option<RangeU32>,
    /// `xPaddingObfsMode` / `x_padding_obfs_mode`. Default `false`; `true` uses `x_padding_*`.
    pub x_padding_obfs_mode: Option<bool>,
    /// `xPaddingKey` / `x_padding_key`. Token name; default `x_padding`. Cookie/query/header key.
    pub x_padding_key: Option<String>,
    /// `xPaddingHeader` / `x_padding_header`. Token header name; default `X-Padding`.
    pub x_padding_header: Option<String>,
    /// `xPaddingPlacement` / `x_padding_placement`: queryInHeader|query|header|cookie.
    pub x_padding_placement: Option<XPaddingPlacement>,
    /// `xPaddingMethod` / `x_padding_method`: repeat-x|tokenish.
    pub x_padding_method: Option<XPaddingMethod>,
    /// `scMaxEachPostBytes` / `sc_max_each_post_bytes`. Packet-up per-post `[min,max]` bytes;
    /// server clamps. Requires `min >= 1`.
    pub sc_max_each_post_bytes: Option<RangeU32>,
    /// `scMinPostsIntervalMs` / `sc_min_posts_interval_ms`. Packet-up client pacing `[min,max]`
    /// ms. Avoid fixed intervals; `[min,max]` with `min < max` preferred.
    pub sc_min_posts_interval_ms: Option<RangeU32>,
    /// `scMaxBufferedPosts` / `sc_max_buffered_posts`. Server queue size; `>= 1`. Number, not a
    /// range in pinned cores.
    pub sc_max_buffered_posts: Option<u32>,
    /// `scStreamUpServerSecs` / `sc_stream_up_server_secs`. Server `[min,max]` seconds between
    /// padded stream-up keepalive writes. Requires `min >= 1` when rendered.
    pub sc_stream_up_server_secs: Option<RangeU32>,
    /// `xmux`. Client only. `None` leaves core defaults; `Some(Default::default())` would
    /// render `xmux: {}`, which the core fills; we render `xmux` only when non-empty.
    pub xmux: Option<XMux>,
}

fn valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

impl XHttpTuning {
    /// Conservative explicit ranges, per instance randomized in-range. Never patterned `a-a`.
    /// Server+client fields are safe on both; `xmux` picks a randomized `[min,max]` in-range
    /// reuse lifetime and requests-per-connection; no `maxConnections`; no startup burst:
    /// connections grow with load. Fixed `h_keep_alive_period`.
    pub fn non_patterned() -> Self {
        let pad_min = 100 + rand_below(200); // 100..=299
        let pad_max = pad_min + 1 + rand_below(1000 - pad_min - 1); // pad_min+1..=1000
        let post_min = 1_000_000 + rand_below(250_000); // 1_000_000..=1_249_999
        let post_max = post_min + 1 + rand_below(250_000); // > pad... per instance
        let interval_min = 20 + rand_below(20); // 20..=39
        let interval_max = interval_min + 1 + rand_below(30); // > min
        let stream_min = 20 + rand_below(20); // 20..=39
        let stream_max = stream_min + 1 + rand_below(40); // > min
        let concurrency_min = 16 + rand_below(8); // 16..=23
        let concurrency_max = concurrency_min + 1 + rand_below(8); // > min
        let reuse_min = 32 + rand_below(32); // 32..=63
        let reuse_max = reuse_min + 1 + rand_below(32); // > min
        let request_min = 480 + rand_below(120); // 480..=599
        let request_max = request_min + 1 + rand_below(120); // > min
        let reusable_min = 1200 + rand_below(600); // 1200..=1799
        let reusable_max = reusable_min + 1 + rand_below(600); // > min
        Self {
            x_padding_bytes: Some(RangeU32 {
                min: pad_min,
                max: pad_max,
            }),
            sc_max_each_post_bytes: Some(RangeU32 {
                min: post_min,
                max: post_max,
            }),
            sc_min_posts_interval_ms: Some(RangeU32 {
                min: interval_min,
                max: interval_max,
            }),
            sc_max_buffered_posts: Some(16 + rand_below(48)),
            sc_stream_up_server_secs: Some(RangeU32 {
                min: stream_min,
                max: stream_max,
            }),
            xmux: Some(XMux {
                max_concurrency: Some(RangeU32 {
                    min: concurrency_min,
                    max: concurrency_max,
                }),
                c_max_reuse_times: Some(RangeU32 {
                    min: reuse_min,
                    max: reuse_max,
                }),
                h_max_request_times: Some(RangeU32 {
                    min: request_min,
                    max: request_max,
                }),
                h_max_reusable_secs: Some(RangeU32 {
                    min: reusable_min,
                    max: reusable_max,
                }),
                h_keep_alive_period: Some(30),
                ..XMux::default()
            }),
            ..Self::default()
        }
    }

    /// Which `sc*`/packet fields `mode` can read; reject incompatible rendered fields; reject
    /// unknown placement/method/key/header; reject conflicting XMUX. `Auto` permits all
    /// because the client picks per connection.
    pub fn validate(&self, mode: XHttpMode) -> Result<(), BackendError> {
        if let Some(p) = &self.x_padding_key {
            if !valid_http_token(p) {
                return Err(config_err(tr!(
                    "invalid xPaddingKey {p:?}: expected an HTTP token"
                )));
            }
        }
        if let Some(h) = &self.x_padding_header {
            if !valid_http_token(h) {
                return Err(config_err(tr!(
                    "invalid xPaddingHeader {h:?}: expected an HTTP header name token"
                )));
            }
        }
        if let Some(r) = self.x_padding_bytes {
            r.validate_min("xPaddingBytes", 1)?;
        }
        if let Some(r) = self.sc_max_each_post_bytes {
            r.validate_min("scMaxEachPostBytes", 1)?;
        }
        if let Some(r) = self.sc_stream_up_server_secs {
            r.validate_min("scStreamUpServerSecs", 1)?;
        }
        if self.sc_max_buffered_posts == Some(0) {
            return Err(config_err(tr!(
                "invalid scMaxBufferedPosts: must be non-zero"
            )));
        }
        if let Some(xmux) = &self.xmux {
            xmux.validate()?;
            if xmux.h_keep_alive_period == Some(0) {
                return Err(config_err(tr!(
                    "invalid hKeepAlivePeriod: 0 would inherit a core default; omit or choose a positive period"
                )));
            }
        }

        let stream_one = mode == XHttpMode::StreamOne;
        let packet_fields = [
            ("scMaxEachPostBytes", self.sc_max_each_post_bytes.is_some()),
            (
                "scMinPostsIntervalMs",
                self.sc_min_posts_interval_ms.is_some(),
            ),
            ("scMaxBufferedPosts", self.sc_max_buffered_posts.is_some()),
        ];
        if stream_one {
            for (name, set) in packet_fields {
                if set {
                    return Err(config_err(tr!(
                        "invalid mode field {name}: not applicable to mode=stream-one"
                    )));
                }
            }
            if self.sc_stream_up_server_secs.is_some() {
                return Err(config_err(tr!(
                    "invalid mode field scStreamUpServerSecs: not applicable to mode=stream-one"
                )));
            }
        }
        if mode == XHttpMode::StreamUp {
            for (name, set) in packet_fields {
                if set {
                    return Err(config_err(tr!(
                        "invalid mode field {name}: not applicable to mode=stream-up"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn rand_below(n: u32) -> u32 {
    if n <= 1 {
        return 0;
    }
    let mut buf = [0u8; 4];
    if getrandom::fill(&mut buf).is_err() {
        return 0;
    }
    u32::from_le_bytes(buf) % n
}

/// The optional `RangeU32` at JSON pointer `ptr` of `v`.
pub(crate) fn range_at(
    v: &serde_json::Value,
    ptr: &str,
    what: &str,
) -> Result<Option<RangeU32>, BackendError> {
    match v.pointer(ptr) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => Ok(Some(RangeU32::parse(value, what)?)),
    }
}

#[cfg(test)]
mod tests;
