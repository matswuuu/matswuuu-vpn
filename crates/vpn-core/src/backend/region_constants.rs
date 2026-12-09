//! Region-specific values for split routing. Everything tied to one particular region lives in
//! this one file; routing itself stays region-agnostic. Currently the constants are filled in
//! for Russia, and routing speaks only of "the region".
//!
//! [`REGION_DOMAIN_SUFFIXES`], [`REGION_GEOSITE`], [`REGION_GEOIP`], [`REGION_COUNTRY_CODE`]
//! and the Xray counterparts [`REGION_GEOSITE_XRAY`] / [`REGION_GEOIP_XRAY`] name the
//! region's domain TLDs and verified rule sets; [`REGION_NAME`] is the human-readable name.

/// Human-readable name of the region restrictions are shipped for.
pub const REGION_NAME: &str = "Russia";

/// ISO 3166-1 alpha-2 country code of the region.
pub const REGION_COUNTRY_CODE: &str = "RU";

/// Region TLDs that go out directly, as in `configs/sing-box/split-ru.json`: `.ru`, `.su`,
/// `.рф`, `.рус`, `.москва`, `.дети`, `.moscow`, `.tatar`.
pub const REGION_DOMAIN_SUFFIXES: &[&str] = &[
    "ru",
    "su",
    "xn--p1ai",
    "xn--p1acf",
    "xn--80adxhks",
    "xn--d1acj3b",
    "moscow",
    "tatar",
];

/// sing-geosite / sing-geoip rule-set tag matching region domains.
pub const REGION_GEOSITE: &str = "geosite-category-ru";
/// sing-geoip rule-set tag matching region addresses.
pub const REGION_GEOIP: &str = "geoip-ru";

/// Xray geosite list matching region domains.
pub const REGION_GEOSITE_XRAY: &str = "geosite:category-ru";
/// Xray geoip list matching region addresses.
pub const REGION_GEOIP_XRAY: &str = "geoip:ru";
