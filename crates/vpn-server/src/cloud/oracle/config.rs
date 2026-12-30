use vpn_i18n::tr;

use super::sign::signing_key;
use crate::api::{Machine, OracleConfig};

/// A shape is launched with OCPUs and memory exactly when it is flexible (`*.Flex`).
pub(crate) fn validate_machine(m: &Machine) -> Result<(), String> {
    let flexible = m.name.ends_with(".Flex");
    match (m.ocpus, m.memory_gb) {
        (Some(c), Some(g)) if flexible && c > 0 && g > 0 => Ok(()),
        (None, None) if !flexible => Ok(()),
        _ if flexible => Err(tr!(
            "{} is flexible: give it ocpus and memory_gb (at least 1)",
            m.name
        )),
        _ => Err(tr!(
            "only flexible shapes (*.Flex) take ocpus and memory_gb"
        )),
    }
}

fn is_ocid(s: &str, kind: &str) -> bool {
    s.starts_with(&format!("ocid1.{kind}.")) && !s.contains(|c: char| c.is_whitespace() || c == '/')
}

// korsai-ignore[stringly-error]: through `cloud::validate_config` the message goes as is to whoever entered the config (an HTTP 400 body, the app's provider form); no caller tells failures apart
pub fn validate(c: &OracleConfig) -> Result<(), String> {
    if c.region.is_empty()
        || !c
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(tr!("region looks like eu-frankfurt-1"));
    }
    if !is_ocid(&c.tenancy, "tenancy") {
        return Err(tr!("tenancy must be a tenancy OCID (ocid1.tenancy...)"));
    }
    if !is_ocid(&c.user, "user") {
        return Err(tr!("user must be a user OCID (ocid1.user...)"));
    }
    let fp_ok = c.fingerprint.split(':').count() == 16
        && c.fingerprint
            .split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !fp_ok {
        return Err(tr!("fingerprint looks like 12:34:56:...:ef (16 hex pairs)"));
    }
    if let Some(comp) = &c.compartment {
        if !is_ocid(comp, "compartment") && !is_ocid(comp, "tenancy") {
            return Err(tr!("compartment must be a compartment OCID"));
        }
    }
    if c.subnet.as_deref().is_some_and(|s| !is_ocid(s, "subnet")) {
        return Err(tr!("subnet must be a subnet OCID"));
    }
    if c.image.as_deref().is_some_and(|s| !is_ocid(s, "image")) {
        return Err(tr!("image must be an image OCID"));
    }
    if c.boot_volume_gb.is_some_and(|g| g < 47) {
        return Err(tr!("boot volumes are at least 47 GB"));
    }
    signing_key(&c.private_key).map(|_| ())
}
