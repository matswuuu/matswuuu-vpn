use vpn_i18n::tr;

use super::sign::signing_key;
use crate::api::{OracleConfig, OracleShape, ServerSize};
/// The shape for `size`: the configured one, or the default.
pub fn shape(config: &OracleConfig, size: ServerSize) -> OracleShape {
    if let Some(s) = config.shapes.get(size) {
        return s.clone();
    }
    let flex = |shape: &str, ocpus, memory_gb| OracleShape {
        shape: shape.into(),
        ocpus: Some(ocpus),
        memory_gb: Some(memory_gb),
    };
    match size {
        // Always Free eligible (in the home region).
        ServerSize::Minimal => OracleShape {
            shape: "VM.Standard.E2.1.Micro".into(),
            ocpus: None,
            memory_gb: None,
        },
        // As small as Minimal, but paid: for when the Always Free micro shape is out of capacity.
        ServerSize::Small => flex("VM.Standard.E3.Flex", 1, 1),
        ServerSize::Medium => flex("VM.Standard.E4.Flex", 1, 8),
        ServerSize::High => flex("VM.Standard.E4.Flex", 2, 16),
    }
}

impl OracleShape {
    pub(super) fn is_flex(&self) -> bool {
        self.shape.ends_with(".Flex")
    }

    pub fn describe(&self) -> String {
        match (self.ocpus, self.memory_gb, self.shape.as_str()) {
            (Some(c), Some(m), _) => tr!("{} ({c} OCPU, {m} GB)", self.shape),
            (_, _, "VM.Standard.E2.1.Micro") => tr!("{} (1 OCPU, 1 GB)", self.shape),
            _ => self.shape.clone(),
        }
    }
}

fn is_ocid(s: &str, kind: &str) -> bool {
    s.starts_with(&format!("ocid1.{kind}.")) && !s.contains(|c: char| c.is_whitespace() || c == '/')
}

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
    for size in ServerSize::ALL {
        let s = shape(c, size);
        if s.shape.trim().is_empty() || s.shape.contains(char::is_whitespace) {
            return Err(tr!("the {} shape has no name", size.name()));
        }
        if s.is_flex() && (s.ocpus.is_none() || s.memory_gb.is_none()) {
            return Err(tr!(
                "{} is flexible: give the {} size ocpus and memory_gb",
                s.shape,
                size.name()
            ));
        }
    }
    if c.boot_volume_gb.is_some_and(|g| g < 47) {
        return Err(tr!("boot volumes are at least 47 GB"));
    }
    signing_key(&c.private_key).map(|_| ())
}
