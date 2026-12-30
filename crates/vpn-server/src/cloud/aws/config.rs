use vpn_i18n::tr;

use crate::api::{AwsConfig, Machine};

/// An instance type's name (`t3.micro`, `c7i.large`): its family and its size. Their sizes are
/// fixed.
pub(crate) fn validate_machine(m: &Machine) -> Result<(), String> {
    if m.ocpus.is_some() || m.memory_gb.is_some() {
        return Err(tr!(
            "EC2 instance types have a fixed size: leave out ocpus and memory_gb"
        ));
    }
    let ok = m.name.split_once('.').is_some_and(|(family, size)| {
        !family.is_empty()
            && !size.is_empty()
            && m.name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    });
    if ok {
        Ok(())
    } else {
        Err(tr!("instance types look like t3.micro"))
    }
}

/// `prefix-` and then lowercase hex, as EC2's ids are (`subnet-0abc...`).
fn is_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|hex| {
            !hex.is_empty()
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

// korsai-ignore[stringly-error]: through `cloud::validate_config` the message goes as is to whoever entered the config (an HTTP 400 body, the app's provider form); no caller tells failures apart
pub fn validate(c: &AwsConfig) -> Result<(), String> {
    let region_ok = c.region.contains('-')
        && c.region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !region_ok {
        return Err(tr!("region looks like eu-central-1"));
    }
    let key = &c.access_key_id;
    if !(16..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(tr!("the access key id looks like AKIAIOSFODNN7EXAMPLE"));
    }
    if key.starts_with("ASIA") {
        return Err(tr!(
            "temporary access keys (ASIA...) expire: use an IAM user's access key (AKIA...)"
        ));
    }
    let secret = &c.secret_access_key;
    if secret.len() < 16 || secret.contains(char::is_whitespace) {
        return Err(tr!("paste the access key's secret (40 characters)"));
    }
    if c.subnet.as_deref().is_some_and(|s| !is_id(s, "subnet")) {
        return Err(tr!("subnet must be a subnet id (subnet-...)"));
    }
    if c.image.as_deref().is_some_and(|s| !is_id(s, "ami")) {
        return Err(tr!("image must be an AMI id (ami-...)"));
    }
    if let Some(zone) = &c.availability_zone {
        if zone.strip_prefix(c.region.as_str()).is_none_or(|z| {
            z.is_empty()
                || !z
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            return Err(tr!(
                "the availability zone is one of the region's, like {}a",
                c.region
            ));
        }
    }
    if let Some(v) = &c.ubuntu_version {
        let ok = v.split_once('.').is_some_and(|(a, b)| {
            [a, b]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        });
        if !ok {
            return Err(tr!("the Ubuntu version looks like 24.04"));
        }
    }
    if c.boot_volume_gb.is_some_and(|g| !(8..=16384).contains(&g)) {
        return Err(tr!("root volumes are 8-16384 GB"));
    }
    Ok(())
}
