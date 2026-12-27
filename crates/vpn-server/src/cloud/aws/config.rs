use vpn_i18n::tr;

use crate::api::{AwsConfig, ServerSize};

/// The instance type for `size`: the configured one, or the default.
pub fn instance_type(config: &AwsConfig, size: ServerSize) -> String {
    if let Some(t) = config.instance_types.get(size) {
        return t.clone();
    }
    match size {
        // Free Tier eligible.
        ServerSize::Minimal => "t3.micro",
        ServerSize::Small => "t3.small",
        ServerSize::Medium => "t3.large",
        ServerSize::High => "t3.xlarge",
    }
    .to_string()
}

/// Burstable instance types (`t2`, `t3`, `t4g`, ...), which run on CPU credits.
pub(super) fn is_burstable(instance_type: &str) -> bool {
    instance_type.starts_with('t')
}

/// `t3.micro (2 vCPU, 1 GB)` for the burstable types whose sizes are known; other types by
/// name.
pub fn describe(instance_type: &str) -> String {
    let family = instance_type.split('.').next().unwrap_or_default();
    let size = instance_type.split('.').nth(1).unwrap_or_default();
    let known = match size {
        "nano" => Some((2, "0.5")),
        "micro" => Some((2, "1")),
        "small" => Some((2, "2")),
        "medium" => Some((2, "4")),
        "large" => Some((2, "8")),
        "xlarge" => Some((4, "16")),
        "2xlarge" => Some((8, "32")),
        _ => None,
    };
    match known.filter(|_| matches!(family, "t3" | "t3a" | "t4g")) {
        Some((cpus, memory)) => tr!("{instance_type} ({cpus} vCPU, {memory} GB)"),
        None => instance_type.to_string(),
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
    for size in ServerSize::ALL {
        let t = instance_type(c, size);
        let ok = t.split_once('.').is_some_and(|(family, size)| {
            !family.is_empty()
                && !size.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        });
        if !ok {
            return Err(tr!("the {} instance type looks like t3.micro", size.name()));
        }
    }
    if c.boot_volume_gb.is_some_and(|g| !(8..=16384).contains(&g)) {
        return Err(tr!("root volumes are 8-16384 GB"));
    }
    Ok(())
}
