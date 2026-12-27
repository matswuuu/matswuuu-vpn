//! Amazon Web Services: servers are EC2 instances, each behind a security group of its own
//! that holds its network rules.
//!
//! Requests go to EC2's Query API, signed with the account's access key ([Signature Version
//! 4]). Without a configured subnet, servers go into the default subnets of the region's
//! default VPC, each availability zone tried in turn until one has capacity; whatever reaches
//! a server is then exactly what its security group allows. The first-boot script reports on
//! the serial console, which EC2 shows (`GetConsoleOutput`).
//!
//! [Signature Version 4]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html

mod client;
mod config;
mod error;
mod instance;
mod network;
mod sign;
mod xml;

pub use client::Aws;
pub use config::{describe, instance_type, validate};

/// EC2 API version.
const API_VERSION: &str = "2016-11-15";
/// Tag on everything created for a server: its id here.
const TAG: &str = "vpn-server";
/// Security group rules per authorize or revoke call.
const RULES_PER_CALL: usize = 25;
const DEFAULT_UBUNTU: &str = "24.04";
/// EC2 takes at most 16 KB of user data (before base64).
const USER_DATA_MAX: usize = 16 * 1024;

/// The account Canonical publishes its Ubuntu images from, in `region`'s partition.
fn canonical_owner(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "837727238323"
    } else if region.starts_with("us-gov-") {
        "513442679011"
    } else {
        "099720109477"
    }
}

#[cfg(test)]
mod tests {
    use super::network::permissions;
    use super::*;
    use crate::api::{AwsConfig, FirewallProtocol, FirewallRule, PerSize, ServerSize};

    fn config() -> AwsConfig {
        AwsConfig {
            region: "eu-central-1".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            subnet: None,
            availability_zone: None,
            image: None,
            ubuntu_version: None,
            instance_types: PerSize::default(),
            boot_volume_gb: None,
        }
    }

    #[test]
    fn configs_are_checked() {
        validate(&config()).unwrap();
        validate(&AwsConfig {
            subnet: Some("subnet-0123456789abcdef0".into()),
            availability_zone: Some("eu-central-1b".into()),
            image: Some("ami-0abc".into()),
            ubuntu_version: Some("22.04".into()),
            boot_volume_gb: Some(20),
            ..config()
        })
        .unwrap();
        let bad = [
            AwsConfig {
                region: "Frankfurt".into(),
                ..config()
            },
            AwsConfig {
                access_key_id: "akia-nope".into(),
                ..config()
            },
            AwsConfig {
                access_key_id: "ASIAIOSFODNN7EXAMPLE".into(),
                ..config()
            },
            AwsConfig {
                secret_access_key: "short".into(),
                ..config()
            },
            AwsConfig {
                subnet: Some("vpc-0abc".into()),
                ..config()
            },
            AwsConfig {
                image: Some("ami-XYZ".into()),
                ..config()
            },
            AwsConfig {
                availability_zone: Some("us-east-1a".into()),
                ..config()
            },
            AwsConfig {
                ubuntu_version: Some("noble".into()),
                ..config()
            },
            AwsConfig {
                boot_volume_gb: Some(4),
                ..config()
            },
            AwsConfig {
                instance_types: PerSize {
                    high: Some("big one".into()),
                    ..PerSize::default()
                },
                ..config()
            },
        ];
        for c in bad {
            assert!(validate(&c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn sizes_map_to_instance_types() {
        let mut c = config();
        assert_eq!(instance_type(&c, ServerSize::Minimal), "t3.micro");
        assert_eq!(
            describe(&instance_type(&c, ServerSize::Minimal)),
            "t3.micro (2 vCPU, 1 GB)"
        );
        assert_eq!(
            describe(&instance_type(&c, ServerSize::High)),
            "t3.xlarge (4 vCPU, 16 GB)"
        );
        assert_eq!(describe("t4g.nano"), "t4g.nano (2 vCPU, 0.5 GB)");
        assert_eq!(describe("c7i.large"), "c7i.large");
        c.instance_types.minimal = Some("t4g.micro".into());
        assert_eq!(instance_type(&c, ServerSize::Minimal), "t4g.micro");
        assert_eq!(canonical_owner("eu-central-1"), "099720109477");
        assert_eq!(canonical_owner("cn-north-1"), "837727238323");
    }

    #[test]
    fn rules_become_permissions() {
        let rules = [
            FirewallRule {
                protocol: FirewallProtocol::Tcp,
                port: 40022,
                to_port: None,
                sources: vec![],
                description: Some("SSH".into()),
            },
            FirewallRule {
                protocol: FirewallProtocol::Udp,
                port: 50000,
                to_port: Some(50010),
                sources: vec![
                    "198.51.100.7".into(),
                    "203.0.113.9/24".into(),
                    "2001:db8::1/32".into(),
                ],
                description: Some("wg «ru» ok".into()),
            },
        ];
        let p = permissions(&rules);
        // path MTU, SSH, and the UDP rule once per source
        assert_eq!(p.len(), 5);
        assert_eq!((p[0].protocol, p[0].from, p[0].to), ("icmp", 3, 4));
        assert_eq!((p[1].protocol, p[1].from, p[1].to), ("tcp", 40022, 40022));
        assert_eq!(p[1].source, "0.0.0.0/0");
        assert_eq!(p[2].source, "198.51.100.7/32");
        // Host bits cleared, as EC2 keeps the blocks.
        assert_eq!(p[3].source, "203.0.113.0/24");
        assert_eq!(p[4].source, "2001:db8::/32");
        assert_eq!((p[4].from, p[4].to), (50000, 50010));
        assert_eq!(p[4].description.as_deref(), Some("wg _ru_ ok"));
        assert_eq!(p[1].key(), "tcp|40022|40022|0.0.0.0/0");
    }
}
