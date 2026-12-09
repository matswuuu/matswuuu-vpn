//! Oracle Cloud Infrastructure: servers are compute instances, each behind a network security
//! group (NSG) of its own that holds its network rules.
//!
//! Requests are signed with the user's API key ([OCI request signatures]). Without a
//! configured subnet, a VCN called `vpn-server` is set up once (internet gateway, a route to
//! it, a public subnet whose security list lets nothing in but path MTU discovery) and shared
//! by every server; whatever reaches a server is then exactly what its NSG allows.
//!
//! [OCI request signatures]: https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm

mod client;
mod config;
mod error;
mod instance;
mod network;
mod sign;

pub use client::Oracle;
pub use config::{shape, validate};

/// Core services API version (compute, networking).
const CORE: &str = "/20160918";
/// Name of the shared network this server sets up.
const NETWORK_NAME: &str = "vpn-server";
const VCN_CIDR: &str = "10.77.0.0/16";
const SUBNET_CIDR: &str = "10.77.0.0/24";
/// Freeform tag on everything created for a server: its id here.
const TAG: &str = "vpn-server";
/// OCI takes at most this many rules per add/remove call.
const RULES_PER_CALL: usize = 25;
const DEFAULT_UBUNTU: &str = "24.04";

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{Duration, UNIX_EPOCH};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use hyper::Method;
    use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
    use serde_json::json;

    use super::super::https::query;
    use super::network::{nsg_rules, rule_key};
    use super::sign::{http_date, signing_string};
    use super::*;
    use crate::api::{FirewallProtocol, FirewallRule, OracleConfig, OracleShape, ServerSize};

    /// A throwaway 2048-bit RSA key (PKCS#8), only for these tests.
    const TEST_KEY: &str = include_str!("../testdata/oci_test_key.pem");
    fn config() -> OracleConfig {
        OracleConfig {
            region: "eu-frankfurt-1".into(),
            tenancy: "ocid1.tenancy.oc1..aaaa".into(),
            user: "ocid1.user.oc1..bbbb".into(),
            fingerprint: "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0".into(),
            private_key: TEST_KEY.into(),
            compartment: None,
            subnet: None,
            availability_domain: None,
            image: None,
            ubuntu_version: None,
            shapes: Default::default(),
            boot_volume_gb: None,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(1_796_169_600 + 3_723);
        assert_eq!(http_date(t), "Wed, 02 Dec 2026 01:02:03 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(http_date(t), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn signing_strings_follow_the_spec() {
        let (s, headers, hash) = signing_string(
            &Method::GET,
            "/20160918/instances?compartmentId=x",
            "iaas.eu-frankfurt-1.oraclecloud.com",
            "Thu, 05 Jan 2014 21:31:40 GMT",
            None,
        );
        assert_eq!(
            s,
            "(request-target): get /20160918/instances?compartmentId=x\n\
             date: Thu, 05 Jan 2014 21:31:40 GMT\n\
             host: iaas.eu-frankfurt-1.oraclecloud.com"
        );
        assert_eq!((headers, hash), ("(request-target) date host", None));

        let (s, headers, hash) = signing_string(&Method::POST, "/p", "h", "d", Some(b"{}"));
        let hash = hash.unwrap();
        // sha256("{}")
        assert_eq!(hash, "RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=");
        assert!(s.ends_with(&format!(
            "x-content-sha256: {hash}\ncontent-type: application/json\ncontent-length: 2"
        )));
        assert!(headers.ends_with("x-content-sha256 content-type content-length"));
    }

    #[test]
    fn signatures_verify() {
        let oracle = Oracle::new(config()).unwrap();
        assert_eq!(
            oracle.key_id,
            "ocid1.tenancy.oc1..aaaa/ocid1.user.oc1..bbbb/12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
        );
        let sig = STANDARD.decode(oracle.sign(b"hello").unwrap()).unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, oracle.key.public().as_ref())
            .verify(b"hello", &sig)
            .unwrap();
    }

    #[test]
    fn configs_are_checked() {
        validate(&config()).unwrap();
        let bad = [
            OracleConfig {
                region: "EU Frankfurt".into(),
                ..config()
            },
            OracleConfig {
                tenancy: "ocid1.user.oc1..x".into(),
                ..config()
            },
            OracleConfig {
                fingerprint: "12:34".into(),
                ..config()
            },
            OracleConfig {
                private_key: "nope".into(),
                ..config()
            },
            OracleConfig {
                subnet: Some("ocid1.vcn.oc1..x".into()),
                ..config()
            },
            OracleConfig {
                boot_volume_gb: Some(10),
                ..config()
            },
            OracleConfig {
                shapes: crate::api::OracleShapes {
                    medium: Some(OracleShape {
                        shape: "VM.Standard.A1.Flex".into(),
                        ocpus: Some(2),
                        memory_gb: None,
                    }),
                    ..Default::default()
                },
                ..config()
            },
        ];
        for c in bad {
            assert!(validate(&c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn sizes_map_to_shapes() {
        let c = config();
        assert_eq!(
            shape(&c, ServerSize::Minimal).shape,
            "VM.Standard.E2.1.Micro"
        );
        assert_eq!(
            shape(&c, ServerSize::Small).describe(),
            "VM.Standard.E3.Flex (1 OCPU, 1 GB)"
        );
        assert_eq!(
            shape(&c, ServerSize::High).describe(),
            "VM.Standard.E4.Flex (2 OCPU, 16 GB)"
        );
        let mut c = config();
        c.shapes.minimal = Some(OracleShape {
            shape: "VM.Standard.A1.Flex".into(),
            ocpus: Some(1),
            memory_gb: Some(6),
        });
        assert_eq!(shape(&c, ServerSize::Minimal).shape, "VM.Standard.A1.Flex");
    }

    #[test]
    fn nsg_rules_cover_every_source() {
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
                sources: vec!["198.51.100.7".into(), "203.0.113.0/24".into()],
                description: None,
            },
        ];
        let nsg = nsg_rules(&rules);
        // path MTU, egress, SSH, and the UDP rule once per source
        assert_eq!(nsg.len(), 5);
        assert_eq!(nsg[2]["tcpOptions"]["destinationPortRange"]["min"], 40022);
        assert_eq!(nsg[2]["source"], "0.0.0.0/0");
        assert_eq!(nsg[3]["source"], "198.51.100.7/32");
        assert_eq!(nsg[4]["udpOptions"]["destinationPortRange"]["max"], 50010);
        // Keys ignore ids and descriptions, and tell rules apart.
        let keys: BTreeSet<String> = nsg.iter().map(rule_key).collect();
        assert_eq!(keys.len(), 5);
        let mut listed = nsg[2].clone();
        listed["id"] = json!("abc");
        listed["description"] = json!("other");
        assert_eq!(rule_key(&listed), rule_key(&nsg[2]));
    }

    #[test]
    fn queries_are_encoded() {
        assert_eq!(
            query(&[
                ("operatingSystem", "Canonical Ubuntu"),
                ("id", "ocid1.x..a:b")
            ]),
            "operatingSystem=Canonical%20Ubuntu&id=ocid1.x..a%3Ab"
        );
    }
}
