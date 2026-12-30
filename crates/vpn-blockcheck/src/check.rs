//! The lists' verdict on a target: its domain, its addresses and, for an AS, its prefixes.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::SystemTime;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::asn::AsnInfo;
use crate::lists::{CdnRange, Lists};
use crate::target::Target;

/// What the block lists say about a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCheck {
    /// Something of the target is in a list: its domain, one of its addresses, or one of its
    /// prefixes (an AS).
    pub blocked: bool,
    /// The blocked domain the target is, or is under.
    pub rkn_domain: Option<String>,
    /// The blocked subnets the target's addresses are in.
    pub rkn_subnets: Vec<IpNet>,
    /// The CDN ranges the target's addresses are in.
    pub cdn_ranges: Vec<CdnRange>,
    /// For an AS: its prefixes and the blocked ones.
    pub asn: Option<AsnInfo>,
    /// When the lists were downloaded, in seconds since the Unix epoch.
    pub lists_updated: u64,
}

/// Look `target`, its addresses `ips` and (an AS) its `prefixes` up in `lists`.
pub(crate) fn check_lists(
    lists: &Lists,
    target: &Target,
    ips: &[IpAddr],
    prefixes: Option<Vec<IpNet>>,
) -> ListCheck {
    let rkn_domain = match target {
        Target::Domain(domain) => lists.rkn_domain(domain).map(str::to_string),
        _ => None,
    };
    let rkn_subnets: BTreeSet<IpNet> = ips.iter().filter_map(|ip| lists.rkn_net(*ip)).collect();
    let cdn_ranges: BTreeSet<CdnRange> = ips
        .iter()
        .filter_map(|ip| lists.cdn(*ip))
        .cloned()
        .collect();
    let asn = match (target, prefixes) {
        (Target::Asn(asn), Some(prefixes)) => {
            let blocked_prefixes = prefixes
                .iter()
                .filter(|p| {
                    let first = p.network();
                    lists.rkn_net(first).is_some() || lists.cdn(first).is_some()
                })
                .copied()
                .collect();
            Some(AsnInfo {
                asn: *asn,
                prefixes,
                blocked_prefixes,
            })
        }
        _ => None,
    };
    let blocked = rkn_domain.is_some()
        || !rkn_subnets.is_empty()
        || !cdn_ranges.is_empty()
        || asn.as_ref().is_some_and(|a| !a.blocked_prefixes.is_empty());
    ListCheck {
        blocked,
        rkn_domain,
        rkn_subnets: rkn_subnets.into_iter().collect(),
        cdn_ranges: cdn_ranges.into_iter().collect(),
        asn,
        lists_updated: lists
            .updated
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::tests::sample;

    #[test]
    fn a_domain_is_blocked_by_its_name_or_its_addresses() {
        let lists = sample();
        let blocked = |domain: &str, ip: &str| {
            let target = Target::Domain(domain.into());
            check_lists(&lists, &target, &[ip.parse().unwrap()], None)
        };
        let by_name = blocked("www.blocked.example", "192.0.2.1");
        assert!(by_name.blocked);
        assert_eq!(by_name.rkn_domain.as_deref(), Some("blocked.example"));
        assert_eq!(by_name.cdn_ranges.len(), 1);

        let by_subnet = blocked("free.example", "198.51.100.1");
        assert!(by_subnet.blocked);
        assert_eq!(by_subnet.rkn_domain, None);
        assert_eq!(
            by_subnet.rkn_subnets,
            vec!["198.51.0.0/16".parse::<IpNet>().unwrap()]
        );

        assert!(!blocked("free.example", "8.8.8.8").blocked);
    }

    #[test]
    fn an_as_is_blocked_by_its_prefixes() {
        let lists = sample();
        let prefixes: Vec<IpNet> = vec![
            "198.51.100.0/24".parse().unwrap(),
            "8.8.8.0/24".parse().unwrap(),
        ];
        let check = check_lists(&lists, &Target::Asn(64500), &[], Some(prefixes));
        assert!(check.blocked);
        let asn = check.asn.unwrap();
        assert_eq!(asn.prefixes.len(), 2);
        assert_eq!(
            asn.blocked_prefixes,
            vec!["198.51.100.0/24".parse::<IpNet>().unwrap()]
        );
    }
}
