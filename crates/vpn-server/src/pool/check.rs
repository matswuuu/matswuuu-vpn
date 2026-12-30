//! Whether a pool's address is blocked, as this server sees it: only this server decides,
//! never the devices that use the node.
//!
//! An address is blocked when it is in Roskomnadzor's list of blocked subnets, or when the
//! traceroute past the DPI of this server's network gets no answer (the DPI drops it: TSPU).
//! The probe only finds that where the network has a DPI (a server in Russia); elsewhere the
//! lists decide alone. Being in a CDN's throttled ranges is reported, but doesn't count: the
//! provider's other addresses are in the same ranges, so another server wouldn't help.

use std::sync::Arc;

use async_trait::async_trait;
use vpn_blockcheck::{BlockChecker, Probe, Report, Verdict};
use vpn_i18n::tr;

/// What a check found about an address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AddressVerdict {
    /// The blocked subnets of Roskomnadzor's list the address is in.
    pub listed: Vec<String>,
    /// Dropped by the DPI of this server's network.
    pub dropped: bool,
    /// Everything found, one line each.
    pub findings: Vec<String>,
}

impl AddressVerdict {
    pub(crate) fn blocked(&self) -> bool {
        !self.listed.is_empty() || self.dropped
    }
}

/// Checks addresses for blocks; tests put in a fake.
#[async_trait]
pub(crate) trait AddressCheck: Send + Sync + 'static {
    async fn check(&self, ip: &str) -> Result<AddressVerdict, String>;
}

/// The real check: the block lists and the probes of [`vpn_blockcheck`], from this server.
pub(crate) struct BlockLists(pub(crate) Arc<BlockChecker>);

#[async_trait]
impl AddressCheck for BlockLists {
    async fn check(&self, ip: &str) -> Result<AddressVerdict, String> {
        let report = self.0.check(ip).await.map_err(|e| e.to_string())?;
        Ok(judge(&report))
    }
}

/// What `report`, a check of an address, says about it.
pub(crate) fn judge(report: &Report) -> AddressVerdict {
    let mut verdict = AddressVerdict {
        listed: report
            .lists
            .rkn_subnets
            .iter()
            .map(ToString::to_string)
            .collect(),
        ..Default::default()
    };
    for net in &verdict.listed {
        verdict
            .findings
            .push(tr!("in Roskomnadzor's list of blocked subnets as {net}"));
    }
    match &report.probe {
        Probe::Done(probe) => {
            verdict.dropped = probe.verdicts.contains(&Verdict::TspuBlock);
            if verdict.dropped {
                verdict
                    .findings
                    .push(tr!("dropped by the DPI of this server's network"));
            } else if probe.dpi.hop.is_none() {
                verdict.findings.push(tr!(
                    "no DPI found on this server's network: only the lists count"
                ));
            } else if let Some(e) = &probe.traceroute_error {
                verdict
                    .findings
                    .push(tr!("the traceroute past the DPI failed: {e}"));
            }
        }
        Probe::Skipped { .. } => verdict
            .findings
            .push(tr!("not probed: not a public address")),
    }
    for range in &report.lists.cdn_ranges {
        verdict.findings.push(tr!(
            "in {}'s range {}, which is throttled in Russia; that doesn't count, as another \
             server there would be too",
            range.provider,
            range.cidr
        ));
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_blockcheck::{ListCheck, SkipReason, TargetKind};

    fn report(subnets: &[&str], probe: Probe) -> Report {
        Report {
            target: "203.0.113.7".into(),
            kind: TargetKind::Ipv4,
            ips: vec!["203.0.113.7".parse().unwrap()],
            reverse_lookup: Vec::new(),
            lists: ListCheck {
                blocked: !subnets.is_empty(),
                rkn_domain: None,
                rkn_subnets: subnets.iter().map(|s| s.parse().unwrap()).collect(),
                cdn_ranges: Vec::new(),
                asn: None,
                lists_updated: 0,
            },
            probe,
        }
    }

    #[test]
    fn listed_subnets_block_an_address() {
        let skipped = || Probe::Skipped {
            reason: SkipReason::NotPublic,
        };
        let v = judge(&report(&["203.0.113.0/24"], skipped()));
        assert!(v.blocked() && !v.dropped);
        assert_eq!(v.listed, ["203.0.113.0/24"]);
        assert_eq!(
            v.findings[0],
            "in Roskomnadzor's list of blocked subnets as 203.0.113.0/24"
        );
        assert!(!judge(&report(&[], skipped())).blocked());
    }
}
