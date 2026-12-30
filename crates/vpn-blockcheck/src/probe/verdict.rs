//! What the probes' evidence means, by Cheburcheck's rules.

use serde::{Deserialize, Serialize};

use super::dns::DnsProbe;
use super::sni::{Evidence, HostKind, HostProbe};
use super::traceroute::TracerouteOutcome;

/// A finding of the probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Nothing is in the way.
    Ok,
    /// The evidence says nothing either way.
    Uncertain,
    /// Connections with the target's name (SNI) are cut while the TLS handshake starts.
    SniBlock,
    /// Throttled like foreign hosting and CDNs: transfers stall after the first kilobytes.
    CdnBlock,
    /// Allowed through where foreign hosting is throttled: the network's whitelist has it.
    Whitelist,
    /// The address is dropped past the network's DPI (TSPU).
    TspuBlock,
    /// Plain DNS answers differ from encrypted DNS of the same provider.
    DnsSpoofing,
}

/// The verdicts on a target: its control hosts' `hosts`, the TCP `traceroute` past the DPI
/// hop (when known), and the `dns` comparison. `cdn_unblocked`: the network doesn't throttle
/// foreign hosting.
pub(crate) fn verdicts(
    hosts: &[HostProbe],
    traceroute: Option<&TracerouteOutcome>,
    dpi_hop: Option<u8>,
    dns: Option<&DnsProbe>,
    is_ip_target: bool,
    cdn_unblocked: bool,
) -> Vec<Verdict> {
    if hosts.is_empty() && traceroute.is_none() && dns.is_none() {
        return vec![Verdict::Uncertain];
    }
    let tspu_block = dpi_hop.is_some() && matches!(traceroute, Some(TracerouteOutcome::Timeout));
    if is_ip_target {
        return vec![if tspu_block {
            Verdict::TspuBlock
        } else if traceroute.is_some_and(|t| !matches!(t, TracerouteOutcome::Timeout)) {
            Verdict::Ok
        } else {
            Verdict::Uncertain
        }];
    }
    let host = host_verdict(hosts, cdn_unblocked);
    let dns_spoofing = dns.is_some_and(|dns| dns.spoofing_detected);
    let mut verdicts: Vec<Verdict> = [
        tspu_block.then_some(Verdict::TspuBlock),
        (!matches!(host, Verdict::Ok | Verdict::Uncertain)).then_some(host),
        dns_spoofing.then_some(Verdict::DnsSpoofing),
    ]
    .into_iter()
    .flatten()
    .collect();
    if verdicts.is_empty() {
        verdicts.push(host);
    }
    verdicts
}

fn host_verdict(hosts: &[HostProbe], cdn_unblocked: bool) -> Verdict {
    if hosts.is_empty() {
        return Verdict::Ok;
    }
    let of = |kind: HostKind| hosts.iter().filter(move |h| h.kind == kind);
    let count =
        |kind: HostKind, f: fn(&Evidence) -> bool| of(kind).filter(|h| f(&h.evidence)).count();
    let whitelist = of(HostKind::Whitelist).count();
    let blacklist = of(HostKind::Blacklist).count();
    fn stalled(e: &Evidence) -> bool {
        matches!(e, Evidence::DataTimeout { .. })
    }
    fn good(e: &Evidence) -> bool {
        matches!(e, Evidence::Good)
    }

    if majority(
        whitelist,
        count(HostKind::Whitelist, |e| matches!(e, Evidence::ClientHello)),
    ) {
        return Verdict::SniBlock;
    }
    if !cdn_unblocked && majority(blacklist, count(HostKind::Blacklist, |e| !stalled(e))) {
        return Verdict::Whitelist;
    }
    let blacklist_stalls =
        blacklist > 0 && majority(blacklist, count(HostKind::Blacklist, stalled));
    // What the blacklist hosts do for any name: stall where foreign hosting is throttled.
    let blacklist_as_usual = blacklist > 0
        && majority(
            blacklist,
            count(
                HostKind::Blacklist,
                if cdn_unblocked { good } else { stalled },
            ),
        );
    let whitelist_good = whitelist > 0 && majority(whitelist, count(HostKind::Whitelist, good));
    if blacklist_stalls && whitelist_good {
        Verdict::CdnBlock
    } else if blacklist_as_usual && whitelist_good {
        Verdict::Ok
    } else {
        Verdict::Uncertain
    }
}

/// `count` is more than half of `total`.
fn majority(total: usize, count: usize) -> bool {
    count > total / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(kind: HostKind, evidence: Evidence) -> HostProbe {
        HostProbe {
            id: "h".into(),
            kind,
            evidence,
        }
    }

    use Evidence::{ClientHello, DataTimeout, Good};
    use HostKind::{Blacklist, Whitelist};

    #[test]
    fn nothing_measured_is_uncertain() {
        assert_eq!(
            verdicts(&[], None, None, None, false, false),
            [Verdict::Uncertain]
        );
    }

    #[test]
    fn an_address_is_blocked_only_with_a_dpi_hop_and_a_timeout() {
        let timeout = TracerouteOutcome::Timeout;
        let reached = TracerouteOutcome::Connected { hop: 5 };
        assert_eq!(
            verdicts(&[], Some(&timeout), Some(3), None, true, false),
            [Verdict::TspuBlock]
        );
        assert_eq!(
            verdicts(&[], Some(&timeout), None, None, true, false),
            [Verdict::Uncertain]
        );
        assert_eq!(
            verdicts(&[], Some(&reached), Some(3), None, true, false),
            [Verdict::Ok]
        );
    }

    #[test]
    fn handshakes_cut_at_whitelisted_hosts_are_an_sni_block() {
        let hosts = [
            host(Whitelist, ClientHello),
            host(Whitelist, ClientHello),
            host(Blacklist, DataTimeout { bytes: 16_000 }),
        ];
        assert_eq!(
            verdicts(&hosts, None, None, None, false, false),
            [Verdict::SniBlock]
        );
    }

    #[test]
    fn stalls_at_foreign_hosts_depend_on_the_network() {
        let hosts = [
            host(Whitelist, Good),
            host(Blacklist, DataTimeout { bytes: 16_000 }),
            host(Blacklist, DataTimeout { bytes: 16_000 }),
        ];
        // Stalls mean the name is throttled on foreign hosting, whether the network throttles
        // all of it or just this name.
        assert_eq!(
            verdicts(&hosts, None, None, None, false, false),
            [Verdict::CdnBlock]
        );
        assert_eq!(
            verdicts(&hosts, None, None, None, false, true),
            [Verdict::CdnBlock]
        );
        let through = [
            host(Whitelist, Good),
            host(Blacklist, Good),
            host(Blacklist, Good),
        ];
        assert_eq!(
            verdicts(&through, None, None, None, false, false),
            [Verdict::Whitelist]
        );
        assert_eq!(
            verdicts(&through, None, None, None, false, true),
            [Verdict::Ok]
        );
    }

    #[test]
    fn dns_spoofing_and_tspu_are_reported_alongside() {
        let hosts = [host(Whitelist, Good), host(Blacklist, Good)];
        let dns = DnsProbe {
            spoofing_detected: true,
            suspicious_provider_count: 2,
            verdict_threshold: 2,
            samples_per_protocol: 3,
            observations: Vec::new(),
        };
        assert_eq!(
            verdicts(
                &hosts,
                Some(&TracerouteOutcome::Timeout),
                Some(4),
                Some(&dns),
                false,
                true
            ),
            [Verdict::TspuBlock, Verdict::DnsSpoofing]
        );
    }
}
