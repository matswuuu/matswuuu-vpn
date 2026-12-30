//! Probes from the network this runs in, Cheburcheck's: the SNI test against known hosts,
//! the DNS spoofing test, and a TCP traceroute past the network's DPI (TSPU), whose hop is
//! measured first. What they find depends on where they run: in a Russian network they show
//! its blocks; elsewhere, mostly that nothing is in the way.

mod calibration;
mod capture;
pub(crate) mod dns;
pub(crate) mod dpi;
mod icmp;
pub(crate) mod sni;
pub(crate) mod traceroute;
mod ttl;
pub(crate) mod verdict;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use dns::DnsProbe;
use dpi::DpiMeasurement;
use sni::{Evidence, HostKind, HostProbe};
use traceroute::TracerouteOutcome;
use verdict::Verdict;

/// The time the SNI and DNS tests of a target get.
const BUDGET: Duration = Duration::from_secs(15);
/// How long what is measured of the network (its DPI hop, whether it throttles foreign
/// hosting) holds: networks change, the app's more than the server's.
const NETWORK_KEEP: Duration = Duration::from_secs(30 * 60);
/// A name no network blocks or whitelists specially.
const CONTROL_SNI: &str = "example.com";

/// The probes of a target, or why there were none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Probe {
    Done(Box<ProbeReport>),
    Skipped { reason: SkipReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Subnets and ASes are only looked up in the lists.
    NotProbed,
    /// A private or reserved address: nothing is sent there.
    NotPublic,
}

/// What the probes found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub verdicts: Vec<Verdict>,
    /// The address probed: the target, or the first address of its domain.
    pub address: IpAddr,
    /// The SNI test (domains only); `None` if it took too long.
    pub hosts: Option<Vec<HostProbe>>,
    /// The DNS test (domains only).
    pub dns: Option<DnsProbe>,
    /// Where the network's DPI is, for the address's family.
    pub dpi: DpiMeasurement,
    /// The traceroute past the DPI, when its hop is known.
    pub traceroute: Option<TracerouteOutcome>,
    /// Why the traceroute failed.
    pub traceroute_error: Option<String>,
    /// The network lets foreign hosting through unthrottled (measured with a harmless name).
    pub cdn_unblocked: bool,
}

/// What is measured of the network once in a while, for the probes of each target.
#[derive(Default)]
pub(crate) struct Prober {
    dpi_v4: Mutex<Option<(Instant, DpiMeasurement)>>,
    dpi_v6: Mutex<Option<(Instant, DpiMeasurement)>>,
    cdn_unblocked: Mutex<Option<(Instant, bool)>>,
}

impl Prober {
    /// Probe `address`, the target or (with `domain`) the first address of the domain.
    pub(crate) async fn probe(&self, domain: Option<&str>, address: IpAddr) -> ProbeReport {
        let hosts = async {
            match domain {
                Some(domain) => {
                    sni::check(domain, &[HostKind::Whitelist, HostKind::Blacklist], BUDGET).await
                }
                None => None,
            }
        };
        let dns = async {
            match domain {
                Some(domain) => dns::check(domain, BUDGET).await,
                None => None,
            }
        };
        let trace = async {
            let dpi = self.dpi(address.is_ipv6()).await;
            let trace = match dpi.hop.and_then(|hop| hop.checked_add(1)) {
                Some(start) => Some(traceroute::past_dpi(address, start).await),
                None => None,
            };
            (dpi, trace)
        };
        let cdn_unblocked = async {
            match domain {
                Some(_) => self.cdn_unblocked().await,
                None => false,
            }
        };
        let (hosts, dns, (dpi, trace), cdn_unblocked) =
            tokio::join!(hosts, dns, trace, cdn_unblocked);
        let (traceroute, traceroute_error) = match trace {
            Some(Ok(outcome)) => (Some(outcome), None),
            Some(Err(e)) => (None, Some(e)),
            None => (None, None),
        };
        let verdicts = verdict::verdicts(
            hosts.as_deref().unwrap_or_default(),
            traceroute.as_ref(),
            dpi.hop,
            dns.as_ref(),
            domain.is_none(),
            cdn_unblocked,
        );
        ProbeReport {
            verdicts,
            address,
            hosts,
            dns,
            dpi,
            traceroute,
            traceroute_error,
            cdn_unblocked,
        }
    }

    /// The network's DPI hop for IPv4 or IPv6, measured again once old.
    async fn dpi(&self, ipv6: bool) -> DpiMeasurement {
        let mut kept = if ipv6 { &self.dpi_v6 } else { &self.dpi_v4 }.lock().await;
        if let Some((at, measurement)) = &*kept {
            if at.elapsed() < NETWORK_KEEP {
                return measurement.clone();
            }
        }
        let measurement = dpi::measure(ipv6).await;
        *kept = Some((Instant::now(), measurement.clone()));
        measurement
    }

    /// Whether the network lets foreign hosting through: most foreign hosts send a harmless
    /// name's download in full.
    async fn cdn_unblocked(&self) -> bool {
        let mut kept = self.cdn_unblocked.lock().await;
        if let Some((at, unblocked)) = *kept {
            if at.elapsed() < NETWORK_KEEP {
                return unblocked;
            }
        }
        let Some(hosts) = sni::check(CONTROL_SNI, &[HostKind::Blacklist], BUDGET).await else {
            return false;
        };
        let good = hosts
            .iter()
            .filter(|h| h.evidence == Evidence::Good)
            .count();
        let unblocked = good > hosts.len() / 2;
        *kept = Some((Instant::now(), unblocked));
        unblocked
    }
}
