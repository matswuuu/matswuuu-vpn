//! Whether a domain, an address, a subnet or an autonomous system is blocked in Russia, the way
//! [Cheburcheck](https://github.com/LowderPlay/cheburcheck) checks it (its code is BSD 3-Clause
//! licensed; see `LICENSE-cheburcheck`):
//!
//! - **The lists**: the target's domain against Roskomnadzor's blocked domains (and their
//!   subdomains), its addresses (resolved over DNS-over-HTTPS; subnets and ASes sampled)
//!   against the blocked subnets and the ranges of blocked CDNs ([`ListCheck`]).
//! - **Probes** from the network this runs in, for a domain or an address: TLS to known hosts
//!   with the target's name (blocked by SNI? throttled like foreign hosting? whitelisted?),
//!   plain DNS against encrypted DNS (spoofed?), and a TCP traceroute past the network's DPI
//!   (the address dropped there?) ([`Probe`]). The DPI and traceroute probes need raw sockets
//!   (root, or `CAP_NET_RAW`); without them they find nothing.
//!
//! [`BlockChecker`] keeps the lists (downloaded, and on disk to start with) and what it
//! measured of the network.

mod asn;
mod check;
mod http;
mod lists;
mod probe;
mod resolve;
mod target;

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OnceCell};
use vpn_i18n::tr;

pub use asn::AsnInfo;
pub use check::ListCheck;
pub use lists::CdnRange;
pub use probe::dns::{DnsObservation, DnsOutcome, DnsProbe, DnsProtocol, DnsResponseMetadata};
pub use probe::dpi::{DpiHop, DpiHopOutcome, DpiMeasurement, DpiMethod};
pub use probe::sni::{Evidence, HostKind, HostProbe};
pub use probe::traceroute::TracerouteOutcome;
pub use probe::verdict::Verdict;
pub use probe::{Probe, ProbeReport, SkipReason};
pub use target::TargetKind;

use lists::{Lists, RawLists};
use resolve::{ResolveError, Resolver};
use target::Target;

/// An AS's prefixes resolved to addresses: the first ones only.
const MAX_ASN_PREFIXES: usize = 100;

/// A check of a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The target as checked: a domain in lower-case ASCII, an address, a subnet, `AS<n>`.
    pub target: String,
    pub kind: TargetKind,
    /// The addresses checked: a domain's, the address, a subnet's or an AS's (sampled).
    pub ips: Vec<IpAddr>,
    /// The names of the first address.
    pub reverse_lookup: Vec<String>,
    pub lists: ListCheck,
    pub probe: Probe,
}

/// Why a target could not be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    /// The domain doesn't exist or has no addresses, or the AS is unknown.
    NotFound,
    Failed(String),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str(&tr!("not found")),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CheckError {}

impl From<String> for CheckError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Checks targets: keeps the block lists and what it measured of the network.
pub struct BlockChecker {
    /// Where the lists are kept between runs.
    dir: PathBuf,
    lists: RwLock<Option<Arc<Lists>>>,
    /// One refresh at a time.
    refreshing: Mutex<()>,
    resolver: OnceCell<Resolver>,
    asns: asn::AsnCache,
    prober: probe::Prober,
}

impl BlockChecker {
    /// A checker keeping its lists in `dir`. Nothing is loaded until [`Self::refresh`].
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            lists: RwLock::new(None),
            refreshing: Mutex::new(()),
            resolver: OnceCell::new(),
            asns: asn::AsnCache::default(),
            prober: probe::Prober::default(),
        }
    }

    /// When the lists in use were downloaded.
    pub fn lists_updated(&self) -> Option<SystemTime> {
        self.current().map(|lists| lists.updated)
    }

    fn current(&self) -> Option<Arc<Lists>> {
        self.lists
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Make sure the lists are at most `max_age` old: the ones on disk at first, downloaded
    /// (and kept on disk) when there are none or they are older. On a failed download the
    /// lists in use stay; the error says why they are old (or missing).
    // korsai-ignore[stringly-error]: its callers only show or log the (translated) message; none tells failures apart
    pub async fn refresh(&self, max_age: Duration) -> Result<(), String> {
        let _one_at_a_time = self.refreshing.lock().await;
        if self.current().is_none() {
            let dir = self.dir.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                RawLists::load(&dir)?
                    .map(|raw| Lists::parse(&raw))
                    .transpose()
            })
            .await
            .map_err(|e| e.to_string())?;
            // Missing or damaged lists are downloaded again below.
            if let Ok(Some(lists)) = loaded {
                self.set(lists);
            }
        }
        let fresh = self.lists_updated().is_some_and(|updated| {
            SystemTime::now()
                .duration_since(updated)
                .is_ok_and(|age| age < max_age)
        });
        if fresh {
            return Ok(());
        }
        let raw = RawLists::download()
            .await
            .map_err(|e| tr!("downloading the block lists: {e}"))?;
        let dir = self.dir.clone();
        let lists = tokio::task::spawn_blocking(move || {
            let lists = Lists::parse(&raw)?;
            raw.store(&dir)?;
            Ok::<_, String>(lists)
        })
        .await
        .map_err(|e| e.to_string())??;
        self.set(lists);
        Ok(())
    }

    fn set(&self, lists: Lists) {
        *self
            .lists
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(lists));
    }

    async fn resolver(&self) -> Result<&Resolver, String> {
        self.resolver
            .get_or_try_init(|| async { Resolver::new() })
            .await
    }

    /// Check `input`: a domain (or a URL), an address, a subnet or `AS<n>`. The lists must
    /// have been loaded ([`Self::refresh`]). Probing a target can take a while: the first
    /// time on a network, finding its DPI takes up to a couple of minutes.
    pub async fn check(&self, input: &str) -> Result<Report, CheckError> {
        let target = Target::parse(input)?;
        let lists = self
            .current()
            .ok_or_else(|| tr!("the block lists are not loaded yet"))?;
        let resolver = self.resolver().await?;
        let (ips, prefixes) = match &target {
            Target::Domain(domain) => match resolver.lookup_ips(domain).await {
                Ok(ips) => (ips, None),
                Err(ResolveError::NotFound) => return Err(CheckError::NotFound),
                Err(ResolveError::Failed(e)) => return Err(CheckError::Failed(e)),
            },
            Target::Ip(ip) => (vec![*ip], None),
            Target::Subnet(net) => (target::sample(*net), None),
            Target::Asn(asn) => {
                let prefixes = self
                    .asns
                    .prefixes(*asn)
                    .await?
                    .ok_or(CheckError::NotFound)?;
                let ips = prefixes
                    .iter()
                    .take(MAX_ASN_PREFIXES)
                    .flat_map(|p| target::sample(*p))
                    .collect();
                (ips, Some(prefixes))
            }
        };
        let probe = async {
            let (domain, address) = match (&target, ips.first()) {
                (Target::Domain(domain), Some(ip)) => (Some(domain.as_str()), *ip),
                (Target::Ip(ip), _) => (None, *ip),
                _ => {
                    return Probe::Skipped {
                        reason: SkipReason::NotProbed,
                    }
                }
            };
            if target::is_bogon(address) {
                return Probe::Skipped {
                    reason: SkipReason::NotPublic,
                };
            }
            Probe::Done(Box::new(self.prober.probe(domain, address).await))
        };
        let reverse_lookup = async {
            match ips.first() {
                // Public DNS knows no names of private addresses.
                Some(ip) if !target::is_bogon(*ip) => resolver.lookup_ptr(*ip).await,
                _ => Vec::new(),
            }
        };
        let (probe, reverse_lookup) = tokio::join!(probe, reverse_lookup);
        let lists = check::check_lists(&lists, &target, &ips, prefixes);
        Ok(Report {
            target: target.to_string(),
            kind: target.kind(),
            ips,
            reverse_lookup,
            lists,
            probe,
        })
    }
}
