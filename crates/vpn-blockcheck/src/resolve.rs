//! Resolving targets over DNS-over-HTTPS (Quad9), so a local resolver's lies don't change
//! what is checked.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::config::{LookupIpStrategy, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::RData;
use vpn_i18n::tr;

const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Resolver(hickory_resolver::Resolver<TokioRuntimeProvider>);

/// Why a name did not resolve.
#[derive(Debug)]
pub(crate) enum ResolveError {
    /// No such domain, or it has no addresses.
    NotFound,
    Failed(String),
}

impl Resolver {
    pub(crate) fn new() -> Result<Self, String> {
        let mut opts = ResolverOpts::default();
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.timeout = TIMEOUT;
        opts.use_hosts_file = ResolveHosts::Never;
        hickory_resolver::Resolver::builder_with_config(
            ResolverConfig::https(&hickory_resolver::config::QUAD9),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts)
        .build()
        .map(Self)
        .map_err(|e| tr!("DNS resolver: {e}"))
    }

    pub(crate) async fn lookup_ips(&self, domain: &str) -> Result<Vec<IpAddr>, ResolveError> {
        let ips: Vec<IpAddr> = self
            .0
            .lookup_ip(domain)
            .await
            .map_err(|e| resolve_error(domain, e))?
            .iter()
            .collect();
        if ips.is_empty() {
            return Err(ResolveError::NotFound);
        }
        Ok(ips)
    }

    /// The names of `ip` (PTR records); none when it has none or the lookup fails.
    pub(crate) async fn lookup_ptr(&self, ip: IpAddr) -> Vec<String> {
        let Ok(lookup) = self.0.reverse_lookup(ip).await else {
            return Vec::new();
        };
        lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::PTR(ptr) => Some(ptr.to_string().trim_end_matches('.').to_string()),
                _ => None,
            })
            .collect()
    }
}

fn resolve_error(domain: &str, error: NetError) -> ResolveError {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(..)) => ResolveError::NotFound,
        NetError::Proto(e)
            if e.to_string().contains("Malformed label")
                || e.to_string().contains("invalid characters") =>
        {
            ResolveError::NotFound
        }
        e => ResolveError::Failed(tr!("resolving {domain}: {e}")),
    }
}
