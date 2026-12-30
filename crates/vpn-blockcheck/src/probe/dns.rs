//! The DNS spoofing test: the target's name asked of Google, Cloudflare, Quad9 and Yandex over
//! plain UDP and TCP, and over DNS-over-HTTPS and DNS-over-TLS, which can't be tampered with on
//! the way. A provider whose encrypted answers agree with each other but not with its plain
//! ones has had the plain ones replaced.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use hickory_resolver::config::{
    LookupIpStrategy, ResolveHosts, ResolverConfig, ResolverOpts, ServerGroup, CLOUDFLARE, GOOGLE,
    QUAD9,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Lookups of each provider and protocol.
const SAMPLES_PER_PROTOCOL: u8 = 3;
/// Providers with spoofed answers that make the verdict.
const SPOOFING_PROVIDER_THRESHOLD: u8 = 2;

const YANDEX: ServerGroup<'static> = ServerGroup {
    ips: &[IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8))],
    server_name: "common.dot.dns.yandex.net",
    path: "/dns-query",
};

const PROVIDERS: [(&str, &ServerGroup<'static>); 4] = [
    ("google", &GOOGLE),
    ("cloudflare", &CLOUDFLARE),
    ("quad9", &QUAD9),
    ("yandex", &YANDEX),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProtocol {
    Udp,
    Tcp,
    Doh,
    Dot,
}

/// What lookups of a provider over a protocol got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsOutcome {
    Answer { addresses: Vec<IpAddr> },
    NoRecords,
    Error { message: String },
}

/// What is compared: answers rotate addresses, so only their codes and how many there are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponseMetadata {
    pub response_codes: Vec<String>,
    pub ipv4_count: u16,
    pub ipv6_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsObservation {
    pub provider: String,
    pub protocol: DnsProtocol,
    pub outcome: DnsOutcome,
    pub suspected_spoofing: bool,
    pub metadata: DnsResponseMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbe {
    pub spoofing_detected: bool,
    pub suspicious_provider_count: u8,
    pub verdict_threshold: u8,
    pub samples_per_protocol: u8,
    pub observations: Vec<DnsObservation>,
}

/// Ask every provider over every protocol for `domain`, within `budget`.
pub(crate) async fn check(domain: &str, budget: Duration) -> Option<DnsProbe> {
    let timeout = budget.min(LOOKUP_TIMEOUT);
    if timeout.is_zero() {
        return None;
    }
    let mut lookups = JoinSet::new();
    for (provider, servers) in PROVIDERS {
        for protocol in [
            DnsProtocol::Udp,
            DnsProtocol::Tcp,
            DnsProtocol::Doh,
            DnsProtocol::Dot,
        ] {
            let config = match protocol {
                DnsProtocol::Udp => {
                    ResolverConfig::from_parts(None, Vec::new(), servers.udp().collect())
                }
                DnsProtocol::Tcp => {
                    ResolverConfig::from_parts(None, Vec::new(), servers.tcp().collect())
                }
                DnsProtocol::Doh => ResolverConfig::https(servers),
                DnsProtocol::Dot => ResolverConfig::tls(servers),
            };
            let domain = domain.to_string();
            lookups
                .spawn(async move { lookup(&domain, provider, protocol, config, timeout).await });
        }
    }
    let mut observations = lookups.join_all().await;
    observations.sort_by_key(|o| {
        (
            PROVIDERS.iter().position(|(p, _)| *p == o.provider),
            o.protocol as u8,
        )
    });
    mark_suspected_spoofing(&mut observations);
    let suspicious_provider_count = suspicious_provider_count(&observations);
    Some(DnsProbe {
        spoofing_detected: suspicious_provider_count >= SPOOFING_PROVIDER_THRESHOLD,
        suspicious_provider_count,
        verdict_threshold: SPOOFING_PROVIDER_THRESHOLD,
        samples_per_protocol: SAMPLES_PER_PROTOCOL,
        observations,
    })
}

fn suspicious_provider_count(observations: &[DnsObservation]) -> u8 {
    let count = PROVIDERS
        .iter()
        .filter(|(provider, _)| {
            observations
                .iter()
                .any(|o| o.provider == *provider && o.suspected_spoofing)
        })
        .count();
    u8::try_from(count).unwrap_or(u8::MAX)
}

/// Mark the plain answers of each provider that differ from its encrypted ones, when those
/// agree.
fn mark_suspected_spoofing(observations: &mut [DnsObservation]) {
    for (provider, _) in PROVIDERS {
        let encrypted = |protocol: DnsProtocol| {
            observations
                .iter()
                .find(|o| o.provider == provider && o.protocol == protocol)
                .filter(|o| answered(o))
        };
        let Some(reference) = encrypted(DnsProtocol::Doh)
            .zip(encrypted(DnsProtocol::Dot))
            .and_then(|(doh, dot)| (doh.metadata == dot.metadata).then(|| doh.metadata.clone()))
        else {
            continue;
        };
        for o in observations.iter_mut().filter(|o| {
            o.provider == provider && matches!(o.protocol, DnsProtocol::Udp | DnsProtocol::Tcp)
        }) {
            o.suspected_spoofing = answered(o) && o.metadata != reference;
        }
    }
}

fn answered(observation: &DnsObservation) -> bool {
    !matches!(observation.outcome, DnsOutcome::Error { .. })
}

async fn lookup(
    domain: &str,
    provider: &str,
    protocol: DnsProtocol,
    config: ResolverConfig,
    timeout: Duration,
) -> DnsObservation {
    let mut options = ResolverOpts::default();
    options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    options.attempts = 1;
    options.timeout = timeout;
    options.cache_size = 0;
    options.use_hosts_file = ResolveHosts::Never;
    let (outcome, metadata) = match hickory_resolver::Resolver::builder_with_config(
        config,
        TokioRuntimeProvider::default(),
    )
    .with_options(options)
    .build()
    {
        Ok(resolver) => {
            let mut samples = JoinSet::new();
            for _ in 0..SAMPLES_PER_PROTOCOL {
                let resolver = resolver.clone();
                let domain = domain.to_string();
                samples.spawn(async move {
                    tokio::time::timeout(timeout, resolver.lookup_ip(domain)).await
                });
            }
            let mut addresses = Vec::new();
            let mut no_records = false;
            let mut errors = Vec::new();
            let mut response_codes = Vec::new();
            for sample in samples.join_all().await {
                match sample {
                    Ok(Ok(lookup)) => {
                        addresses.extend(lookup.iter());
                        response_codes.push("NoError".to_string());
                    }
                    Ok(Err(NetError::Dns(DnsError::NoRecordsFound(none)))) => {
                        no_records = true;
                        response_codes.push(none.response_code.to_string());
                    }
                    Ok(Err(NetError::Dns(DnsError::ResponseCode(code)))) => {
                        response_codes.push(code.to_string());
                        errors.push(format!("error response: {code}"));
                    }
                    Ok(Err(e)) => errors.push(e.to_string()),
                    Err(_) => errors.push("lookup timed out".to_string()),
                }
            }
            response_codes.sort();
            response_codes.dedup();
            addresses.sort_unstable();
            addresses.dedup();
            let count = |v6: bool| {
                let n = addresses.iter().filter(|a| a.is_ipv6() == v6).count();
                u16::try_from(n).unwrap_or(u16::MAX)
            };
            let metadata = DnsResponseMetadata {
                response_codes,
                ipv4_count: count(false),
                ipv6_count: count(true),
            };
            let outcome = if !addresses.is_empty() {
                DnsOutcome::Answer { addresses }
            } else if no_records {
                DnsOutcome::NoRecords
            } else {
                errors.sort();
                errors.dedup();
                DnsOutcome::Error {
                    message: errors.join("; "),
                }
            };
            (outcome, metadata)
        }
        Err(e) => (
            DnsOutcome::Error {
                message: e.to_string(),
            },
            DnsResponseMetadata::default(),
        ),
    };
    DnsObservation {
        provider: provider.to_string(),
        protocol,
        outcome,
        suspected_spoofing: false,
        metadata,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(provider: &str, protocol: DnsProtocol, ipv4_count: u16) -> DnsObservation {
        DnsObservation {
            provider: provider.into(),
            protocol,
            outcome: DnsOutcome::Answer {
                addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
            },
            suspected_spoofing: false,
            metadata: DnsResponseMetadata {
                response_codes: vec!["NoError".into()],
                ipv4_count,
                ipv6_count: 0,
            },
        }
    }

    #[test]
    fn plain_answers_unlike_agreeing_encrypted_ones_are_spoofed() {
        let mut observations = vec![
            observation("google", DnsProtocol::Udp, 1),
            observation("google", DnsProtocol::Tcp, 2),
            observation("google", DnsProtocol::Doh, 2),
            observation("google", DnsProtocol::Dot, 2),
            observation("quad9", DnsProtocol::Udp, 1),
            observation("quad9", DnsProtocol::Doh, 2),
            observation("quad9", DnsProtocol::Dot, 2),
        ];
        mark_suspected_spoofing(&mut observations);
        assert!(observations[0].suspected_spoofing);
        assert!(!observations[1].suspected_spoofing);
        assert!(!observations[2].suspected_spoofing);
        assert_eq!(suspicious_provider_count(&observations), 2);
    }

    #[test]
    fn disagreeing_encrypted_answers_prove_nothing() {
        let mut observations = vec![
            observation("google", DnsProtocol::Udp, 1),
            observation("google", DnsProtocol::Doh, 2),
            observation("google", DnsProtocol::Dot, 3),
        ];
        mark_suspected_spoofing(&mut observations);
        assert_eq!(suspicious_provider_count(&observations), 0);
    }

    #[test]
    fn failed_plain_lookups_are_not_spoofing() {
        let mut observations = vec![
            observation("google", DnsProtocol::Udp, 1),
            observation("google", DnsProtocol::Doh, 2),
            observation("google", DnsProtocol::Dot, 2),
        ];
        observations[0].outcome = DnsOutcome::Error {
            message: "lookup timed out".into(),
        };
        mark_suspected_spoofing(&mut observations);
        assert!(!observations[0].suspected_spoofing);
    }
}
