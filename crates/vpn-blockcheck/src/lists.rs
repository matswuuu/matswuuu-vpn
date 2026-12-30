//! The block lists: subnets and domains blocked by Roskomnadzor (antifilter.network,
//! antifilter.download, plus a few blocked services they leave out) and the address ranges of
//! CDNs blocked or throttled in Russia (123jjck/cdn-ip-ranges). Downloaded as they are, kept
//! on disk, and looked up by longest prefix and by domain suffix.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

use crate::http;

const RKN_NETS_URL: &str = "https://antifilter.network/download/ipsum.lst";
const RKN_DOMAINS_URL: &str = "https://antifilter.download/list/domains.lst";
const CDN_URL: &str =
    "https://raw.githubusercontent.com/123jjck/cdn-ip-ranges/refs/heads/main/all/all.csv";
/// Blocked services the lists miss (Cheburcheck's `dist-domains.txt`).
const EXTRA_DOMAINS: &str = include_str!("extra-domains.txt");

/// The domain list is about 40 MB; the others are far smaller.
const DOWNLOAD_LIMIT: usize = 128 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

const RKN_NETS_FILE: &str = "rkn-nets.lst";
const RKN_DOMAINS_FILE: &str = "rkn-domains.lst";
const CDN_FILE: &str = "cdn.csv";

/// An address range of a CDN.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CdnRange {
    pub provider: String,
    pub cidr: IpNet,
    pub region: Option<String>,
}

/// The lists as downloaded.
pub(crate) struct RawLists {
    rkn_nets: Vec<u8>,
    rkn_domains: Vec<u8>,
    cdn: Vec<u8>,
    /// When they were downloaded.
    updated: SystemTime,
}

impl RawLists {
    pub(crate) async fn download() -> Result<Self, String> {
        let (rkn_nets, rkn_domains, cdn) = tokio::try_join!(
            http::get(RKN_NETS_URL, DOWNLOAD_LIMIT, DOWNLOAD_TIMEOUT),
            http::get(RKN_DOMAINS_URL, DOWNLOAD_LIMIT, DOWNLOAD_TIMEOUT),
            http::get(CDN_URL, DOWNLOAD_LIMIT, DOWNLOAD_TIMEOUT),
        )?;
        Ok(Self {
            rkn_nets,
            rkn_domains,
            cdn,
            updated: SystemTime::now(),
        })
    }

    /// The lists kept in `dir`, as old as the oldest of them; `None` without all three.
    pub(crate) fn load(dir: &Path) -> Result<Option<Self>, String> {
        let read = |name: &str| -> Result<Option<(Vec<u8>, SystemTime)>, String> {
            let path = dir.join(name);
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let modified = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .map_err(|e| tr!("{}: {e}", path.display()))?;
                    Ok(Some((bytes, modified)))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(tr!("{}: {e}", path.display())),
            }
        };
        let (Some(nets), Some(domains), Some(cdn)) = (
            read(RKN_NETS_FILE)?,
            read(RKN_DOMAINS_FILE)?,
            read(CDN_FILE)?,
        ) else {
            return Ok(None);
        };
        Ok(Some(Self {
            updated: nets.1.min(domains.1).min(cdn.1),
            rkn_nets: nets.0,
            rkn_domains: domains.0,
            cdn: cdn.0,
        }))
    }

    /// Keep the lists in `dir`, each replaced whole.
    pub(crate) fn store(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| tr!("{}: {e}", dir.display()))?;
        for (name, bytes) in [
            (RKN_NETS_FILE, &self.rkn_nets),
            (RKN_DOMAINS_FILE, &self.rkn_domains),
            (CDN_FILE, &self.cdn),
        ] {
            let path = dir.join(name);
            let partial = dir.join(format!("{name}.partial"));
            std::fs::write(&partial, bytes)
                .and_then(|()| std::fs::rename(&partial, &path))
                .map_err(|e| tr!("{}: {e}", path.display()))?;
        }
        Ok(())
    }
}

/// The lists, ready for lookups.
pub(crate) struct Lists {
    rkn_nets: PrefixMap<()>,
    rkn_domains: DomainSet,
    cdn: PrefixMap<CdnRange>,
    pub(crate) updated: SystemTime,
}

impl Lists {
    /// Parse the lists. Lines that are not a subnet (or a CDN range) are skipped; a list left
    /// empty is an error (a download that got an error page, say).
    pub(crate) fn parse(raw: &RawLists) -> Result<Self, String> {
        let mut rkn_nets = PrefixMap::default();
        for net in lines(&raw.rkn_nets).filter_map(|l| l.parse::<IpNet>().ok()) {
            rkn_nets.insert(net, ());
        }
        if rkn_nets.is_empty() {
            return Err(tr!("the list of blocked subnets is empty"));
        }
        let rkn_domains = DomainSet::new(lines(&raw.rkn_domains).chain(EXTRA_DOMAINS.lines()));
        if rkn_domains.len() <= EXTRA_DOMAINS.lines().count() {
            return Err(tr!("the list of blocked domains is empty"));
        }
        let cdn = parse_cdn(&raw.cdn)?;
        Ok(Self {
            rkn_nets,
            rkn_domains,
            cdn,
            updated: raw.updated,
        })
    }

    /// The blocked subnet `ip` is in.
    pub(crate) fn rkn_net(&self, ip: IpAddr) -> Option<IpNet> {
        self.rkn_nets.longest_match(ip).map(|(net, ())| net)
    }

    /// The blocked domain `domain` is, or is a subdomain of.
    pub(crate) fn rkn_domain(&self, domain: &str) -> Option<&str> {
        self.rkn_domains.matching(domain)
    }

    /// The CDN range `ip` is in.
    pub(crate) fn cdn(&self, ip: IpAddr) -> Option<&CdnRange> {
        self.cdn.longest_match(ip).map(|(_, range)| range)
    }
}

/// The non-empty lines of `bytes`, trimmed.
fn lines(bytes: &[u8]) -> impl Iterator<Item = &str> {
    bytes
        .split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok())
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// `provider,cidr,region` with a header naming the columns.
fn parse_cdn(bytes: &[u8]) -> Result<PrefixMap<CdnRange>, String> {
    let mut rows = lines(bytes).map(|l| l.split(',').map(str::trim).collect::<Vec<_>>());
    let header = rows
        .next()
        .ok_or_else(|| tr!("the list of CDN ranges is empty"))?;
    let column = |name: &str| {
        header
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
            .ok_or_else(|| tr!("the list of CDN ranges has no {name} column"))
    };
    let (provider, cidr, region) = (column("provider")?, column("cidr")?, column("region")?);
    let mut map = PrefixMap::default();
    for row in rows {
        let (Some(name), Some(Ok(net))) =
            (row.get(provider), row.get(cidr).map(|c| c.parse::<IpNet>()))
        else {
            continue;
        };
        let region = row
            .get(region)
            .filter(|r| !r.is_empty())
            .map(|r| (*r).to_string());
        map.insert(
            net,
            CdnRange {
                provider: (*name).to_string(),
                cidr: net.trunc(),
                region,
            },
        );
    }
    if map.is_empty() {
        return Err(tr!("the list of CDN ranges is empty"));
    }
    Ok(map)
}

/// Subnets with a value each, found by the longest prefix holding an address: a map per
/// prefix length, the longest first.
pub(crate) struct PrefixMap<T> {
    v4: BTreeMap<Reverse<u8>, HashMap<u32, T>>,
    v6: BTreeMap<Reverse<u8>, HashMap<u128, T>>,
}

impl<T> Default for PrefixMap<T> {
    fn default() -> Self {
        Self {
            v4: BTreeMap::new(),
            v6: BTreeMap::new(),
        }
    }
}

impl<T> PrefixMap<T> {
    /// Add `net`; a subnet added again keeps its last value.
    pub(crate) fn insert(&mut self, net: IpNet, value: T) {
        match net {
            IpNet::V4(net) => {
                let len = net.prefix_len();
                self.v4
                    .entry(Reverse(len))
                    .or_default()
                    .insert(mask_v4(u32::from(net.addr()), len), value);
            }
            IpNet::V6(net) => {
                let len = net.prefix_len();
                self.v6
                    .entry(Reverse(len))
                    .or_default()
                    .insert(mask_v6(u128::from(net.addr()), len), value);
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.v4.values().all(HashMap::is_empty) && self.v6.values().all(HashMap::is_empty)
    }

    /// The narrowest subnet holding `ip`, and its value.
    pub(crate) fn longest_match(&self, ip: IpAddr) -> Option<(IpNet, &T)> {
        match ip {
            IpAddr::V4(ip) => self.v4.iter().find_map(|(Reverse(len), map)| {
                let key = mask_v4(u32::from(ip), *len);
                let value = map.get(&key)?;
                let net = Ipv4Net::new(key.into(), *len).ok()?;
                Some((IpNet::V4(net), value))
            }),
            IpAddr::V6(ip) => self.v6.iter().find_map(|(Reverse(len), map)| {
                let key = mask_v6(u128::from(ip), *len);
                let value = map.get(&key)?;
                let net = Ipv6Net::new(key.into(), *len).ok()?;
                Some((IpNet::V6(net), value))
            }),
        }
    }
}

/// `addr` with all but its first `len` bits cleared.
fn mask_v4(addr: u32, len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(len))
        .map_or(0, |mask| addr & mask)
}

fn mask_v6(addr: u128, len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(len))
        .map_or(0, |mask| addr & mask)
}

/// Domains, sorted, in one buffer; found by the domain itself or a parent of it.
pub(crate) struct DomainSet {
    text: String,
    /// Where each domain is in `text`, in the domains' order.
    spans: Vec<Span>,
}

/// A domain's place in [`DomainSet::text`]: only [`DomainSet::new`] makes them, as it appends
/// the domain.
#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
}

/// The domain at `span` of `text`.
fn domain_at(text: &str, span: Span) -> &str {
    // korsai-ignore[panic-reachable-from-pub]: spans are only made as their domain is appended to `text`, which never shrinks
    &text[span.start..span.end]
}

impl DomainSet {
    /// The domains of `lines`, in lower case, without quotes and trailing dots.
    pub(crate) fn new<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let mut text = String::new();
        let mut spans = Vec::new();
        for line in lines {
            let domain = line.trim_matches(|c: char| c == '"' || c.is_whitespace());
            let domain = domain.trim_end_matches('.');
            if domain.is_empty() {
                continue;
            }
            let start = text.len();
            text.extend(domain.chars().map(|c| c.to_ascii_lowercase()));
            spans.push(Span {
                start,
                end: text.len(),
            });
        }
        spans.sort_unstable_by(|a, b| domain_at(&text, *a).cmp(domain_at(&text, *b)));
        spans.dedup_by(|a, b| domain_at(&text, *a) == domain_at(&text, *b));
        Self { text, spans }
    }

    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    /// `domain` or its nearest parent in the set (`www.example.com` matches `example.com`,
    /// `notexample.com` doesn't).
    pub(crate) fn matching(&self, domain: &str) -> Option<&str> {
        let mut suffix = domain;
        loop {
            let at = self
                .spans
                .partition_point(|span| domain_at(&self.text, *span) < suffix);
            if let Some(found) = self
                .spans
                .get(at)
                .map(|span| domain_at(&self.text, *span))
                .filter(|found| *found == suffix)
            {
                return Some(found);
            }
            suffix = suffix.split_once('.')?.1;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn raw(nets: &str, domains: &str, cdn: &str) -> RawLists {
        RawLists {
            rkn_nets: nets.as_bytes().to_vec(),
            rkn_domains: domains.as_bytes().to_vec(),
            cdn: cdn.as_bytes().to_vec(),
            updated: SystemTime::UNIX_EPOCH,
        }
    }

    pub(crate) fn sample() -> Lists {
        Lists::parse(&raw(
            "203.0.113.0/24\n198.51.0.0/16\n2001:db8::/32\nnot a subnet\n",
            "\"blocked.example\nOther.Example.\n",
            "provider,cidr,region\ncdn,192.0.2.0/24,\ncdn,192.0.2.128/25,eu\nbad,line\n",
        ))
        .unwrap()
    }

    #[test]
    fn finds_the_narrowest_subnet() {
        let lists = sample();
        assert_eq!(
            lists.rkn_net("203.0.113.7".parse().unwrap()),
            Some("203.0.113.0/24".parse().unwrap())
        );
        assert_eq!(
            lists.rkn_net("2001:db8::1".parse().unwrap()),
            Some("2001:db8::/32".parse().unwrap())
        );
        assert_eq!(lists.rkn_net("203.0.114.1".parse().unwrap()), None);
        let range = lists.cdn("192.0.2.200".parse().unwrap()).unwrap();
        assert_eq!(range.region.as_deref(), Some("eu"));
        assert_eq!(range.cidr, "192.0.2.128/25".parse::<IpNet>().unwrap());
        let range = lists.cdn("192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(range.region, None);
    }

    #[test]
    fn whole_address_space_and_single_addresses_match() {
        let mut map = PrefixMap::default();
        map.insert("0.0.0.0/0".parse().unwrap(), 0);
        map.insert("192.0.2.1/32".parse().unwrap(), 32);
        map.insert("::/0".parse().unwrap(), 0);
        let found = |ip: &str| map.longest_match(ip.parse().unwrap()).map(|(_, v)| *v);
        assert_eq!(found("192.0.2.1"), Some(32));
        assert_eq!(found("192.0.2.2"), Some(0));
        assert_eq!(found("2001:db8::1"), Some(0));
    }

    #[test]
    fn domains_match_on_label_boundaries_in_any_case() {
        let lists = sample();
        assert_eq!(lists.rkn_domain("blocked.example"), Some("blocked.example"));
        assert_eq!(
            lists.rkn_domain("www.blocked.example"),
            Some("blocked.example")
        );
        assert_eq!(lists.rkn_domain("other.example"), Some("other.example"));
        assert_eq!(lists.rkn_domain("notblocked.example"), None);
        assert_eq!(lists.rkn_domain("example"), None);
        // The extra list.
        assert_eq!(lists.rkn_domain("www.youtube.com"), Some("youtube.com"));
    }

    #[test]
    fn empty_lists_are_refused() {
        let cdn = "provider,cidr,region\ncdn,192.0.2.0/24,\n";
        assert!(Lists::parse(&raw("<html>", "a.example\n", cdn)).is_err());
        assert!(Lists::parse(&raw("192.0.2.0/24\n", "", cdn)).is_err());
        assert!(Lists::parse(&raw("192.0.2.0/24\n", "a.example\n", "provider,cidr\n")).is_err());
    }

    #[test]
    fn kept_lists_load_as_stored() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("lists");
        assert!(RawLists::load(&dir).unwrap().is_none());
        let lists = raw("192.0.2.0/24\n", "a.example\n", "provider,cidr,region\n");
        lists.store(&dir).unwrap();
        let loaded = RawLists::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.rkn_nets, lists.rkn_nets);
        assert_eq!(loaded.rkn_domains, lists.rkn_domains);
        assert_eq!(loaded.cdn, lists.cdn);
    }
}
