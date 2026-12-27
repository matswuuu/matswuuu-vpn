use std::collections::BTreeSet;
use std::net::IpAddr;

use vpn_i18n::tr;

use super::super::CreateRequest;
use super::client::{required, Aws, Params};
use super::error::{AwsError, AwsResult};
use super::xml::Element;
use super::RULES_PER_CALL;
use crate::api::{parse_cidr, FirewallProtocol, FirewallRule};

/// A subnet servers can go into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placement {
    pub(super) subnet: String,
    pub(super) zone: String,
}

/// Where servers go: a VPC and its subnets to try in turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Network {
    pub(super) vpc: String,
    pub(super) placements: Vec<Placement>,
}

impl Aws {
    /// The configured subnet, or the default subnets of the region's default VPC (in the
    /// configured availability zone, if there is one), by zone.
    pub(super) async fn network(&self) -> AwsResult<Network> {
        let mut params = Params::default();
        if let Some(subnet) = &self.config.subnet {
            params.set("SubnetId.1", subnet);
            let found = self.call("DescribeSubnets", &params).await?;
            let Some(s) = found.items("subnetSet").next() else {
                return Err(AwsError::local(tr!(
                    "there is no subnet {subnet} in {}",
                    self.config.region
                )));
            };
            return Ok(Network {
                vpc: required(s, "vpcId")?.to_string(),
                placements: vec![placement(s)?],
            });
        }
        let mut vpcs = Params::default();
        vpcs.filter(1, "isDefault", "true");
        let found = self.call("DescribeVpcs", &vpcs).await?;
        let Some(vpc) = found.items("vpcSet").find_map(|v| v.text_at("vpcId")) else {
            return Err(AwsError::local(tr!(
                "{} has no default VPC: create one (aws ec2 create-default-vpc), or set a subnet",
                self.config.region
            )));
        };
        params
            .filter(1, "vpc-id", vpc)
            .filter(2, "default-for-az", "true");
        if let Some(zone) = &self.config.availability_zone {
            params.filter(3, "availability-zone", zone);
        }
        let found = self.call("DescribeSubnets", &params).await?;
        let mut placements = found
            .items("subnetSet")
            .map(placement)
            .collect::<AwsResult<Vec<_>>>()?;
        placements.sort_by(|a, b| a.zone.cmp(&b.zone));
        if placements.is_empty() {
            return Err(AwsError::local(tr!(
                "the default VPC has no default subnet to put servers in"
            )));
        }
        Ok(Network {
            vpc: vpc.to_string(),
            placements,
        })
    }

    /// A new security group in `vpc` for the server of `request`, with nothing let in yet.
    pub(super) async fn create_group(
        &self,
        request: &CreateRequest<'_>,
        vpc: &str,
    ) -> AwsResult<String> {
        let mut params = Params::default();
        params
            .set(
                "GroupName",
                format!("vpn-server-{}-{}", request.name, request.id),
            )
            .set("GroupDescription", format!("vpn-server: {}", request.name))
            .set("VpcId", vpc)
            .tags(1, "security-group", request.name, request.id);
        let created = self.call("CreateSecurityGroup", &params).await?;
        required(&created, "groupId").map(str::to_string)
    }

    /// The ingress rules of security group `group`: their ids and keys ([`Permission::key`]).
    async fn ingress(&self, group: &str) -> AwsResult<Vec<(String, String)>> {
        let mut rules = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut params = Params::default();
            params.filter(1, "group-id", group).set("MaxResults", 1000);
            if let Some(token) = &next {
                params.set("NextToken", token);
            }
            let page = self.call("DescribeSecurityGroupRules", &params).await?;
            for r in page.items("securityGroupRuleSet") {
                if r.text_at("isEgress") == Some("true") {
                    continue;
                }
                let port = |k: &str| r.text_at(k).and_then(|p| p.parse().ok()).unwrap_or(-1);
                let source = r
                    .text_at("cidrIpv4")
                    .or_else(|| r.text_at("cidrIpv6"))
                    .unwrap_or_default();
                let key = rule_key(
                    r.text_at("ipProtocol").unwrap_or_default(),
                    port("fromPort"),
                    port("toPort"),
                    source,
                );
                rules.push((required(r, "securityGroupRuleId")?.to_string(), key));
            }
            match page.text_at("nextToken") {
                Some(token) => next = Some(token.to_string()),
                None => return Ok(rules),
            }
        }
    }

    /// Make security group `group` let in exactly `rules` (and path MTU discovery): add what
    /// is missing first, then remove the rest, so nothing allowed is ever cut off in between.
    pub(super) async fn sync_group(&self, group: &str, rules: &[FirewallRule]) -> AwsResult<()> {
        let existing = self.ingress(group).await?;
        let have: BTreeSet<&str> = existing.iter().map(|(_, k)| k.as_str()).collect();
        let desired = permissions(rules);
        let want: BTreeSet<String> = desired.iter().map(Permission::key).collect();
        let mut adding = BTreeSet::new();
        let add: Vec<&Permission> = desired
            .iter()
            .filter(|p| {
                let key = p.key();
                !have.contains(key.as_str()) && adding.insert(key)
            })
            .collect();
        for chunk in add.chunks(RULES_PER_CALL) {
            let mut params = Params::default();
            params.set("GroupId", group);
            for (i, p) in chunk.iter().enumerate() {
                p.params(&mut params, i + 1);
            }
            self.call("AuthorizeSecurityGroupIngress", &params).await?;
        }
        let remove: Vec<&str> = existing
            .iter()
            .filter(|(_, key)| !want.contains(key))
            .map(|(id, _)| id.as_str())
            .collect();
        for chunk in remove.chunks(RULES_PER_CALL) {
            let mut params = Params::default();
            params.set("GroupId", group);
            for (i, id) in chunk.iter().enumerate() {
                params.set(format!("SecurityGroupRuleId.{}", i + 1), id);
            }
            self.call("RevokeSecurityGroupIngress", &params).await?;
        }
        Ok(())
    }
}

/// One ingress rule of a security group: a protocol, ports (ICMP: type and code) and one
/// source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Permission {
    pub(super) protocol: &'static str,
    pub(super) from: i32,
    pub(super) to: i32,
    /// A CIDR block with its host bits cleared, as EC2 keeps it.
    pub(super) source: String,
    pub(super) description: Option<String>,
}

impl Permission {
    /// What makes two rules the same rule (not their description or id).
    pub(super) fn key(&self) -> String {
        rule_key(self.protocol, self.from, self.to, &self.source)
    }

    /// The rule as `IpPermissions.<n>` of an authorize call.
    fn params(&self, params: &mut Params, n: usize) {
        let p = format!("IpPermissions.{n}");
        params
            .set(format!("{p}.IpProtocol"), self.protocol)
            .set(format!("{p}.FromPort"), self.from)
            .set(format!("{p}.ToPort"), self.to);
        let (range, field) = if self.source.contains(':') {
            (format!("{p}.Ipv6Ranges.1"), "CidrIpv6")
        } else {
            (format!("{p}.IpRanges.1"), "CidrIp")
        };
        params.set(format!("{range}.{field}"), &self.source);
        if let Some(d) = &self.description {
            params.set(format!("{range}.Description"), d);
        }
    }
}

fn placement(subnet: &Element) -> AwsResult<Placement> {
    Ok(Placement {
        subnet: required(subnet, "subnetId")?.to_string(),
        zone: subnet
            .text_at("availabilityZone")
            .unwrap_or_default()
            .to_string(),
    })
}

fn rule_key(protocol: &str, from: i32, to: i32, source: &str) -> String {
    // EC2 may name the protocols by number.
    let protocol = match protocol {
        "6" => "tcp",
        "17" => "udp",
        "1" => "icmp",
        other => other,
    };
    format!("{protocol}|{from}|{to}|{source}")
}

/// `addr/prefix` with the host bits cleared: `203.0.113.7/24` is `203.0.113.0/24`.
fn network(addr: IpAddr, prefix: u8) -> String {
    let addr = match addr {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::from((u32::from(a) & mask).to_be_bytes())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::from((u128::from(a) & mask).to_be_bytes())
        }
    };
    format!("{addr}/{prefix}")
}

/// What EC2 takes in a rule's description: letters, digits, spaces and `._-:/()#,@[]+=&;{}!$*`.
fn description(d: &str) -> String {
    d.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " ._-:/()#,@[]+=&;{}!$*".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `rules` as security group rules, one per source, plus ICMP "fragmentation needed" (path
/// MTU discovery breaks without it).
pub(super) fn permissions(rules: &[FirewallRule]) -> Vec<Permission> {
    let mut out = vec![Permission {
        protocol: "icmp",
        from: 3,
        to: 4,
        source: "0.0.0.0/0".into(),
        description: Some("Path MTU discovery".into()),
    }];
    for rule in rules {
        let (from, to) = rule.ports();
        let protocol = match rule.protocol {
            FirewallProtocol::Tcp => "tcp",
            FirewallProtocol::Udp => "udp",
        };
        let sources = if rule.sources.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            rule.sources
                .iter()
                .filter_map(|s| parse_cidr(s))
                .map(|(addr, prefix)| network(addr, prefix))
                .collect()
        };
        for source in sources {
            out.push(Permission {
                protocol,
                from: i32::from(from),
                to: i32::from(to),
                source,
                description: rule.description.as_deref().map(description),
            });
        }
    }
    out
}
