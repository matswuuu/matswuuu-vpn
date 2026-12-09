use std::collections::BTreeSet;

use hyper::Method;
use serde_json::{json, Value};
use vpn_i18n::tr;

use super::super::https::query;
use super::client::{id_of, str_field, Oracle};
use super::error::{OciError, OciResult};
use super::{CORE, NETWORK_NAME, RULES_PER_CALL, SUBNET_CIDR, TAG, VCN_CIDR};
use crate::api::{FirewallProtocol, FirewallRule};
impl Oracle {
    /// The subnet and VCN for servers: the configured subnet, or the shared network (set up
    /// on first use).
    pub(super) async fn network(&self) -> OciResult<(String, String)> {
        if let Some(subnet) = &self.config.subnet {
            let s = self.get(&format!("/subnets/{subnet}")).await?;
            return Ok((subnet.clone(), str_field(&s, "vcnId")?));
        }
        // One setup at a time, so two servers created at once share one network.
        static SETUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = SETUP.lock().await;
        let c = self.compartment().to_string();
        let tags = json!({ TAG: "network" });
        let vcn = self
            .find_or_create(
                &format!(
                    "/vcns?{}",
                    query(&[("compartmentId", &c), ("displayName", NETWORK_NAME)])
                ),
                "/vcns",
                json!({
                    "compartmentId": c, "displayName": NETWORK_NAME, "cidrBlocks": [VCN_CIDR],
                    "dnsLabel": "vpnserver", "freeformTags": tags,
                }),
            )
            .await?;
        let vcn_id = id_of(&vcn)?;
        let in_vcn = |extra: &[(&str, &str)]| {
            let mut pairs = vec![
                ("compartmentId", c.as_str()),
                ("vcnId", vcn_id.as_str()),
                ("displayName", NETWORK_NAME),
            ];
            pairs.extend_from_slice(extra);
            query(&pairs)
        };
        let gateway = self
            .find_or_create(
                &format!("/internetGateways?{}", in_vcn(&[])),
                "/internetGateways",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "isEnabled": true, "freeformTags": tags,
                }),
            )
            .await?;
        let gateway_id = id_of(&gateway)?;

        let route_table = str_field(&vcn, "defaultRouteTableId")?;
        let table = self.get(&format!("/routeTables/{route_table}")).await?;
        let mut routes = table["routeRules"].as_array().cloned().unwrap_or_default();
        if !routes
            .iter()
            .any(|r| r["destination"].as_str() == Some("0.0.0.0/0"))
        {
            routes.push(json!({
                "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
                "networkEntityId": gateway_id,
            }));
            self.put(
                &format!("/routeTables/{route_table}"),
                &json!({ "routeRules": routes }),
            )
            .await?;
        }

        let security_list = self
            .find_or_create(
                &format!("/securityLists?{}", in_vcn(&[])),
                "/securityLists",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "freeformTags": tags,
                    "egressSecurityRules": [{
                        "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
                        "protocol": "all", "isStateless": false,
                    }],
                    // Nothing comes in here; each server's NSG lets its own traffic in.
                    "ingressSecurityRules": [path_mtu_rule()],
                }),
            )
            .await?;
        let subnet = self
            .find_or_create(
                &format!("/subnets?{}", in_vcn(&[])),
                "/subnets",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "cidrBlock": SUBNET_CIDR, "dnsLabel": "servers",
                    "routeTableId": route_table,
                    "securityListIds": [id_of(&security_list)?],
                    "prohibitPublicIpOnVnic": false, "freeformTags": tags,
                }),
            )
            .await?;
        Ok((id_of(&subnet)?, vcn_id))
    }
}

impl Oracle {
    /// Every security rule of NSG `nsg`.
    async fn nsg_rules(&self, nsg: &str) -> OciResult<Vec<Value>> {
        let mut rules = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let mut q = vec![("limit", "1000")];
            if let Some(p) = &page {
                q.push(("page", p));
            }
            let path = format!(
                "{CORE}/networkSecurityGroups/{nsg}/securityRules?{}",
                query(&q)
            );
            let response = self
                .raw(Method::GET, &self.core_host(), &path, None)
                .await?;
            let items: Vec<Value> = serde_json::from_slice(&response.body)
                .map_err(|e| OciError::local(tr!("reading the NSG's rules: {e}")))?;
            rules.extend(items);
            match response.header("opc-next-page") {
                Some(next) => page = Some(next),
                None => return Ok(rules),
            }
        }
    }

    /// Make NSG `nsg` hold exactly `desired`: add what is missing first, then remove the rest,
    /// so nothing allowed is ever cut off in between.
    pub(super) async fn sync_nsg(&self, nsg: &str, desired: &[Value]) -> OciResult<()> {
        let existing = self.nsg_rules(nsg).await?;
        let have: BTreeSet<String> = existing.iter().map(rule_key).collect();
        let want: BTreeSet<String> = desired.iter().map(rule_key).collect();
        let add: Vec<&Value> = desired
            .iter()
            .filter(|r| !have.contains(&rule_key(r)))
            .collect();
        for chunk in add.chunks(RULES_PER_CALL) {
            self.post(
                &format!("/networkSecurityGroups/{nsg}/actions/addSecurityRules"),
                &json!({ "securityRules": chunk }),
            )
            .await?;
        }
        let remove: Vec<String> = existing
            .iter()
            .filter(|r| !want.contains(&rule_key(r)))
            .filter_map(|r| r["id"].as_str().map(str::to_string))
            .collect();
        for chunk in remove.chunks(RULES_PER_CALL) {
            self.post(
                &format!("/networkSecurityGroups/{nsg}/actions/removeSecurityRules"),
                &json!({ "securityRuleIds": chunk }),
            )
            .await?;
        }
        Ok(())
    }
}

/// ICMP "fragmentation needed": path MTU discovery breaks without it.
fn path_mtu_rule() -> Value {
    json!({
        "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "protocol": "1",
        "isStateless": false, "icmpOptions": { "type": 3, "code": 4 },
    })
}

/// `rules` as NSG security rules, plus path MTU discovery in and everything out.
pub(super) fn nsg_rules(rules: &[FirewallRule]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut pmtu = path_mtu_rule();
    pmtu["direction"] = json!("INGRESS");
    out.push(pmtu);
    out.push(json!({
        "direction": "EGRESS", "protocol": "all", "isStateless": false,
        "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
    }));
    for rule in rules {
        let (min, max) = rule.ports();
        let (protocol, options) = match rule.protocol {
            FirewallProtocol::Tcp => ("6", "tcpOptions"),
            FirewallProtocol::Udp => ("17", "udpOptions"),
        };
        let sources = if rule.sources.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            rule.sources
                .iter()
                .filter_map(|s| crate::api::parse_cidr(s))
                .map(|(addr, prefix)| format!("{addr}/{prefix}"))
                .collect()
        };
        for source in sources {
            let mut r = json!({
                "direction": "INGRESS", "protocol": protocol, "isStateless": false,
                "source": source, "sourceType": "CIDR_BLOCK",
            });
            r[options] = json!({ "destinationPortRange": { "min": min, "max": max } });
            if let Some(d) = &rule.description {
                r["description"] = json!(d);
            }
            out.push(r);
        }
    }
    out
}

/// What makes two security rules the same rule (not their description or id).
pub(super) fn rule_key(r: &Value) -> String {
    let s = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    let range = |o: &str| {
        let p = &r[o]["destinationPortRange"];
        format!("{}-{}", p["min"], p["max"])
    };
    format!(
        "{}|{}|{}{}|{}|{}|{}|{}",
        s("direction"),
        s("protocol"),
        s("source"),
        s("destination"),
        range("tcpOptions"),
        range("udpOptions"),
        r["icmpOptions"]["type"],
        r["icmpOptions"]["code"],
    )
}
