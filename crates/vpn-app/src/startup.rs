use serde::Serialize;
use vpn_api::{ConnectorType, TemplateKind};

use crate::cloud::ProviderKind;
use crate::templates;
use crate::tunnel::{TunnelStatus, TunnelSupport};
use crate::view::{self, AppView, SizeItem};
// ---- start --------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub name: &'static str,
    pub json: &'static str,
    /// Where an xray or sing-box server template stands (recommended VLESS + REALITY + XHTTP,
    /// alternative, legacy raw TCP); `None` for AmneziaWG.
    pub status: Option<TemplateKind>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorTemplate {
    pub name: &'static str,
    pub json: &'static str,
    pub kind: ConnectorType,
}

/// Example server and connector settings from `configs/`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Templates {
    pub xray: Vec<Template>,
    pub sing_box: Vec<Template>,
    pub amneziawg: Vec<Template>,
    pub connectors: Vec<ConnectorTemplate>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitData {
    pub templates: Templates,
    /// Placeholders server configs may use, one description each.
    pub placeholders: Vec<String>,
    /// With a saved login (`view.remote`), which the UI opens on start.
    pub view: AppView,
    pub load_error: Option<String>,
    /// This device's VPN connection.
    pub tunnel: TunnelStatus,
    pub tunnel_support: TunnelSupport,
    /// What the sizes of a new server are at each kind of cloud provider, for setting up a
    /// vpn-server there.
    pub cloud_sizes: CloudSizes,
}

/// The sizes of a new server at each kind of cloud provider, with its default machine types.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSizes {
    pub oracle: Vec<SizeItem>,
    pub aws: Vec<SizeItem>,
}

pub(crate) fn cloud_sizes() -> CloudSizes {
    let sizes = |kind: ProviderKind| view::size_items(&vpn_server::cloud::sizes(&kind.blank()));
    CloudSizes {
        oracle: sizes(ProviderKind::Oracle),
        aws: sizes(ProviderKind::Aws),
    }
}

pub(crate) fn templates() -> Templates {
    // Self-steal templates need the own site set up first (`xray self-steal install` in the
    // CLI), which the app doesn't do; installed as they are, they would only fail.
    let self_steal = |json: &str| {
        vpn_api::placeholders::SELF_STEAL_PLACEHOLDERS
            .iter()
            .any(|p| json.contains(p))
    };
    // Recommended first, legacy (raw TCP) last; by name within each.
    let list = |l: &'static [(&'static str, &'static str)],
                classify: Option<fn(&serde_json::Value) -> TemplateKind>| {
        let mut list: Vec<Template> = l
            .iter()
            .filter(|(_, json)| !self_steal(json))
            .map(|&(name, json)| Template {
                name,
                json,
                status: classify.and_then(|c| serde_json::from_str(json).ok().map(|v| c(&v))),
            })
            .collect();
        list.sort_by_key(|t| t.status);
        list
    };
    Templates {
        xray: list(templates::XRAY, Some(vpn_api::lint::classify_xray)),
        sing_box: list(templates::SINGBOX, Some(vpn_api::lint::classify_singbox)),
        amneziawg: list(templates::AMNEZIAWG, None),
        connectors: templates::CONNECTORS
            .iter()
            .filter_map(|&(name, json)| {
                Some(ConnectorTemplate {
                    name,
                    json,
                    kind: ConnectorType::from_file_name(name)?,
                })
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_have_kinds() {
        let t = templates();
        assert!(!t.xray.is_empty() && !t.sing_box.is_empty() && !t.amneziawg.is_empty());
        assert_eq!(t.connectors.len(), templates::CONNECTORS.len());
        assert!(t
            .connectors
            .iter()
            .filter(|c| c.kind == ConnectorType::Vless)
            .all(|c| !c.name.starts_with("vless-kcp-")));
        assert!(t.xray.iter().any(|x| x.name == "vless-reality-vision.json"));
        // The recommended setup comes first and the legacy raw-TCP ones last, marked.
        for list in [&t.xray, &t.sing_box] {
            assert_eq!(list[0].name, "vless-reality-xhttp.json");
            assert_eq!(list[0].status, Some(TemplateKind::Recommended));
            assert!(list.windows(2).all(|w| w[0].status <= w[1].status));
            let vision = list
                .iter()
                .find(|x| x.name == "vless-reality-vision.json")
                .unwrap();
            assert_eq!(vision.status, Some(TemplateKind::Legacy));
        }
        assert!(t.amneziawg.iter().all(|x| x.status.is_none()));
        // Self-steal ones need the CLI's site setup.
        assert!(templates::XRAY
            .iter()
            .any(|(n, _)| n.contains("self-steal")));
        assert!(t
            .xray
            .iter()
            .chain(&t.sing_box)
            .all(|x| !x.name.contains("self-steal")));
    }
}
