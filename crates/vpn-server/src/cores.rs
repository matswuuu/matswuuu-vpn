//! The VPN cores ("protocols"): the programs that carry the traffic, each from its own GitHub
//! project, at a version pinned by this project. The server installs [`SERVER_CORES`] on its
//! nodes (`vpn-core`'s `resources/*/install.sh`); the app ships its own (vpn-app's `cores`).
//! Both look up the newest release of each to tell whether a newer one is out.

use serde::{Deserialize, Serialize};

/// Where the newest version of a core is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The repository's latest (stable) GitHub release.
    Release,
    /// The newest `vX.Y.Z` git tag: for projects that publish no releases.
    Tag,
}

/// A core at the version this build uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Core {
    /// For people, like `Xray`.
    pub name: &'static str,
    /// Its GitHub repository, `owner/name`.
    pub repo: &'static str,
    /// The pinned version, as the repository tags it (`v26.11.9`).
    pub version: &'static str,
    pub source: Source,
}

impl Core {
    /// The GitHub API path that tells the newest version.
    pub fn latest_path(&self) -> String {
        match self.source {
            Source::Release => format!("/repos/{}/releases/latest", self.repo),
            Source::Tag => format!("/repos/{}/tags?per_page=100", self.repo),
        }
    }

    /// The newest version, out of the answer to [`Core::latest_path`].
    // korsai-ignore[stringly-error]: its callers (the server's and the app's update checks) only collect the message into the shown or logged "checking for new core versions" error; none tells failures apart
    pub fn parse_latest(&self, json: &[u8]) -> Result<String, String> {
        let bad = |e: &dyn std::fmt::Display| vpn_i18n::tr!("unexpected answer from GitHub: {e}");
        let tag = match self.source {
            Source::Release => {
                #[derive(Deserialize)]
                struct GhRelease {
                    tag_name: String,
                }
                serde_json::from_slice::<GhRelease>(json)
                    .map_err(|e| bad(&e))?
                    .tag_name
            }
            Source::Tag => {
                #[derive(Deserialize)]
                struct GhTag {
                    name: String,
                }
                let tags: Vec<GhTag> = serde_json::from_slice(json).map_err(|e| bad(&e))?;
                tags.into_iter()
                    .map(|t| t.name)
                    .filter(|t| stable_numbers(t).is_some())
                    .max_by_key(|t| stable_numbers(t))
                    .ok_or_else(|| bad(&"no version tags"))?
            }
        };
        if !crate::release::is_valid_tag(&tag) {
            return Err(bad(&tag));
        }
        Ok(tag)
    }

    /// What is known about this core, with `latest` the newest version found, if any.
    pub fn version(&self, latest: Option<&str>) -> CoreVersion {
        CoreVersion {
            name: self.name.into(),
            current: self.version.into(),
            latest: latest.map(str::to_string),
            available: latest.is_some_and(|l| is_newer(l, self.version)),
        }
    }
}

/// The numbers of a plain `vX.Y.Z` tag (no pre-release or other suffix).
fn stable_numbers(tag: &str) -> Option<Vec<u64>> {
    tag.strip_prefix('v')
        .unwrap_or(tag)
        .split('.')
        .map(|n| n.parse().ok())
        .collect()
}

/// Whether `latest`, the newest release, is another version than `current` and not an older
/// one. Tags like `v1.14.9-extended-2.7.5` are compared by their leading numbers, and differ
/// when only their suffix does.
pub fn is_newer(latest: &str, current: &str) -> bool {
    let bare = |v: &str| v.trim().trim_start_matches('v').to_string();
    bare(latest) != bare(current) && !crate::api::version_newer(current, latest)
}

/// A core's pinned version and the newest one out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreVersion {
    /// Like `Xray`.
    pub name: String,
    /// The version used, like `v26.11.9`.
    pub current: String,
    /// The newest version out, as of the last check that got an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    /// Whether `latest` is newer than `current`.
    #[serde(default)]
    pub available: bool,
}

/// What the server installs on its nodes. Keep in step with `vpn-core`'s install scripts
/// (a test checks).
pub const SERVER_CORES: [Core; 4] = [
    Core {
        name: "Xray",
        repo: "XTLS/Xray-core",
        version: "v26.12.31",
        source: Source::Release,
    },
    Core {
        name: "sing-box-extended",
        repo: "shtorm-7/sing-box-extended",
        version: "v1.14.10-extended-2.7.6",
        source: Source::Release,
    },
    Core {
        name: "amneziawg-tools",
        repo: "amnezia-vpn/amneziawg-tools",
        version: "v3.1.20260812",
        source: Source::Release,
    },
    Core {
        name: "NaiveProxy",
        repo: "klzgrad/forwardproxy",
        version: "v2.11.7-naive2",
        source: Source::Release,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer() {
        assert!(is_newer("v26.12.1", "v26.11.9"));
        assert!(is_newer("v1.14.9-extended-2.7.5", "v1.14.6-extended-2.7.4"));
        assert!(is_newer("v1.14.6-extended-2.7.5", "v1.14.6-extended-2.7.4"));
        assert!(is_newer("v2.11.7-naive3", "v2.11.7-naive2"));
        assert!(!is_newer("v26.11.9", "26.11.9"));
        assert!(!is_newer("v26.10.31", "v26.11.9"));
    }

    #[test]
    fn latest_from_github() {
        let release = SERVER_CORES[0];
        assert_eq!(
            release
                .parse_latest(br#"{"tag_name": "v26.12.1", "prerelease": false}"#)
                .unwrap(),
            "v26.12.1"
        );
        assert!(release.parse_latest(br#"{"tag_name": "v1 x"}"#).is_err());
        assert!(release.parse_latest(b"[]").is_err());

        let tags = Core {
            source: Source::Tag,
            ..release
        };
        let json = br#"[{"name": "v3.1.20260828"}, {"name": "v3.1.20261116"},
                        {"name": "v4.0.0-rc.1"}, {"name": "v0.2.13"}]"#;
        assert_eq!(tags.parse_latest(json).unwrap(), "v3.1.20261116");
        assert!(tags.parse_latest(br#"[{"name": "nightly"}]"#).is_err());
    }

    #[test]
    fn versions() {
        let core = SERVER_CORES[1];
        let v = core.version(Some("v1.14.11-extended-2.7.7"));
        assert_eq!(v.current, "v1.14.10-extended-2.7.6");
        assert!(v.available);
        assert!(!core.version(Some(core.version)).available);
        assert!(!core.version(None).available);
    }

    /// The install scripts install what [`SERVER_CORES`] says.
    #[test]
    fn install_scripts_match() {
        let resources = concat!(env!("CARGO_MANIFEST_DIR"), "/../vpn-core/resources");
        let script =
            |name: &str| std::fs::read_to_string(format!("{resources}/{name}/install.sh")).unwrap();
        let bare = |v: &'static str| v.trim_start_matches('v');
        let [xray, singbox, awg, naive] = SERVER_CORES;
        assert!(script("xray").contains(&format!("VERSION={}\n", xray.version)));
        assert!(script("sing-box").contains(&format!("VERSION={}\n", bare(singbox.version))));
        assert!(script("amneziawg").contains(&format!("TOOLS_VERSION={}\n", awg.version)));
        assert!(script("naiveproxy").contains(&format!("VERSION={}\n", naive.version)));
    }
}
