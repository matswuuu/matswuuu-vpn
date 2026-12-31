//! The cores ("protocols") this app connects with, at the versions `scripts/fetch-cores.sh`
//! (and, for AmneziaWG, the plugin's `amneziawg/go.mod`) pin. See [`vpn_server::cores`].

use vpn_server::cores::{Core, Source};

const XRAY: Core = Core {
    name: "Xray",
    repo: "XTLS/Xray-core",
    version: "v26.12.31",
    source: Source::Release,
};

/// iOS runs xray as a library, from libXray's releases. They follow Xray-core's but can lag
/// behind them: this is the newest one, which may be a version behind [`XRAY`].
#[cfg(any(target_os = "ios", test))]
const LIBXRAY: Core = Core {
    name: "Xray",
    repo: "XTLS/libXray",
    version: "v26.12.22",
    source: Source::Release,
};

const SING_BOX: Core = Core {
    name: "sing-box-extended",
    repo: "shtorm-7/sing-box-extended",
    version: "v1.14.10-extended-2.7.6",
    source: Source::Release,
};

/// amneziawg-go publishes tags, not releases.
const AMNEZIAWG: Core = Core {
    name: "AmneziaWG",
    repo: "amnezia-vpn/amneziawg-go",
    version: "v3.1.20261221",
    source: Source::Tag,
};

/// The cores in this build of the app.
pub fn app_cores() -> &'static [Core] {
    #[cfg(target_os = "ios")]
    {
        &[LIBXRAY]
    }
    #[cfg(not(target_os = "ios"))]
    {
        &[XRAY, SING_BOX, AMNEZIAWG]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The versions are the ones the build fetches.
    #[test]
    fn pinned_like_the_build() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let fetch = std::fs::read_to_string(format!("{root}/scripts/fetch-cores.sh")).unwrap();
        let bare = |c: Core| c.version.trim_start_matches('v');
        assert!(fetch.contains(&format!("\nXRAY_VERSION={}\n", bare(XRAY))));
        assert!(fetch.contains(&format!("\nLIBXRAY_VERSION={}\n", bare(LIBXRAY))));
        assert!(fetch.contains(&format!("\nSINGBOX_VERSION={}\n", bare(SING_BOX))));
        let go_mod = std::fs::read_to_string(format!(
            "{root}/crates/tauri-plugin-vpn-tunnel/amneziawg/go.mod"
        ))
        .unwrap();
        assert!(go_mod.contains(&format!(
            "github.com/amnezia-vpn/amneziawg-go/v3 {}\n",
            AMNEZIAWG.version
        )));
    }
}
