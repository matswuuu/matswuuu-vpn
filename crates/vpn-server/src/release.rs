//! The vpn-server builds published as GitHub releases of this project (see
//! `.github/workflows/release.yml`): where they are, and how a machine downloads and checks one.
//! Shared by the server, which updates itself, and its clients, which install it over SSH.

use serde::Deserialize;

/// The GitHub repository the releases come from.
pub const REPO: &str = "matswuuu/matswuuu-vpn";
/// Architectures `release.yml` builds vpn-server for, as `uname -m` names them.
pub const ARCHES: [&str; 2] = ["x86_64", "aarch64"];

/// The release archive for `tag` and `arch`, without `.tar.gz` (`release.yml`'s "Package"
/// step); the binary in it is `<name>/vpn-server`.
pub fn archive_name(tag: &str, arch: &str) -> String {
    format!("vpn-server-{tag}-{arch}-linux-musl")
}

/// Where a file of release `tag` is downloaded from.
pub fn download_url(tag: &str, file: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{file}")
}

/// A git tag that can go into a URL and a shell argument as is.
pub fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 100
        && !tag.starts_with(['-', '.'])
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// Downloads the archive (`$2`) and `SHA256SUMS.txt` (`$3`), checks the archive's sum, and
/// extracts `$4/vpn-server` from it to `$1`. Needs curl or wget, sha256sum and tar.
pub const DOWNLOAD_SCRIPT: &str = r#"set -e
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
get() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' -o "$1" "$2"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$1" "$2"
  else echo "neither curl nor wget is installed" >&2; exit 1; fi
}
get "$dir/archive.tar.gz" "$2" || { echo "downloading $2 failed" >&2; exit 1; }
get "$dir/SHA256SUMS.txt" "$3" || { echo "downloading $3 failed" >&2; exit 1; }
expected="$(awk -v f="$4.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$dir/SHA256SUMS.txt")"
[ -n "$expected" ] || { echo "$4.tar.gz is not in the release's SHA256SUMS.txt" >&2; exit 1; }
actual="$(sha256sum "$dir/archive.tar.gz" | cut -d' ' -f1)"
[ "$actual" = "$expected" ] || { echo "$4.tar.gz: SHA-256 mismatch" >&2; exit 1; }
mkdir -p "$(dirname "$1")"
tar -xzf "$dir/archive.tar.gz" -O "$4/vpn-server" > "$1""#;

/// A published release with at least one vpn-server build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub prerelease: bool,
    /// The [`ARCHES`] it has a build for.
    pub arches: Vec<&'static str>,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
}

/// The releases with a vpn-server build, in the order of the answer of the GitHub API's
/// `GET /repos/{REPO}/releases` (newest first). Drafts and odd tags are left out.
// korsai-ignore[stringly-error]: its callers (the server's update check, the app's release list) only show or log the message; none tells failures apart
pub fn parse_releases(json: &[u8]) -> Result<Vec<Release>, String> {
    let releases: Vec<GhRelease> = serde_json::from_slice(json)
        .map_err(|e| vpn_i18n::tr!("unexpected answer from GitHub: {e}"))?;
    Ok(releases
        .into_iter()
        .filter(|r| !r.draft && is_valid_tag(&r.tag_name))
        .filter_map(|r| {
            let arches: Vec<&'static str> = ARCHES
                .into_iter()
                .filter(|arch| {
                    let name = format!("{}.tar.gz", archive_name(&r.tag_name, arch));
                    r.assets.iter().any(|a| a.name == name)
                })
                .collect();
            (!arches.is_empty()).then_some(Release {
                tag: r.tag_name,
                prerelease: r.prerelease,
                arches,
            })
        })
        .collect())
}

/// The newest stable release with a build for `arch`, out of [`parse_releases`]' list.
pub fn newest_stable<'a>(releases: &'a [Release], arch: &str) -> Option<&'a Release> {
    releases
        .iter()
        .filter(|r| !r.prerelease && r.arches.contains(&arch))
        .max_by(|a, b| {
            if crate::api::version_newer(&a.tag, &b.tag) {
                std::cmp::Ordering::Greater
            } else if crate::api::version_newer(&b.tag, &a.tag) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        assert!(is_valid_tag("v0.1.0"));
        assert!(is_valid_tag("v1.0.0-rc.1"));
        assert!(!is_valid_tag(""));
        assert!(!is_valid_tag("-x"));
        assert!(!is_valid_tag("v1/../x"));
        assert!(!is_valid_tag("v1 x"));
        assert!(!is_valid_tag("v1;rm"));
    }

    #[test]
    fn urls() {
        assert_eq!(
            download_url(
                "v1.0.0",
                &format!("{}.tar.gz", archive_name("v1.0.0", "x86_64"))
            ),
            format!(
                "https://github.com/{REPO}/releases/download/v1.0.0/\
                 vpn-server-v1.0.0-x86_64-linux-musl.tar.gz"
            )
        );
    }

    #[test]
    fn releases_and_the_newest_stable_one() {
        let json = r#"[
          {"tag_name": "v9.0.0-rc.1", "prerelease": true,
            "assets": [{"name": "vpn-server-v9.0.0-rc.1-x86_64-linux-musl.tar.gz"}]},
          {"tag_name": "v8.0.0", "draft": true,
            "assets": [{"name": "vpn-server-v8.0.0-x86_64-linux-musl.tar.gz"}]},
          {"tag_name": "v0.10.0",
            "assets": [{"name": "vpn-server-v0.10.0-aarch64-linux-musl.tar.gz"}]},
          {"tag_name": "v0.9.0", "assets": [
            {"name": "vpn-server-v0.9.0-x86_64-linux-musl.tar.gz"},
            {"name": "vpn-server-v0.9.0-aarch64-linux-musl.tar.gz"}]},
          {"tag_name": "v7.0.0", "assets": [{"name": "SHA256SUMS.txt"}]}
        ]"#;
        let releases = parse_releases(json.as_bytes()).unwrap();
        let tags: Vec<&str> = releases.iter().map(|r| r.tag.as_str()).collect();
        assert_eq!(tags, ["v9.0.0-rc.1", "v0.10.0", "v0.9.0"]);
        assert_eq!(releases[2].arches, ["x86_64", "aarch64"]);
        assert_eq!(
            newest_stable(&releases, "aarch64").map(|r| r.tag.as_str()),
            Some("v0.10.0")
        );
        assert_eq!(
            newest_stable(&releases, "x86_64").map(|r| r.tag.as_str()),
            Some("v0.9.0")
        );
        assert_eq!(newest_stable(&releases, "riscv64"), None);
        assert!(parse_releases(b"{}").is_err());
    }
}
