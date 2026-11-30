//! Reading and writing AmneziaWG config files (the wg-quick format `awg-quick` reads).
//!
//! Besides `Key = Value` entries a section keeps `# Key = Value` comments as metadata, which
//! is how a peer's user name and the server's client defaults are stored. Other comments are
//! dropped when the file is written back.

use std::fmt::Write;

use crate::error::BackendError;

/// One `[Interface]` or `[Peer]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Section {
    /// `# Key = Value` comments.
    pub meta: Vec<(String, String)>,
    pub entries: Vec<(String, String)>,
}

fn find<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

impl Section {
    /// Value of an entry; keys are case-insensitive, as in wg-quick.
    pub fn get(&self, key: &str) -> Option<&str> {
        find(&self.entries, key)
    }

    pub fn meta(&self, key: &str) -> Option<&str> {
        find(&self.meta, key)
    }

    pub fn push(&mut self, key: &str, value: impl Into<String>) {
        self.entries.push((key.to_string(), value.into()));
    }

    pub fn push_meta(&mut self, key: &str, value: impl Into<String>) {
        self.meta.push((key.to_string(), value.into()));
    }

    /// Comma-separated values of an entry such as `Address` or `AllowedIPs`.
    pub fn list(&self, key: &str) -> Vec<&str> {
        self.get(key)
            .map(|v| split_list(v).collect())
            .unwrap_or_default()
    }
}

/// The items of a comma-separated value, trimmed, without empty ones.
pub(crate) fn split_list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Conf {
    pub interface: Section,
    pub peers: Vec<Section>,
}

fn is_key(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric())
}

/// `Key = Value`, if `line` is one.
fn key_value(line: &str) -> Option<(String, String)> {
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    is_key(key).then(|| (key.to_string(), value.trim().to_string()))
}

pub(crate) fn parse(text: &str) -> Result<Conf, BackendError> {
    enum At {
        Start,
        Interface,
        Peer,
    }
    let err =
        |n: usize, msg: &str| BackendError::Config(format!("amneziawg config line {n}: {msg}"));
    let mut conf = Conf::default();
    let mut seen_interface = false;
    let mut at = At::Start;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let section = match at {
            At::Start => None,
            At::Interface => Some(&mut conf.interface),
            At::Peer => conf.peers.last_mut(),
        };
        if let Some(comment) = line.strip_prefix('#') {
            if let (Some(section), Some((k, v))) = (section, key_value(comment)) {
                section.meta.push((k, v));
            }
            continue;
        }
        if line.starts_with('[') {
            match line.to_ascii_lowercase().as_str() {
                "[interface]" if seen_interface => return Err(err(n, "second [Interface]")),
                "[interface]" => {
                    seen_interface = true;
                    at = At::Interface;
                }
                "[peer]" => {
                    conf.peers.push(Section::default());
                    at = At::Peer;
                }
                _ => return Err(err(n, &format!("unknown section {line}"))),
            }
            continue;
        }
        // wg-quick drops everything after a `#`.
        let line = line.split('#').next().unwrap_or_default();
        let (Some(section), Some(entry)) = (section, key_value(line)) else {
            return Err(err(n, "expected `Key = Value` inside a section"));
        };
        section.entries.push(entry);
    }
    if !seen_interface {
        return Err(BackendError::Config(
            "amneziawg config has no [Interface] section".into(),
        ));
    }
    Ok(conf)
}

fn render_section(out: &mut String, name: &str, section: &Section) {
    out.push_str(name);
    out.push('\n');
    for (k, v) in &section.meta {
        let _ = writeln!(out, "# {k} = {v}");
    }
    for (k, v) in &section.entries {
        let _ = writeln!(out, "{k} = {v}");
    }
}

/// The file text, starting with `header` comment lines.
pub(crate) fn render(conf: &Conf, header: &str) -> String {
    let mut out = String::new();
    for line in header.lines() {
        let _ = writeln!(out, "# {line}");
    }
    render_section(&mut out, "[Interface]", &conf.interface);
    for peer in &conf.peers {
        out.push('\n');
        render_section(&mut out, "[Peer]", peer);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "# header comment
[Interface]
# ClientDNS = 1.1.1.1
PrivateKey = abc=
Address = 10.8.0.1/24
listenport = 51820 # trailing comment
I1 = <b 0xc000><r 16>

[Peer]
# Name = alice
# some note
PublicKey = pub=
AllowedIPs = 10.8.0.2/32, fd00::2/128
";

    #[test]
    fn parses_and_renders() {
        let conf = parse(TEXT).unwrap();
        assert_eq!(conf.interface.get("ListenPort"), Some("51820"));
        assert_eq!(conf.interface.get("PrivateKey"), Some("abc="));
        assert_eq!(conf.interface.get("i1"), Some("<b 0xc000><r 16>"));
        assert_eq!(conf.interface.meta("ClientDNS"), Some("1.1.1.1"));
        assert_eq!(conf.peers.len(), 1);
        assert_eq!(conf.peers[0].meta("name"), Some("alice"));
        assert_eq!(
            conf.peers[0].list("AllowedIPs"),
            ["10.8.0.2/32", "fd00::2/128"]
        );

        let text = render(&conf, "managed");
        assert!(text.starts_with("# managed\n[Interface]\n# ClientDNS = 1.1.1.1\n"));
        assert!(text.contains("\n\n[Peer]\n# Name = alice\nPublicKey = pub=\n"));
        assert_eq!(parse(&text).unwrap(), conf);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "PrivateKey = x\n[Interface]",
            "[Interface]\n[Interface]",
            "[Interface]\n[Server]",
            "[Interface]\nnot an entry",
            "[Peer]\nPublicKey = x",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
