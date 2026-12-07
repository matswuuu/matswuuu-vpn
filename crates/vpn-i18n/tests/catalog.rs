//! Every `tr!`/`text!` template in the workspace has a Russian translation with the same
//! placeholders, and the catalog keeps no translation of a template that is gone.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if !matches!(
                name.as_ref(),
                "target" | "node_modules" | "gen" | "build" | "dist"
            ) {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Decodes the string literal at the start of `src`; `None` if there is none.
fn literal(src: &str) -> Option<String> {
    let src = src.trim_start();
    if let Some(raw) = src.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let body = raw[hashes..].strip_prefix('"')?;
        let end = body.find(&format!("\"{}", "#".repeat(hashes)))?;
        return Some(body[..end].to_string());
    }
    let mut chars = src.strip_prefix('"')?.chars().peekable();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '0' => out.push('\0'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '\n' => {
                    while chars.peek().is_some_and(|c| c.is_whitespace()) {
                        chars.next();
                    }
                }
                'u' => {
                    let hex: String = chars.by_ref().skip(1).take_while(|c| *c != '}').collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                c => {
                    out.push('\\');
                    out.push(c);
                }
            },
            c => out.push(c),
        }
    }
}

fn templates() -> BTreeMap<String, String> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/");
    let mut files = Vec::new();
    for e in std::fs::read_dir(crates).expect("crates/").flatten() {
        let name = e.file_name();
        if !name.to_string_lossy().starts_with("vpn-i18n") {
            rust_files(&e.path(), &mut files);
        }
    }
    let mut found = BTreeMap::new();
    for file in files {
        let src = std::fs::read_to_string(&file).expect("readable");
        for mac in ["tr!(", "text!("] {
            let mut rest = src.as_str();
            while let Some(i) = rest.find(mac) {
                let before = rest[..i].chars().next_back();
                rest = &rest[i + mac.len()..];
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                if let Some(t) = literal(rest) {
                    found.entry(t).or_insert_with(|| file.display().to_string());
                }
            }
        }
    }
    found
}

fn ids(t: &str) -> BTreeSet<String> {
    vpn_i18n::identities(t).into_iter().collect()
}

#[test]
fn russian_is_complete() {
    let used = templates();
    let ru: BTreeMap<_, _> = vpn_i18n::russian_entries().collect();
    let mut problems = Vec::new();
    for (t, file) in &used {
        match ru.get(t.as_str()) {
            None => problems.push(format!("missing ({file}): {t:?}")),
            Some(tr) if ids(t) != ids(tr) => {
                problems.push(format!("placeholders differ ({file}): {t:?} → {tr:?}"));
            }
            Some(_) => {}
        }
    }
    for t in ru.keys() {
        if !used.contains_key(*t) {
            problems.push(format!("unused: {t:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems.join("\n")
    );
}
