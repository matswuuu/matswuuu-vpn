//! Syntax coloring for configs printed to a terminal: JSON, wg-quick-style `.conf` files
//! (AmneziaWG / WireGuard), share links and plain text. ANSI escapes are only added when
//! coloring is on; stripping them reproduces the input exactly.

use std::io::IsTerminal;

/// What a piece of printed output holds, for coloring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Ini,
    Link,
    Text,
}

impl Format {
    /// Guess `text`'s format from its first bytes.
    pub fn detect(text: &str) -> Self {
        let trimmed = text.trim_start();
        if trimmed.is_empty() {
            return Self::Text;
        }
        if trimmed.starts_with('{') {
            return Self::Json;
        }
        if trimmed.starts_with('[') {
            if first_line_ini_section(trimmed) {
                return Self::Ini;
            }
            if serde_json::from_str::<serde_json::Value>(text).is_ok() {
                return Self::Json; // a JSON array
            }
            if has_ini_assignments(trimmed) {
                return Self::Ini; // INI inside a section, or a section header with trailing notes
            }
            return Self::Json; // a JSON array, or an INI file without a first section header
        }
        if looks_like_link(trimmed) {
            return Self::Link;
        }
        // wg-quick / AmneziaWG `.conf` files don't need a leading section header to color.
        if has_ini_assignments(trimmed) {
            return Self::Ini;
        }
        Self::Text
    }
}

/// When to color output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    /// Color when stdout is a terminal and `NO_COLOR` isn't set.
    Auto,
    /// Color even when output isn't a terminal.
    Always,
    /// Never color.
    Never,
}

/// Whether to emit ANSI color for `choice`.
pub fn color_enabled(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
                return false;
            }
            if std::env::var("TERM").is_ok_and(|term| term == "dumb") {
                return false;
            }
            std::io::stdout().is_terminal()
        }
    }
}

// ANSI SGR codes for each token kind.
mod ansi {
    pub const KEY: &str = "36"; // cyan
    pub const STRING: &str = "32"; // green
    pub const NUMBER: &str = "33"; // yellow
    pub const LITERAL: &str = "35"; // magenta (true / false / null)
    pub const PUNCT: &str = "90"; // gray
    pub const COMMENT: &str = "90";
    pub const SECTION: &str = "1;36"; // bold cyan
    pub const RESET: &str = "\x1b[0m";
}

fn emit(out: &mut String, code: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str("\x1b[");
    out.push_str(code);
    out.push('m');
    out.push_str(text);
    out.push_str(ansi::RESET);
}

/// `text` with ANSI syntax coloring, when `color`; `text` unchanged otherwise.
pub fn colorize(text: &str, color: bool) -> String {
    colorize_as(text, Format::detect(text), color)
}

/// `colorize` `text`, which `format` says holds, when `color`.
pub fn colorize_as(text: &str, format: Format, color: bool) -> String {
    if !color || text.is_empty() {
        return text.to_string();
    }
    match format {
        Format::Json => highlight_json(text),
        Format::Ini => highlight_ini(text),
        Format::Link => highlight_link(text),
        Format::Text => text.to_string(),
    }
}

fn first_line_ini_section(trimmed: &str) -> bool {
    let first = trimmed
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end()
        .trim_start();
    let Some(inner) = first.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    let inner = inner.trim();
    !inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-'))
}

fn has_ini_assignments(trimmed: &str) -> bool {
    trimmed.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#')
            && !line.starts_with(';')
            && line
                .split_once('=')
                .is_some_and(|(key, _)| !key.trim().is_empty())
    })
}

fn looks_like_link(text: &str) -> bool {
    let Some(scheme_len) = scheme_len(text) else {
        return false;
    };
    text[scheme_len..].starts_with("://")
}

/// Length of `text`'s URL scheme (`naive+https`, `vless`, ...), if it has one.
fn scheme_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b':' {
            return Some(i);
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return None;
        }
        i += 1;
    }
    None
}

fn highlight_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        match b {
            b'"' => {
                let start = i;
                i = scan_string(text, i);
                let token = &text[start..i];
                // A string followed by `:` names a member; anything else is a value.
                let mut j = i;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let kind = if j < len && bytes[j] == b':' {
                    ansi::KEY
                } else {
                    ansi::STRING
                };
                emit(&mut out, kind, token);
            }
            b'{' | b'}' | b'[' | b']' | b':' | b',' => {
                emit(&mut out, ansi::PUNCT, &text[i..=i]);
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i = scan_number(text, i);
                emit(&mut out, ansi::NUMBER, &text[start..i]);
            }
            b't' if text[i..].starts_with("true") => {
                emit(&mut out, ansi::LITERAL, "true");
                i += 4;
            }
            b'f' if text[i..].starts_with("false") => {
                emit(&mut out, ansi::LITERAL, "false");
                i += 5;
            }
            b'n' if text[i..].starts_with("null") => {
                emit(&mut out, ansi::LITERAL, "null");
                i += 4;
            }
            _ => {
                if b.is_ascii_whitespace() {
                    out.push(char::from(b));
                    i += 1;
                } else {
                    let ch = text[i..].chars().next().unwrap_or_default();
                    out.push(ch);
                    i += ch.len_utf8().max(1);
                }
            }
        }
    }
    out
}

/// End (just past the closing `"`) of the JSON string starting at `start`.
fn scan_string(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    i
}

/// End of the JSON number starting at `start`.
fn scan_number(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() && matches!(bytes[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
        i += 1;
    }
    i
}

fn highlight_ini(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, eol) = match line.strip_suffix('\n') {
            Some(strip) => match strip.strip_suffix('\r') {
                Some(strip) => (strip, "\r\n"),
                None => (strip, "\n"),
            },
            None => (line, ""),
        };
        highlight_ini_line(&mut out, body);
        out.push_str(eol);
    }
    out
}

fn highlight_ini_line(out: &mut String, body: &str) {
    let trimmed = body.trim_start();
    let lead = body.len() - trimmed.len();

    if trimmed.is_empty() {
        out.push_str(body);
        return;
    }
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        out.push_str(&body[..lead]);
        emit(out, ansi::COMMENT, &body[lead..]);
        return;
    }
    let trail = body.len() - body.trim_end().len();
    let core = &body[lead..body.len() - trail];
    if core.starts_with('[') && core.ends_with(']') {
        out.push_str(&body[..lead]);
        emit(out, ansi::SECTION, core);
        out.push_str(&body[body.len() - trail..]);
        return;
    }
    if let Some((key, value)) = body.split_once('=') {
        emit(out, ansi::KEY, key);
        emit(out, ansi::PUNCT, "=");
        emit(out, ansi::STRING, value);
        return;
    }
    out.push_str(body);
}

fn highlight_link(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let scheme = scheme_len(text).unwrap_or(0);
    let scheme_text = &text[..scheme];
    let rest = &text[scheme + 3..]; // skip "://"

    emit(&mut out, ansi::KEY, scheme_text);
    emit(&mut out, ansi::PUNCT, "://");

    // vmess:// payloads are base64, not URLs with a host.
    if scheme_text.eq_ignore_ascii_case("vmess") {
        emit(&mut out, ansi::STRING, rest);
        return out;
    }

    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (before_query, query) = match before_fragment.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_fragment, None),
    };

    emit(&mut out, ansi::STRING, before_query);

    if let Some(query) = query {
        emit(&mut out, ansi::PUNCT, "?");
        let mut first = true;
        for pair in query.split('&') {
            if !first {
                emit(&mut out, ansi::PUNCT, "&");
            }
            first = false;
            match pair.split_once('=') {
                Some((key, value)) => {
                    emit(&mut out, ansi::KEY, key);
                    emit(&mut out, ansi::PUNCT, "=");
                    emit(&mut out, ansi::STRING, value);
                }
                None => emit(&mut out, ansi::KEY, pair),
            }
        }
    }
    if let Some(fragment) = fragment {
        emit(&mut out, ansi::PUNCT, "#");
        emit(&mut out, ansi::STRING, fragment);
    }
    out
}

#[cfg(test)]
mod tests;
