//! The app's own log: what it did (commands' steps and results, the VPN connection, what the
//! cores print) and what went wrong, kept in `app.log` under its data folder so the Settings
//! page can show it. Nothing is written before [`init`] (e.g. in tests or the VPN helper).

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::lock;

/// The log, until it grows past [`MAX_BYTES`]: then it becomes [`OLD_FILE`] and a new one starts.
const FILE: &str = "app.log";
const OLD_FILE: &str = "app.log.1";
const MAX_BYTES: u64 = 512 * 1024;
/// At most this much of the log is shown, its end.
const SHOW_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
        }
    }
}

struct Log {
    dir: PathBuf,
    file: Mutex<Option<File>>,
}

static LOG: OnceLock<Log> = OnceLock::new();

/// Start logging to `dir`, the app's data folder.
pub(crate) fn init(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let log = Log {
        dir: dir.to_path_buf(),
        file: Mutex::new(None),
    };
    if LOG.set(log).is_ok() {
        info(&format!(
            "matswuuu-vpn {} started ({} {})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    }
}

pub(crate) fn info(message: &str) {
    write(Level::Info, message);
}

pub(crate) fn warn(message: &str) {
    write(Level::Warn, message);
}

pub(crate) fn error(message: &str) {
    write(Level::Error, message);
}

pub(crate) fn write(level: Level, message: &str) {
    if cfg!(debug_assertions) {
        eprintln!("[{}] {message}", level.tag().trim_end());
    }
    let Some(log) = LOG.get() else { return };
    let entry = format_entry(now(), level, message);
    let mut file = lock(&log.file);
    // Rotate once the log is too big.
    let size = file.as_ref().and_then(|f| f.metadata().ok()).map_or_else(
        || std::fs::metadata(log.dir.join(FILE)).map_or(0, |m| m.len()),
        |m| m.len(),
    );
    if size >= MAX_BYTES {
        *file = None;
        let _ = std::fs::rename(log.dir.join(FILE), log.dir.join(OLD_FILE));
    }
    if file.is_none() {
        *file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log.dir.join(FILE))
            .ok();
    }
    if let Some(f) = file.as_mut() {
        if f.write_all(entry.as_bytes()).is_err() {
            *file = None;
        }
    }
}

/// The log as the Settings page shows it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLogs {
    /// Its last lines, oldest first.
    pub text: String,
    /// Where it is kept.
    pub path: String,
}

/// The end of the log, with the previous file's when the current one is short.
pub(crate) fn read() -> AppLogs {
    let Some(log) = LOG.get() else {
        return AppLogs {
            text: String::new(),
            path: String::new(),
        };
    };
    let _held = lock(&log.file);
    let current = tail(&log.dir.join(FILE), SHOW_BYTES);
    let rest = SHOW_BYTES.saturating_sub(current.len() as u64);
    let mut bytes = if rest > 0 {
        tail(&log.dir.join(OLD_FILE), rest)
    } else {
        Vec::new()
    };
    bytes.extend(current);
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    // Cut at a line start, when the start was cut off.
    if bytes.len() as u64 >= SHOW_BYTES {
        if let Some(i) = text.find('\n') {
            text.drain(..=i);
        }
    }
    AppLogs {
        text,
        path: log.dir.join(FILE).display().to_string(),
    }
}

/// Empty the log.
pub(crate) fn clear() -> Result<(), String> {
    let Some(log) = LOG.get() else { return Ok(()) };
    let mut file = lock(&log.file);
    *file = None;
    let _ = std::fs::remove_file(log.dir.join(OLD_FILE));
    File::create(log.dir.join(FILE))
        .map(drop)
        .map_err(|e| e.to_string())
}

/// The last `max` bytes of `path`; nothing if it can't be read.
fn tail(path: &Path, max: u64) -> Vec<u8> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    if len > max && f.seek(SeekFrom::Start(len - max)).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let _ = f.take(max).read_to_end(&mut out);
    out
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `2026-12-10 08:30:00Z INFO  message`, further lines of the message indented.
fn format_entry(secs: u64, level: Level, message: &str) -> String {
    let (y, m, d) = civil(secs / 86_400);
    let t = secs % 86_400;
    let mut out = format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z {} ",
        t / 3600,
        t / 60 % 60,
        t % 60,
        level.tag()
    );
    let mut lines = message.trim_end().lines();
    out.push_str(lines.next().unwrap_or_default());
    out.push('\n');
    for line in lines {
        out.push_str("    ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The date `days` after 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_entries() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_432), (2025, 12, 10));
        assert_eq!(civil(11_016), (2000, 2, 29));
        assert_eq!(
            format_entry(1_765_355_400 + 61, Level::Warn, "first\nsecond\n"),
            "2025-12-10 08:31:01Z WARN  first\n    second\n"
        );
    }

    #[test]
    fn tails_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.log");
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(tail(&path, 4), b"6789");
        assert_eq!(tail(&path, 40), b"0123456789");
        assert!(tail(&dir.path().join("none"), 4).is_empty());
    }
}
