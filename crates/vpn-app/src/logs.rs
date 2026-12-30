//! The app's own log: what it did (commands' steps and results, the VPN connection, what the
//! cores print) and what went wrong, kept under its data folder so the Settings page can show it.
//! Nothing is written before [`init`] (e.g. in tests or the VPN helper).
//!
//! Each run writes to its own file, `logs/YYYY-MM-DD-N.log`, `N` counting that day's files from 1.
//! A new file (the next `N`) also starts when the day changes or the file grows past
//! [`MAX_BYTES`]. Files from more than [`KEEP_DAYS`] days ago are removed. Panics are logged too.
//!
//! Entries are written by a background thread (`log`), so logging never waits for the disk on
//! the caller's thread (often an async command); each entry keeps the time it was logged at.
//! [`flush`] waits for what is queued, before the app exits. Panics are written right away, by
//! the panicking thread. Should the thread fail to start (or die), entries only go to stderr.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, OnceLock, TryLockError};
use std::time::Duration;

use serde::Serialize;

use crate::lock;
use vpn_server::util::now;

/// The folder, under the data folder, the logs are kept in.
const DIR: &str = "logs";
/// The single log files earlier versions kept, removed now.
const LEGACY_FILES: [&str; 2] = ["app.log", "app.log.1"];
const MAX_BYTES: u64 = 512 * 1024;
/// Logs are kept for this many days, today included.
const KEEP_DAYS: u64 = 7;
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

/// The file being written.
struct Current {
    file: File,
    path: PathBuf,
    /// Days since 1970-01-01 it was started on.
    day: u64,
}

struct Log {
    dir: PathBuf,
    current: Mutex<Option<Current>>,
    /// To the writer thread; `None` if it could not be started.
    writer: Option<Sender<Job>>,
}

/// What the writer thread is asked to do.
enum Job {
    /// Write an entry logged at `secs` (Unix time).
    Entry {
        secs: u64,
        level: Level,
        message: String,
    },
    /// Answer once the entries sent before are written.
    Flush(Sender<()>),
}

static LOG: OnceLock<Log> = OnceLock::new();

/// How long [`flush`] waits for the queued entries to be written.
const FLUSH_WAIT: Duration = Duration::from_secs(2);

/// Start logging to `dir`, the app's data folder.
pub(crate) fn init(dir: &Path) {
    for legacy in LEGACY_FILES {
        // korsai-ignore[silent-error]: removing files of earlier versions that are usually long gone; one left behind only takes up space
        let _ = std::fs::remove_file(dir.join(legacy));
    }
    let data = dir.display().to_string();
    let dir = dir.join(DIR);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        // Not logged: there is nowhere to log it to.
        eprintln!("could not create the log folder {}: {e}", dir.display());
    }
    let (writer, jobs) = mpsc::channel();
    let started = std::thread::Builder::new()
        .name("log".into())
        .spawn(move || write_entries(jobs));
    let thread_failed = started.as_ref().err().map(ToString::to_string);
    let log = Log {
        dir,
        current: Mutex::new(None),
        writer: started.is_ok().then_some(writer),
    };
    if LOG.set(log).is_ok() {
        log_panics();
        if let Some(e) = thread_failed {
            // Written here, while the app starts, where waiting for the disk is fine.
            let message = format!("could not start the log thread, nothing more is logged: {e}");
            eprintln!("{message}");
            if let Some(log) = LOG.get() {
                append(log, &mut lock(&log.current), now(), Level::Error, &message);
            }
            return;
        }
        info(&format!(
            "matswuuu-vpn {} started ({}, pid {}), data in {data}",
            env!("CARGO_PKG_VERSION"),
            system(),
            std::process::id(),
        ));
    }
}

/// `linux x86_64, Arch Linux`: the OS, the CPU, and on Linux the distribution.
fn system() -> String {
    let mut out = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    if let Some(name) = distribution() {
        out.push_str(", ");
        out.push_str(&name);
    }
    out
}

/// The Linux distribution, as `/etc/os-release` names it.
fn distribution() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    pretty_name(&text)
}

/// `PRETTY_NAME` of an `os-release` file, unquoted.
fn pretty_name(os_release: &str) -> Option<String> {
    let value = os_release
        .lines()
        .find_map(|l| l.trim().strip_prefix("PRETTY_NAME="))?;
    let value = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// Write each panic to the log (message, place, backtrace), then let the default hook print it.
fn log_panics() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(log) = LOG.get() {
            // Not `lock`: the panic may have happened while this thread was writing the log.
            let current = match log.current.try_lock() {
                Ok(guard) => Some(guard),
                Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            };
            if let Some(mut current) = current {
                append(log, &mut current, now(), Level::Error, &crash_message(info));
            }
        }
        default(info);
    }));
}

/// `panicked at src/x.rs:1:2 (thread main): message`, then the backtrace.
fn crash_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("(no message)");
    let place = info.location().map_or_else(String::new, |l| {
        format!(" at {}:{}:{}", l.file(), l.line(), l.column())
    });
    let thread = std::thread::current();
    let thread = thread.name().unwrap_or("unnamed");
    let backtrace = std::backtrace::Backtrace::force_capture();
    format!("panicked{place} (thread {thread}): {message}\n{backtrace}")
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
    let job = Job::Entry {
        secs: now(),
        level,
        message: message.to_owned(),
    };
    let sent = log.writer.as_ref().is_some_and(|w| w.send(job).is_ok());
    // No writer thread (it didn't start, or panicked): stderr is all that is left.
    if !sent && !cfg!(debug_assertions) {
        eprintln!("[{}] {message}", level.tag().trim_end());
    }
}

/// The writer thread: writes the entries as they come, until the app exits.
fn write_entries(jobs: Receiver<Job>) {
    for job in jobs {
        // Set: entries are only sent through `LOG`.
        let Some(log) = LOG.get() else { continue };
        match job {
            Job::Entry {
                secs,
                level,
                message,
            } => append(log, &mut lock(&log.current), secs, level, &message),
            Job::Flush(done) => {
                // Fails only when `flush` stopped waiting already.
                let _ = done.send(());
            }
        }
    }
}

/// Wait (a little, at most [`FLUSH_WAIT`]) until the entries logged so far are written: before
/// the app exits, as the writer thread stops with it.
pub(crate) fn flush() {
    let Some(writer) = LOG.get().and_then(|log| log.writer.as_ref()) else {
        return;
    };
    let (done, written) = mpsc::channel();
    if writer.send(Job::Flush(done)).is_err() {
        return;
    }
    if written.recv_timeout(FLUSH_WAIT).is_err() {
        eprintln!("the log was not written in time, its last entries may be missing");
    }
}

/// Write an entry logged at `secs` to `current`, the held [`Log::current`].
fn append(log: &Log, current: &mut Option<Current>, secs: u64, level: Level, message: &str) {
    let today = secs / 86_400;
    let entry = format_entry(secs, level, message);
    // A new file on a new day, or once this one is too big.
    let stale = current
        .as_ref()
        .is_none_or(|c| c.day != today || c.file.metadata().map_or(0, |m| m.len()) >= MAX_BYTES);
    if stale {
        *current = start(&log.dir, today);
    }
    if let Some(c) = current.as_mut() {
        if c.file.write_all(entry.as_bytes()).is_err() {
            *current = None;
        }
    }
}

/// Start the next file of `day`, removing the ones too old to keep.
fn start(dir: &Path, day: u64) -> Option<Current> {
    let today = date(day);
    let cutoff = date(day.saturating_sub(KEEP_DAYS - 1));
    let mut last = 0;
    for (path, file_date, n) in files(dir) {
        if file_date < cutoff {
            // korsai-ignore[silent-error]: dropping an expired log file is cleanup; one that stays is tried again when the next file starts
            let _ = std::fs::remove_file(path);
        } else if file_date == today {
            last = last.max(n);
        }
    }
    // `create_new`, so another instance's file isn't written into: try the next number then.
    (last + 1..last + 100).find_map(|n| {
        let path = dir.join(format!("{today}-{n}.log"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .ok()?;
        Some(Current { file, path, day })
    })
}

/// The log files in `dir` with their date and number, oldest first.
fn files(dir: &Path) -> Vec<(PathBuf, String, u32)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<_> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (date, n) = parse_name(&name)?;
            Some((entry.path(), date.to_owned(), n))
        })
        .collect();
    out.sort_by(|a, b| (&a.1, a.2).cmp(&(&b.1, b.2)));
    out
}

/// `2026-12-11-3.log` → `("2026-12-11", 3)`.
fn parse_name(name: &str) -> Option<(&str, u32)> {
    let (date, n) = name.strip_suffix(".log")?.rsplit_once('-')?;
    let valid_date = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    if !valid_date || n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((date, n.parse().ok()?))
}

/// `YYYY-MM-DD` of `day` days after 1970-01-01; sorts like the dates do.
fn date(day: u64) -> String {
    let (y, m, d) = civil(day);
    format!("{y:04}-{m:02}-{d:02}")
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

/// The end of the log: the newest files' last lines, up to [`SHOW_BYTES`].
pub(crate) fn read() -> AppLogs {
    let Some(log) = LOG.get() else {
        return AppLogs {
            text: String::new(),
            path: String::new(),
        };
    };
    let current = lock(&log.current);
    let mut bytes = Vec::new();
    for (path, ..) in files(&log.dir).into_iter().rev() {
        let rest = SHOW_BYTES.saturating_sub(bytes.len() as u64);
        if rest == 0 {
            break;
        }
        let mut older = tail(&path, rest);
        older.extend(bytes);
        bytes = older;
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    // Cut at a line start, when the start was cut off.
    if bytes.len() as u64 >= SHOW_BYTES {
        if let Some(i) = text.find('\n') {
            text.drain(..=i);
        }
    }
    let path = current
        .as_ref()
        .map_or_else(|| log.dir.clone(), |c| c.path.clone());
    AppLogs {
        text,
        path: path.display().to_string(),
    }
}

/// Remove the logs; the next entry starts a new file.
pub(crate) fn clear() -> Result<(), String> {
    let Some(log) = LOG.get() else { return Ok(()) };
    let mut current = lock(&log.current);
    *current = None;
    for (path, ..) in files(&log.dir) {
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The last `max` bytes of `path`; nothing if it can't be read.
fn tail(path: &Path, max: u64) -> Vec<u8> {
    // korsai-ignore[silent-error]: only feeds the Settings page's log view, where a file removed meanwhile (rotation, clearing) or cut short just shows less text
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
    fn reads_the_distribution() {
        let text = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n";
        assert_eq!(pretty_name(text).as_deref(), Some("Arch Linux"));
        assert_eq!(
            pretty_name("PRETTY_NAME=Debian\n").as_deref(),
            Some("Debian")
        );
        assert_eq!(pretty_name("PRETTY_NAME=\"\"\n"), None);
        assert_eq!(pretty_name("ID=arch\n"), None);
    }

    #[test]
    fn parses_names() {
        assert_eq!(parse_name("2026-12-11-3.log"), Some(("2026-12-11", 3)));
        assert_eq!(parse_name("2026-12-11-12.log"), Some(("2026-12-11", 12)));
        assert_eq!(parse_name("2026-12-11.log"), None);
        assert_eq!(parse_name("2026-12-11-.log"), None);
        assert_eq!(parse_name("app.log"), None);
        assert_eq!(parse_name("2026-12-11-1.txt"), None);
    }

    #[test]
    fn numbers_files_and_drops_old_ones() {
        let dir = tempfile::tempdir().unwrap();
        let day = 20_433; // 2025-12-11
        for name in [
            "2025-12-04-1.log",
            "2025-12-05-2.log",
            "2025-12-11-2.log",
            "notes.txt",
        ] {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        let first = start(dir.path(), day).unwrap();
        assert!(first.path.ends_with("2025-12-11-3.log"));
        let second = start(dir.path(), day).unwrap();
        assert!(second.path.ends_with("2025-12-11-4.log"));
        let next_day = start(dir.path(), day + 1).unwrap();
        assert!(next_day.path.ends_with("2025-12-12-1.log"));
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "2025-12-11-2.log",
                "2025-12-11-3.log",
                "2025-12-11-4.log",
                "2025-12-12-1.log",
                "notes.txt"
            ]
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
