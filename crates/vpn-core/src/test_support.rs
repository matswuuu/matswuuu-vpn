use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::BackendError;
use crate::runner::{CommandOutput, CommandRunner};

/// Group id of `path`.
#[cfg(test)]
pub(crate) fn group_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().gid()
}

/// A group the current user belongs to other than their primary one (like `xray` for a
/// config owned by `root:xray`), if there is one.
#[cfg(test)]
pub(crate) fn secondary_group() -> Option<u32> {
    let id = |flag| {
        let out = std::process::Command::new("id").arg(flag).output().ok()?;
        String::from_utf8(out.stdout).ok()
    };
    let primary: u32 = id("-g")?.trim().parse().ok()?;
    id("-G")?
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .find(|g| *g != primary)
}

type StdinCall = (String, Vec<String>, Vec<u8>);

struct Inner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    stdin_calls: Mutex<Vec<StdinCall>>,
    responses: Mutex<Vec<CommandOutput>>,
}

// korsai-ignore[test-only-api]: vpn-core's own unit tests use it too, so it can't move to a separate test crate (that crate would see a second copy of `vpn_core` whose `CommandRunner` these tests don't use); the feature shares it with the tests of vpn-api and vpn-server
#[derive(Clone)]
pub struct FakeRunner {
    inner: Arc<Inner>,
}

impl FakeRunner {
    pub fn new(responses: Vec<CommandOutput>) -> Self {
        Self {
            inner: Arc::new(Inner {
                calls: Mutex::new(Vec::new()),
                stdin_calls: Mutex::new(Vec::new()),
                responses: Mutex::new(responses),
            }),
        }
    }

    pub fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.inner.calls.lock().unwrap().clone()
    }

    pub fn stdin_calls(&self) -> Vec<(String, Vec<String>, Vec<u8>)> {
        self.inner.stdin_calls.lock().unwrap().clone()
    }

    /// The next scripted response, or success once they are used up.
    fn next_response(&self) -> CommandOutput {
        let mut responses = self.inner.responses.lock().unwrap();
        if responses.is_empty() {
            CommandOutput::ok("")
        } else {
            responses.remove(0)
        }
    }
}

#[async_trait]
impl CommandRunner for FakeRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        self.inner
            .calls
            .lock()
            .unwrap()
            .push((program.to_string(), args.to_vec()));
        Ok(self.next_response())
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        self.inner.stdin_calls.lock().unwrap().push((
            program.to_string(),
            args.to_vec(),
            stdin.to_vec(),
        ));
        Ok(self.next_response())
    }
}

/// `configs/<rel>` of the repository: the example configs.
// korsai-ignore[test-only-api]: vpn-core's own unit tests use it too, so it can't move to a separate test crate that depends on vpn-core; the feature shares it with the tests of vpn-api and vpn-server
pub fn example_config(rel: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../configs")
        .join(rel)
}

/// The `.json` example configs in `configs/<dir>`, sorted, parsed with `parse`; panics unless
/// there are at least `min`.
#[cfg(test)]
pub(crate) fn example_configs<T, E: std::fmt::Display>(
    dir: &str,
    min: usize,
    parse: impl Fn(&[u8]) -> Result<T, E>,
) -> Vec<(std::path::PathBuf, T)> {
    let dir = example_config(dir);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(
        files.len() >= min,
        "expected example configs in {}",
        dir.display()
    );
    files
        .into_iter()
        .map(|path| {
            let parsed = parse(&std::fs::read(&path).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            (path, parsed)
        })
        .collect()
}

/// Run `program` with `args` and then `path`; panic with its output unless it succeeds.
#[cfg(test)]
pub(crate) fn assert_command_ok(program: &str, args: &[&str], path: &std::path::Path) {
    let out = std::process::Command::new(program)
        .args(args)
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("running {program}: {e}"));
    assert!(
        out.status.success(),
        "{}: {}{}",
        path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A temp dir with `config.json` holding `json`.
#[cfg(test)]
pub(crate) fn temp_config(json: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(&path, json).unwrap();
    (dir, path)
}

/// The JSON in the file at `path`.
#[cfg(test)]
pub(crate) fn read_json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A failed command's output, for tests to script runners with.
#[cfg(test)]
impl CommandOutput {
    pub(crate) fn fail(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status: code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Production code gets a `Socks5` by deserializing it; tests build them.
#[cfg(test)]
impl crate::backend::connector::Socks5 {
    pub(crate) fn new(address: impl Into<String>, port: u16) -> Self {
        Self {
            address: address.into(),
            port,
            auth: None,
            udp: true,
        }
    }

    pub(crate) fn with_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.auth = Some(crate::backend::connector::Socks5Auth {
            user: user.into(),
            pass: pass.into(),
        });
        self
    }
}

/// Production code parses ranges; tests build them.
#[cfg(test)]
impl crate::backend::xhttp::RangeU32 {
    /// `min..=max`; `min <= max`. `0` is only allowed where the field itself permits it.
    pub(crate) fn new(min: u32, max: u32) -> Result<Self, BackendError> {
        if min > max {
            return Err(crate::error::config_err(vpn_i18n::tr!(
                "reversed range {min}-{max}: min must not exceed max"
            )));
        }
        Ok(Self { min, max })
    }
}
