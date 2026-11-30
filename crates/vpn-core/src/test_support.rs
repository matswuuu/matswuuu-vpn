use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::BackendError;
use crate::runner::{CommandOutput, CommandRunner};

/// Group id of `path`.
pub fn group_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().gid()
}

/// A group the current user belongs to other than their primary one (like `xray` for a
/// config owned by `root:xray`), if there is one.
pub fn secondary_group() -> Option<u32> {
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
}

#[async_trait]
impl CommandRunner for FakeRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        self.inner
            .calls
            .lock()
            .unwrap()
            .push((program.to_string(), args.to_vec()));
        let mut responses = self.inner.responses.lock().unwrap();
        if responses.is_empty() {
            Ok(CommandOutput::ok(""))
        } else {
            Ok(responses.remove(0))
        }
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
        let mut responses = self.inner.responses.lock().unwrap();
        if responses.is_empty() {
            Ok(CommandOutput::ok(""))
        } else {
            Ok(responses.remove(0))
        }
    }
}
