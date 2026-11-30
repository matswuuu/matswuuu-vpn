# VPN Backend Abstraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide an async `VpnBackend` trait (`install`/`add_user`/`remove_user`) with working Xray and AmneziaWG implementations.

**Architecture:** A single object-safe async trait in `src/backend/mod.rs`. Each backend lives in its own module and pulls in an injected `CommandRunner` so system calls are unit-testable. Errors are one `thiserror` enum. Users are returned as a `ClientConfig` carrying credentials plus a paste-ready `raw` config.

**Tech Stack:** Rust 2021, `async-trait`, `thiserror`, `serde_json`, `uuid`, `tokio` (process/macros), `tempfile` (dev).

**Spec:** `docs/superpowers/specs/2026-10-17-vpn-backend-design.md`

## Global Constraints

- Edition 2021; toolchain is `rustc 1.98.1` / `cargo 1.98.0`.
- On this machine `cargo`/`rustc` are not on `PATH`. Run every cargo command as:
  `nix-shell -p cargo rustc --run '<cargo command>'`.
- No `sudo` wrapping; commands execute directly. Caller ensures privilege.
- Do NOT add code comments.
- Config paths: Xray `/usr/local/etc/xray/config.json`; AmneziaWG `/etc/amnezia/amneziawg/awg0.conf`.
- No real system commands may run in tests; only `FakeRunner`.

---

### Task 1: Crate scaffold, error type, command runner

**Files:**
- Create: `Cargo.toml`
- Create: `src/lib.rs`
- Create: `src/error.rs`
- Create: `src/runner.rs`
- Test: inline `#[cfg(test)] mod tests` in `src/runner.rs`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `enum BackendError { Unsupported(String), CommandFailed{program:String,code:Option<i32>,stderr:String}, NotInstalled{backend:&'static str}, Io(std::io::Error), Config(String) }`
  - `struct CommandOutput { status: i32, stdout: String, stderr: String }` with `success()`, `ok(stdout)`, `fail(code, stderr)`.
  - `trait CommandRunner: Send + Sync { async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError>; }`
  - `struct SystemRunner` implementing `CommandRunner`.

- [ ] **Step 1: Init repo and create `Cargo.toml`**

```bash
git init
```

Create `Cargo.toml`:

```toml
[package]
name = "matswuuu-vpn"
version = "0.1.0"
edition = "2021"

[dependencies]
async-trait = "0.1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
tokio = { version = "1", features = ["process", "macros", "rt-multi-thread"] }
uuid = { version = "1", features = ["v4"] }

[dev-dependencies]
tempfile = "3"
```

- [ ] **Step 2: Write `src/error.rs`**

```rust
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("command `{program}` failed (code {code:?}): {stderr}")]
    CommandFailed {
        program: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("backend `{backend}` is not installed")]
    NotInstalled { backend: &'static str },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("config error: {0}")]
    Config(String),
}
```

- [ ] **Step 3: Write `src/runner.rs` (no tests yet)**

```rust
use async_trait::async_trait;

use crate::error::BackendError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status == 0
    }

    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status: code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError>;
}

pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        let output = tokio::process::Command::new(program)
            .args(args)
            .output()
            .await?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
```

- [ ] **Step 4: Write `src/lib.rs`**

```rust
pub mod error;
pub mod runner;
```

- [ ] **Step 5: Add failing test for `CommandOutput` helpers**

Append to `src/runner.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_output_is_success() {
        let out = CommandOutput::ok("hello");
        assert!(out.success());
        assert_eq!(out.stdout, "hello");
    }

    #[test]
    fn fail_output_is_not_success() {
        let out = CommandOutput::fail(2, "boom");
        assert!(!out.success());
        assert_eq!(out.status, 2);
        assert_eq!(out.stderr, "boom");
    }
}
```

- [ ] **Step 6: Run tests (expect PASS — these are the minimal impl)**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib'`
Expected: PASS, 2 tests.

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml src/lib.rs src/error.rs src/runner.rs
git commit -m "feat: scaffold crate with BackendError and CommandRunner"
```

---

### Task 2: Core types, trait, and test double

**Files:**
- Create: `src/backend/types.rs`
- Create: `src/backend/mod.rs`
- Modify: `src/lib.rs` (add `pub mod backend;`)
- Create: `src/test_support.rs` (test-only)
- Modify: `src/lib.rs` (add `#[cfg(test)] pub mod test_support;`)
- Test: inline `#[cfg(test)] mod tests` in `src/backend/mod.rs`

**Interfaces:**
- Consumes: `BackendError`, `CommandRunner`, `CommandOutput` (Task 1).
- Produces:
  - `enum Protocol { Xray, AmneziaWg }`
  - `struct Credential { label: String, value: String }`
  - `struct ClientConfig { name: String, protocol: Protocol, credentials: Vec<Credential>, raw: String }`
  - `trait VpnBackend: Send + Sync { fn name(&self) -> &'static str; async fn install(&self)->Result<(),BackendError>; async fn add_user(&self,user:&str)->Result<ClientConfig,BackendError>; async fn remove_user(&self,user:&str)->Result<(),BackendError>; }`
  - `crate::test_support::FakeRunner` with `new(Vec<CommandOutput>)`, `clone()`, `calls() -> Vec<(String, Vec<String>)>`.

- [ ] **Step 1: Write `src/backend/types.rs`**

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Xray,
    AmneziaWg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub name: String,
    pub protocol: Protocol,
    pub credentials: Vec<Credential>,
    pub raw: String,
}
```

- [ ] **Step 2: Write `src/backend/mod.rs`**

```rust
pub mod types;

use async_trait::async_trait;

use crate::error::BackendError;
pub use types::{ClientConfig, Credential, Protocol};

#[async_trait]
pub trait VpnBackend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn install(&self) -> Result<(), BackendError>;
    async fn add_user(&self, user: &str) -> Result<ClientConfig, BackendError>;
    async fn remove_user(&self, user: &str) -> Result<(), BackendError>;
}
```

- [ ] **Step 3: Update `src/lib.rs`**

```rust
pub mod backend;
pub mod error;
pub mod runner;

#[cfg(test)]
pub mod test_support;
```

- [ ] **Step 4: Write `src/test_support.rs`**

```rust
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::BackendError;
use crate::runner::{CommandOutput, CommandRunner};

struct Inner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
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
                responses: Mutex::new(responses),
            }),
        }
    }

    pub fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.inner.calls.lock().unwrap().clone()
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
}
```

- [ ] **Step 5: Add failing test proving the trait is object-safe**

Append to `src/backend/mod.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy;

    #[async_trait]
    impl VpnBackend for Dummy {
        fn name(&self) -> &'static str {
            "dummy"
        }
        async fn install(&self) -> Result<(), BackendError> {
            Ok(())
        }
        async fn add_user(&self, user: &str) -> Result<ClientConfig, BackendError> {
            Ok(ClientConfig {
                name: user.to_string(),
                protocol: Protocol::Xray,
                credentials: vec![],
                raw: String::new(),
            })
        }
        async fn remove_user(&self, _user: &str) -> Result<(), BackendError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn trait_is_object_safe() {
        let backend: Box<dyn VpnBackend> = Box::new(Dummy);
        assert_eq!(backend.name(), "dummy");
        backend.install().await.unwrap();
        let cfg = backend.add_user("alice").await.unwrap();
        assert_eq!(cfg.name, "alice");
    }
}
```

- [ ] **Step 6: Run tests (expect PASS)**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib'`
Expected: PASS, 3 tests total.

- [ ] **Step 7: Commit**

```bash
git add src/lib.rs src/backend src/test_support.rs
git commit -m "feat: add VpnBackend trait, core types, and FakeRunner"
```

---

### Task 3: Xray backend

**Files:**
- Create: `src/backend/xray.rs`
- Modify: `src/backend/mod.rs` (add `pub mod xray;`)
- Test: inline `#[cfg(test)] mod tests` in `src/backend/xray.rs`

**Interfaces:**
- Consumes: `CommandRunner`, `CommandOutput`, `BackendError`, `VpnBackend`, `ClientConfig`, `Credential`, `Protocol`, `crate::test_support::FakeRunner`.
- Produces:
  - `struct XrayBackend<R: CommandRunner>`
  - `XrayBackend::<SystemRunner>::new(server_host, server_port)`
  - `XrayBackend::<R>::with_runner(runner, config_path, server_host, server_port)`
  - `const DEFAULT_CONFIG_PATH: &str`.

- [ ] **Step 1: Write the failing tests**

Create `src/backend/xray.rs` with only the test module initially plus a placeholder to compile:

```rust
#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;

    use crate::backend::{Protocol, VpnBackend};
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    use super::XrayBackend;

    const BASE: &str = r#"{"inbounds":[{"port":443,"protocol":"vless","settings":{"clients":[]}}]}"#;

    fn temp_config(json: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(json.as_bytes()).unwrap();
        (dir, path)
    }

    #[tokio::test]
    async fn install_is_noop_when_present() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/bin/xray")]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        backend.install().await.unwrap();
        let calls = handle.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "which");
        assert_eq!(calls[0].1, vec!["xray".to_string()]);
    }

    #[tokio::test]
    async fn install_runs_script_when_missing() {
        let runner = FakeRunner::new(vec![
            CommandOutput::fail(1, "not found"),
            CommandOutput::ok("installed"),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        backend.install().await.unwrap();
        let calls = handle.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "which");
        assert_eq!(calls[1].0, "bash");
    }

    #[tokio::test]
    async fn add_user_inserts_client_and_restarts() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(""),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        let cfg = backend.add_user("alice").await.unwrap();
        assert_eq!(cfg.name, "alice");
        assert_eq!(cfg.protocol, Protocol::Xray);
        assert!(cfg.raw.starts_with("vless://"));
        assert!(cfg.credentials.iter().any(|c| c.label == "uuid"));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("\"email\": \"alice\""));
        assert!(handle
            .calls()
            .iter()
            .any(|(p, a)| p == "systemctl" && a == &vec!["restart".to_string(), "xray".to_string()]));
    }

    #[tokio::test]
    async fn add_user_replaces_existing_client_for_same_user() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(""),
        ]);
        let (_d, path) = temp_config(
            r#"{"inbounds":[{"port":443,"protocol":"vless","settings":{"clients":[{"id":"old","email":"alice"}]}}]}"#,
        );
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        backend.add_user("alice").await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("\"old\""));
        let value: serde_json::Value = serde_json::from_str(&saved).unwrap();
        let clients = value.pointer("/inbounds/0/settings/clients").unwrap().as_array().unwrap();
        assert_eq!(clients.len(), 1);
    }

    #[tokio::test]
    async fn remove_user_drops_client_and_restarts() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/xray"),
            CommandOutput::ok(""),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config(
            r#"{"inbounds":[{"settings":{"clients":[{"id":"u1","email":"alice"}]}}]}"#,
        );
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        backend.remove_user("alice").await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("alice"));
        assert!(handle.calls().iter().any(|(p, _)| p == "systemctl"));
    }

    #[tokio::test]
    async fn add_user_without_install_errors() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let (_d, path) = temp_config(BASE);
        let backend = XrayBackend::with_runner(runner, path, "vpn.example.com", 443);
        let err = backend.add_user("alice").await.unwrap_err();
        assert!(matches!(
            err,
            crate::error::BackendError::NotInstalled { backend: "xray" }
        ));
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib xray'`
Expected: FAIL to compile — `XrayBackend` does not exist.

- [ ] **Step 3: Write the implementation**

Prepend to `src/backend/xray.rs` (above the `#[cfg(test)]` block):

```rust
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::backend::{ClientConfig, Credential, Protocol, VpnBackend};
use crate::error::BackendError;
use crate::runner::{CommandRunner, SystemRunner};

pub const DEFAULT_CONFIG_PATH: &str = "/usr/local/etc/xray/config.json";

pub struct XrayBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    server_host: String,
    server_port: u16,
}

impl XrayBackend<SystemRunner> {
    pub fn new(server_host: impl Into<String>, server_port: u16) -> Self {
        Self::with_runner(SystemRunner, DEFAULT_CONFIG_PATH, server_host, server_port)
    }
}

impl<R: CommandRunner> XrayBackend<R> {
    pub fn with_runner(
        runner: R,
        config_path: impl Into<PathBuf>,
        server_host: impl Into<String>,
        server_port: u16,
    ) -> Self {
        Self {
            runner,
            config_path: config_path.into(),
            server_host: server_host.into(),
            server_port,
        }
    }

    async fn ensure_installed(&self) -> Result<(), BackendError> {
        let out = self.runner.run("which", &["xray".to_string()]).await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::NotInstalled { backend: "xray" })
        }
    }

    fn read_config(&self) -> Result<Value, BackendError> {
        let bytes = std::fs::read(&self.config_path)?;
        serde_json::from_slice(&bytes).map_err(|e| BackendError::Config(e.to_string()))
    }

    fn write_config(&self, value: &Value) -> Result<(), BackendError> {
        let data =
            serde_json::to_vec_pretty(value).map_err(|e| BackendError::Config(e.to_string()))?;
        std::fs::write(&self.config_path, data)?;
        Ok(())
    }

    async fn restart(&self) -> Result<(), BackendError> {
        let out = self
            .runner
            .run("systemctl", &["restart".to_string(), "xray".to_string()])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "systemctl".to_string(),
                code: Some(out.status),
                stderr: out.stderr,
            })
        }
    }
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for XrayBackend<R> {
    fn name(&self) -> &'static str {
        "xray"
    }

    async fn install(&self) -> Result<(), BackendError> {
        let probe = self.runner.run("which", &["xray".to_string()]).await?;
        if probe.success() {
            return Ok(());
        }
        let script = "curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh | bash -s -- install";
        let out = self
            .runner
            .run("bash", &["-c".to_string(), script.to_string()])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "xray-install".to_string(),
                code: Some(out.status),
                stderr: out.stderr,
            })
        }
    }

    async fn add_user(&self, user: &str) -> Result<ClientConfig, BackendError> {
        self.ensure_installed().await?;
        let id = Uuid::new_v4().to_string();
        let mut root = self.read_config()?;
        let clients = root
            .pointer_mut("/inbounds/0/settings/clients")
            .and_then(|v| v.as_array_mut())
            .ok_or_else(|| BackendError::Config("inbounds[0].settings.clients missing".to_string()))?;
        clients.retain(|c| c.get("email").and_then(|e| e.as_str()) != Some(user));
        clients.push(json!({ "id": id, "email": user }));
        self.write_config(&root)?;
        self.restart().await?;

        let endpoint = format!("{}:{}", self.server_host, self.server_port);
        let raw = format!("vless://{id}@{endpoint}?encryption=none&security=tls#{user}");
        Ok(ClientConfig {
            name: user.to_string(),
            protocol: Protocol::Xray,
            credentials: vec![
                Credential {
                    label: "uuid".to_string(),
                    value: id,
                },
                Credential {
                    label: "endpoint".to_string(),
                    value: endpoint,
                },
            ],
            raw,
        })
    }

    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        self.ensure_installed().await?;
        let mut root = self.read_config()?;
        if let Some(clients) = root
            .pointer_mut("/inbounds/0/settings/clients")
            .and_then(|v| v.as_array_mut())
        {
            clients.retain(|c| c.get("email").and_then(|e| e.as_str()) != Some(user));
        }
        self.write_config(&root)?;
        self.restart().await
    }
}
```

- [ ] **Step 4: Register the module**

In `src/backend/mod.rs`, change the first line to:

```rust
pub mod types;
pub mod xray;
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib xray'`
Expected: PASS, 6 tests.

- [ ] **Step 6: Commit**

```bash
git add src/backend/xray.rs src/backend/mod.rs
git commit -m "feat: add Xray backend (install/add_user/remove_user)"
```

---

### Task 4: AmneziaWG backend

**Files:**
- Create: `src/backend/amneziawg.rs`
- Modify: `src/backend/mod.rs` (add `pub mod amneziawg;`)
- Test: inline `#[cfg(test)] mod tests` in `src/backend/amneziawg.rs`

**Interfaces:**
- Consumes: `CommandRunner`, `CommandOutput`, `BackendError`, `VpnBackend`, `ClientConfig`, `Credential`, `Protocol`, `crate::test_support::FakeRunner`.
- Produces:
  - `struct AmneziaWgBackend<R: CommandRunner>`
  - `AmneziaWgBackend::<SystemRunner>::new(server_host, server_port, server_public_key)`
  - `AmneziaWgBackend::<R>::with_runner(runner, config_path, interface, server_host, server_port, server_public_key, obfuscation)`
  - `const DEFAULT_CONFIG_PATH: &str`, `const DEFAULT_INTERFACE: &str`.

- [ ] **Step 1: Write the failing tests**

Create `src/backend/amneziawg.rs` with only tests plus a placeholder:

```rust
#[cfg(test)]
mod tests {
    use crate::backend::{Protocol, VpnBackend};
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    use super::{next_ip, remove_peer_block, AmneziaWgBackend};

    const BASE: &str = "[Interface]\nPrivateKey = serverpriv\nAddress = 10.8.0.1/24\nListenPort = 51820\n";

    fn temp_config(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("awg0.conf");
        std::fs::write(&path, text).unwrap();
        (dir, path)
    }

    fn obfuscation() -> Vec<(String, String)> {
        vec![
            ("Jc".to_string(), "4".to_string()),
            ("H1".to_string(), "1".to_string()),
        ]
    }

    #[test]
    fn next_ip_skips_used() {
        let conf = "[Peer]\nAllowedIPs = 10.8.0.2/32\n[Peer]\nAllowedIPs = 10.8.0.3/32\n";
        assert_eq!(next_ip(conf, "10.8.0."), "10.8.0.4");
    }

    #[test]
    fn remove_peer_block_strips_only_marked_peer() {
        let conf = "[Interface]\nAddress = 10.8.0.1/24\n[Peer]\n# user: alice\nPublicKey = A\nAllowedIPs = 10.8.0.2/32\n[Peer]\n# user: bob\nPublicKey = B\nAllowedIPs = 10.8.0.3/32\n";
        let out = remove_peer_block(conf, "alice");
        assert!(!out.contains("alice"));
        assert!(out.contains("bob"));
        assert!(out.contains("[Interface]"));
    }

    #[tokio::test]
    async fn install_is_noop_when_present() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/bin/awg")]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = AmneziaWgBackend::with_runner(
            runner, path, "awg0", "vpn.example.com", 51820, "SERVERPUB", obfuscation(),
        );
        backend.install().await.unwrap();
        assert_eq!(handle.calls().len(), 1);
        assert_eq!(handle.calls()[0].0, "which");
    }

    #[tokio::test]
    async fn install_runs_script_when_missing() {
        let runner = FakeRunner::new(vec![
            CommandOutput::fail(1, "not found"),
            CommandOutput::ok("installed"),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = AmneziaWgBackend::with_runner(
            runner, path, "awg0", "vpn.example.com", 51820, "SERVERPUB", obfuscation(),
        );
        backend.install().await.unwrap();
        assert_eq!(handle.calls().len(), 2);
        assert_eq!(handle.calls()[1].0, "bash");
    }

    #[tokio::test]
    async fn add_user_appends_peer_and_returns_config() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/awg"),
            CommandOutput::ok("PRIVKEY\n"),
            CommandOutput::ok("PUBKEY\n"),
            CommandOutput::ok(""),
        ]);
        let handle = runner.clone();
        let (_d, path) = temp_config(BASE);
        let backend = AmneziaWgBackend::with_runner(
            runner, path, "awg0", "vpn.example.com", 51820, "SERVERPUB", obfuscation(),
        );
        let cfg = backend.add_user("alice").await.unwrap();
        assert_eq!(cfg.name, "alice");
        assert_eq!(cfg.protocol, Protocol::AmneziaWg);
        assert!(cfg.raw.contains("PrivateKey = PRIVKEY"));
        assert!(cfg.raw.contains("PublicKey = SERVERPUB"));
        assert!(cfg.raw.contains("Jc = 4"));
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# user: alice"));
        assert!(saved.contains("PublicKey = PUBKEY"));
        assert!(saved.contains("AllowedIPs = 10.8.0.2/32"));
        assert!(handle.calls().iter().any(|(p, _)| p == "bash"));
    }

    #[tokio::test]
    async fn remove_user_strips_peer() {
        let conf = "[Interface]\nAddress = 10.8.0.1/24\n[Peer]\n# user: alice\nPublicKey = A\nAllowedIPs = 10.8.0.2/32\n";
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/bin/awg"),
            CommandOutput::ok(""),
        ]);
        let (_d, path) = temp_config(conf);
        let backend = AmneziaWgBackend::with_runner(
            runner, path, "awg0", "vpn.example.com", 51820, "SERVERPUB", obfuscation(),
        );
        backend.remove_user("alice").await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("alice"));
        assert!(saved.contains("[Interface]"));
    }

    #[tokio::test]
    async fn add_user_without_install_errors() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let (_d, path) = temp_config(BASE);
        let backend = AmneziaWgBackend::with_runner(
            runner, path, "awg0", "vpn.example.com", 51820, "SERVERPUB", obfuscation(),
        );
        let err = backend.add_user("alice").await.unwrap_err();
        assert!(matches!(
            err,
            crate::error::BackendError::NotInstalled { backend: "amneziawg" }
        ));
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib amneziawg'`
Expected: FAIL to compile — `AmneziaWgBackend`, `next_ip`, `remove_peer_block` do not exist.

- [ ] **Step 3: Write the implementation**

Prepend to `src/backend/amneziawg.rs` (above the `#[cfg(test)]` block):

```rust
use std::path::PathBuf;

use async_trait::async_trait;

use crate::backend::{ClientConfig, Credential, Protocol, VpnBackend};
use crate::error::BackendError;
use crate::runner::{CommandRunner, SystemRunner};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/amnezia/amneziawg/awg0.conf";
pub const DEFAULT_INTERFACE: &str = "awg0";

pub fn default_obfuscation() -> Vec<(String, String)> {
    vec![
        ("Jc".to_string(), "4".to_string()),
        ("Jmin".to_string(), "40".to_string()),
        ("Jmax".to_string(), "70".to_string()),
        ("S1".to_string(), "50".to_string()),
        ("S2".to_string(), "100".to_string()),
        ("H1".to_string(), "1".to_string()),
        ("H2".to_string(), "2".to_string()),
        ("H3".to_string(), "3".to_string()),
        ("H4".to_string(), "4".to_string()),
    ]
}

fn remove_peer_block(conf: &str, user: &str) -> String {
    let marker = format!("# user: {}", user);
    let mut kept: Vec<&str> = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    let mut skip = false;
    for line in conf.lines() {
        if line.trim_start().starts_with('[') {
            if !block.is_empty() && !skip {
                kept.extend(block.iter().copied());
            }
            block.clear();
            skip = false;
        }
        block.push(line);
        if line.trim() == marker {
            skip = true;
        }
    }
    if !block.is_empty() && !skip {
        kept.extend(block.iter().copied());
    }
    let mut out = kept.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn next_ip(conf: &str, prefix: &str) -> String {
    let mut used: Vec<u8> = Vec::new();
    for line in conf.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("AllowedIPs") {
            if let Some(value) = rest.split('=').nth(1) {
                let ip = value.trim().trim_end_matches("/32");
                if let Some(host) = ip.rsplit('.').next() {
                    if let Ok(n) = host.parse::<u8>() {
                        used.push(n);
                    }
                }
            }
        }
    }
    let mut n = 2u8;
    while used.contains(&n) {
        n += 1;
    }
    format!("{prefix}{n}")
}

pub struct AmneziaWgBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    interface: String,
    server_host: String,
    server_port: u16,
    server_public_key: String,
    obfuscation: Vec<(String, String)>,
}

impl AmneziaWgBackend<SystemRunner> {
    pub fn new(
        server_host: impl Into<String>,
        server_port: u16,
        server_public_key: impl Into<String>,
    ) -> Self {
        Self::with_runner(
            SystemRunner,
            DEFAULT_CONFIG_PATH,
            DEFAULT_INTERFACE,
            server_host,
            server_port,
            server_public_key,
            default_obfuscation(),
        )
    }
}

impl<R: CommandRunner> AmneziaWgBackend<R> {
    #[allow(clippy::too_many_arguments)]
    pub fn with_runner(
        runner: R,
        config_path: impl Into<PathBuf>,
        interface: impl Into<String>,
        server_host: impl Into<String>,
        server_port: u16,
        server_public_key: impl Into<String>,
        obfuscation: Vec<(String, String)>,
    ) -> Self {
        Self {
            runner,
            config_path: config_path.into(),
            interface: interface.into(),
            server_host: server_host.into(),
            server_port,
            server_public_key: server_public_key.into(),
            obfuscation,
        }
    }

    async fn ensure_installed(&self) -> Result<(), BackendError> {
        let out = self.runner.run("which", &["awg".to_string()]).await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::NotInstalled {
                backend: "amneziawg",
            })
        }
    }

    fn read_config(&self) -> Result<String, BackendError> {
        Ok(std::fs::read_to_string(&self.config_path)?)
    }

    fn write_config(&self, text: &str) -> Result<(), BackendError> {
        std::fs::write(&self.config_path, text)?;
        Ok(())
    }

    async fn apply(&self) -> Result<(), BackendError> {
        let script = format!(
            "awg syncconf {iface} <(awg-quick strip {iface})",
            iface = self.interface
        );
        let out = self
            .runner
            .run("bash", &["-c".to_string(), script])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "awg".to_string(),
                code: Some(out.status),
                stderr: out.stderr,
            })
        }
    }

    fn client_raw(&self, private_key: &str, address: &str) -> String {
        let mut params = String::new();
        for (k, v) in &self.obfuscation {
            params.push_str(&format!("{k} = {v}\n"));
        }
        format!(
            "[Interface]\nPrivateKey = {private_key}\nAddress = {address}/32\nDNS = 1.1.1.1\n{params}\n[Peer]\nPublicKey = {pubkey}\nEndpoint = {host}:{port}\nAllowedIPs = 0.0.0.0/0\n",
            pubkey = self.server_public_key,
            host = self.server_host,
            port = self.server_port,
        )
    }
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for AmneziaWgBackend<R> {
    fn name(&self) -> &'static str {
        "amneziawg"
    }

    async fn install(&self) -> Result<(), BackendError> {
        let probe = self.runner.run("which", &["awg".to_string()]).await?;
        if probe.success() {
            return Ok(());
        }
        let script = "curl -sSL https://raw.githubusercontent.com/amnezia-vpn/amneziawg-linux-kernel-module/master/install.sh | bash";
        let out = self
            .runner
            .run("bash", &["-c".to_string(), script.to_string()])
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(BackendError::CommandFailed {
                program: "amneziawg-install".to_string(),
                code: Some(out.status),
                stderr: out.stderr,
            })
        }
    }

    async fn add_user(&self, user: &str) -> Result<ClientConfig, BackendError> {
        self.ensure_installed().await?;

        let gen = self.runner.run("awg", &["genkey".to_string()]).await?;
        if !gen.success() {
            return Err(BackendError::CommandFailed {
                program: "awg".to_string(),
                code: Some(gen.status),
                stderr: gen.stderr,
            });
        }
        let private_key = gen.stdout.trim().to_string();

        let pub_script = format!("echo '{private_key}' | awg pubkey");
        let pub_out = self
            .runner
            .run("bash", &["-c".to_string(), pub_script])
            .await?;
        if !pub_out.success() {
            return Err(BackendError::CommandFailed {
                program: "awg".to_string(),
                code: Some(pub_out.status),
                stderr: pub_out.stderr,
            });
        }
        let public_key = pub_out.stdout.trim().to_string();

        let mut conf = self.read_config()?;
        let address = next_ip(&conf, "10.8.0.");
        conf = remove_peer_block(&conf, user);
        conf.push_str(&format!(
            "[Peer]\n# user: {user}\nPublicKey = {public_key}\nAllowedIPs = {address}/32\n"
        ));
        self.write_config(&conf)?;
        self.apply().await?;

        let mut credentials = vec![
            Credential {
                label: "private_key".to_string(),
                value: private_key.clone(),
            },
            Credential {
                label: "public_key".to_string(),
                value: public_key,
            },
            Credential {
                label: "endpoint".to_string(),
                value: format!("{}:{}", self.server_host, self.server_port),
            },
        ];
        for (k, v) in &self.obfuscation {
            credentials.push(Credential {
                label: k.clone(),
                value: v.clone(),
            });
        }

        Ok(ClientConfig {
            name: user.to_string(),
            protocol: Protocol::AmneziaWg,
            credentials,
            raw: self.client_raw(&private_key, &address),
        })
    }

    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        self.ensure_installed().await?;
        let conf = self.read_config()?;
        let updated = remove_peer_block(&conf, user);
        self.write_config(&updated)?;
        self.apply().await
    }
}
```

- [ ] **Step 4: Register the module**

In `src/backend/mod.rs`, set the module lines to:

```rust
pub mod amneziawg;
pub mod types;
pub mod xray;
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `nix-shell -p cargo rustc --run 'cargo test --lib amneziawg'`
Expected: PASS, 7 tests.

- [ ] **Step 6: Run the full suite**

Run: `nix-shell -p cargo rustc --run 'cargo test'`
Expected: PASS, 16 tests, 0 failures.

- [ ] **Step 7: Lint gate**

Run: `nix-shell -p cargo rustc --run 'cargo clippy --all-targets -- -D warnings'`
Expected: clean (no warnings).

- [ ] **Step 8: Commit**

```bash
git add src/backend/amneziawg.rs src/backend/mod.rs
git commit -m "feat: add AmneziaWG backend (install/add_user/remove_user)"
```

---

## Self-Review

- **Spec coverage:** trait + 3 methods (Task 2), `ClientConfig`/`Credential`/`Protocol` (Task 2), `BackendError` variants incl. `NotInstalled`/`CommandFailed` (Task 1, exercised in Tasks 3–4), `CommandRunner` + `SystemRunner` (Task 1), `FakeRunner` (Task 2), Xray config path/`vless://` raw (Task 3), AmneziaWG conf path/keypair/obfuscation/apply (Task 4), unit tests with fake runner + temp files (Tasks 3–4), layout (all tasks). Integration tests touching the real host: covered by the spec's `#[ignore]` clause and intentionally out of scope for v1.
- **Placeholder scan:** none.
- **Type consistency:** `with_runner` arg order is identical in both backends; `ClientConfig`/`Credential` field names match across tasks; `FakeRunner::calls()` returns `Vec<(String, Vec<String>)>` everywhere.
