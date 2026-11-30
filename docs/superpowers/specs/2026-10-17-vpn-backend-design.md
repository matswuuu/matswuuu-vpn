# VPN Backend Abstraction — Design

Date: 2026-10-17
Status: Approved (pending user review of written spec)

## Goal

Provide a single interface for managing VPN server backends, with an initial
implementation for **Xray** (VLESS/V2Ray) and **AmneziaWG** (obfuscated
WireGuard). A new backend must be addable by implementing one trait.

## Non-goals

- No network control plane, API server, or UI in this change.
- No client-side VPN client management (only server-side user provisioning).
- No multi-server orchestration; each backend instance targets the local host.

## Interface

`VpnBackend` (in `src/backend/mod.rs`) is an async, object-safe trait usable as
`Box<dyn VpnBackend>`:

```rust
#[async_trait]
pub trait VpnBackend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn install(&self) -> Result<(), BackendError>;
    async fn add_user(&self, user: &str) -> Result<ClientConfig, BackendError>;
    async fn remove_user(&self, user: &str) -> Result<(), BackendError>;
}
```

- `install` — installs the backend software on the local host (idempotent:
  returns `Ok` if already installed).
- `add_user` — provisions `user` and returns the client config/credentials.
- `remove_user` — deprovisions `user` (idempotent: returns `Ok` if absent).

`async_trait` is used because native async-fn-in-trait is not dyn-compatible,
and callers store backends behind `Box<dyn VpnBackend>`.

## Types (`src/backend/types.rs`)

```rust
pub enum Protocol { Xray, AmneziaWg }

pub struct Credential {
    pub label: String,   // e.g. "uuid", "private_key", "public_key", "endpoint"
    pub value: String,
}

pub struct ClientConfig {
    pub name: String,
    pub protocol: Protocol,
    pub credentials: Vec<Credential>,
    pub raw: String,     // paste-ready client config
}
```

## Errors (`src/error.rs`)

`thiserror::Error` enum `BackendError`:

- `Unsupported(String)` — backend/action not available on this host.
- `CommandFailed { program: String, code: Option<i32>, stderr: String }`.
- `NotInstalled { backend: &'static str }` — action before install.
- `Io(#[from] std::io::Error)`.
- `Config(String)` — malformed config or parse failure.

## Testability seam (`src/runner.rs`)

```rust
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError>;
}
```

- `SystemRunner` — real implementation via `tokio::process::Command`.
- A fake runner in tests records commands and returns canned output, so
  command construction and config edits are unit-testable without root.

Backends take a `Box<dyn CommandRunner>` (or generic `R: CommandRunner`) at
construction so tests inject the fake.

## Xray backend (`src/backend/xray.rs`)

- Config path: `/usr/local/etc/xray/config.json`.
- `install`: if `xray version` succeeds, return `Ok`; otherwise run the official
  install command and verify.
- `add_user`: generate a UUID, load `config.json`, push the UUID into the
  `inbounds[0].settings.clients` array, write the file, restart `xray`, and
  return a VLESS client config (uuid + server endpoint).
- `remove_user`: remove the matching client entry, write, restart.
- `ClientConfig.raw` is a `vless://...` URI.

## AmneziaWG backend (`src/backend/amneziawg.rs`)

- Config path: `/etc/amnezia/amneziawg/awg0.conf`.
- `install`: ensure the module/package is present (idempotent).
- `add_user`: generate a WireGuard keypair, append a `[Peer]` block (public key +
  preset obfuscation params), re-apply the interface config, return an
  AmneziaWG client config (private key, server public key, endpoint, params).
- `remove_user`: strip the matching `[Peer]` block and re-apply.

## Testing

- Unit tests with the fake `CommandRunner`: assert exact commands issued and
  config file mutations (using temp files).
- CLI-level integration tests that touch the real host are marked `#[ignore]`.

## Layout

```
Cargo.toml
src/lib.rs
src/error.rs
src/runner.rs
src/backend/mod.rs
src/backend/types.rs
src/backend/xray.rs
src/backend/amneziawg.rs
```

## Dependencies

`tokio` (process, macros), `async-trait`, `thiserror`, `serde`/`serde_json`,
`uuid`, `tempfile` + `tokio` test-util (dev).

## Privilege model

Commands are executed directly, without `sudo` wrapping. The caller is
responsible for running with sufficient privileges. This keeps the runner
transparent and the fake-runner tests exact.

## Partial failure semantics

`add_user`/`remove_user` persist the config file before applying/restarting the
service. If the apply/restart step fails, the config file is already changed and
the returned error does not mean no change occurred; callers should re-read
state.
