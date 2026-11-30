//! In-process SSH client (russh), for front ends that can't rely on an `ssh` binary (phones)
//! or keep their own credentials (the GUI and `vpn-server`). Credentials are passed in as
//! text, and host keys are checked against a fingerprint the caller trusts.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};

use crate::error::BackendError;
use crate::runner::CommandOutput;
use crate::ssh::RemoteShell;
pub use crate::ssh::{bare_host, endpoint, SshAuth};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Where and as whom to connect.
#[derive(Debug, Clone, Copy)]
pub struct SshLogin<'a> {
    /// IP address or domain name; IPv6 may be in brackets.
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub auth: &'a SshAuth,
}

/// Why a connection could not be set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// First connection to `endpoint`: the user has to decide whether to trust the key.
    UnknownHostKey {
        endpoint: String,
        fingerprint: String,
    },
    /// The server presented a different key than the one trusted before.
    HostKeyChanged {
        endpoint: String,
        expected: String,
        actual: String,
    },
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownHostKey {
                endpoint,
                fingerprint,
            } => write!(f, "{endpoint}: unknown host key {fingerprint}"),
            Self::HostKeyChanged {
                endpoint,
                expected,
                actual,
            } => write!(
                f,
                "{endpoint}: HOST KEY CHANGED (trusted {expected}, server sent {actual}). \
                 This can mean someone is intercepting the connection. If the server was \
                 reinstalled, forget its host key in the server settings."
            ),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

/// SHA-256 fingerprint as OpenSSH prints it (`SHA256:...`).
pub fn fingerprint(key: &PublicKeyOrCertificate) -> String {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256),
        PublicKeyOrCertificate::Certificate(cert) => cert.public_key().fingerprint(HashAlg::Sha256),
    }
    .to_string()
}

/// Accepts the server only if its key matches the one trusted for this endpoint, and records
/// what it saw so a rejection can be explained.
struct HostKeyCheck {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = fingerprint(server_public_key);
        let ok = self.expected.as_deref() == Some(fp.as_str());
        *self.seen.lock().unwrap() = Some(fp);
        Ok(ok)
    }
}

/// One authenticated SSH connection; commands each get their own channel on it.
pub struct SshSession {
    handle: client::Handle<HostKeyCheck>,
}

fn other(context: &str, e: impl std::fmt::Display) -> ConnectError {
    ConnectError::Other(format!("{context}: {e}"))
}

impl SshSession {
    /// Connect to `login`'s server, trusting only `trusted_key` (its stored fingerprint).
    pub async fn connect(
        login: SshLogin<'_>,
        trusted_key: Option<String>,
    ) -> Result<Self, ConnectError> {
        let endpoint = endpoint(login.host, login.port);
        let config = Arc::new(client::Config {
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 4,
            ..Default::default()
        });
        let seen = Arc::new(Mutex::new(None));
        let handler = HostKeyCheck {
            expected: trusted_key.clone(),
            seen: seen.clone(),
        };
        let host = bare_host(login.host);
        let connecting = client::connect(config, (host.to_string(), login.port), handler);
        let result = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| ConnectError::Other(format!("{endpoint}: connection timed out")))?;
        let mut handle = match result {
            Ok(handle) => handle,
            Err(e) => {
                let seen = seen.lock().unwrap().clone();
                return Err(match (seen, trusted_key) {
                    (Some(actual), None) => ConnectError::UnknownHostKey {
                        endpoint,
                        fingerprint: actual,
                    },
                    (Some(actual), Some(expected)) if actual != expected => {
                        ConnectError::HostKeyChanged {
                            endpoint,
                            expected,
                            actual,
                        }
                    }
                    _ => other(&endpoint, e),
                });
            }
        };

        let user = login.user.trim().to_string();
        let ok = match login.auth {
            SshAuth::Key {
                private_key,
                passphrase,
            } => {
                let passphrase = Some(passphrase.as_str()).filter(|p| !p.is_empty());
                let key = decode_secret_key(private_key.trim(), passphrase)
                    .map_err(|e| other("private key", e))?;
                let hash = handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| other(&endpoint, e))?
                    .flatten();
                let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
                handle
                    .authenticate_publickey(user.clone(), key)
                    .await
                    .map_err(|e| other(&endpoint, e))?
                    .success()
            }
            SshAuth::Password { password } => {
                let result = handle
                    .authenticate_password(user.clone(), password.clone())
                    .await
                    .map_err(|e| other(&endpoint, e))?;
                match result {
                    AuthResult::Success => true,
                    // Many servers only take passwords through PAM's keyboard-interactive.
                    AuthResult::Failure { .. } => {
                        keyboard_interactive(&mut handle, &user, password).await?
                    }
                }
            }
        };
        if !ok {
            return Err(ConnectError::Other(format!(
                "{endpoint}: authentication as {user:?} failed"
            )));
        }
        Ok(Self { handle })
    }

    pub async fn close(&self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// Answer every keyboard-interactive prompt with the password.
async fn keyboard_interactive(
    handle: &mut client::Handle<HostKeyCheck>,
    user: &str,
    password: &str,
) -> Result<bool, ConnectError> {
    let err = |e: russh::Error| other("keyboard-interactive auth", e);
    let mut response = handle
        .authenticate_keyboard_interactive_start(user.to_string(), None::<String>)
        .await
        .map_err(err)?;
    // A server asking more than a few rounds is not asking for just a password.
    for _ in 0..4 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(err)?;
            }
        }
    }
    Ok(false)
}

fn backend_err(e: russh::Error) -> BackendError {
    BackendError::CommandFailed {
        program: "ssh".into(),
        code: None,
        stderr: e.to_string(),
    }
}

#[async_trait]
impl RemoteShell for SshSession {
    async fn exec(
        &self,
        command: String,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, BackendError> {
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(backend_err)?;
        channel.exec(true, command).await.map_err(backend_err)?;
        let (mut read, write) = channel.split();

        // Feed stdin while reading output, so neither side can stall the other.
        let writer = async {
            if let Some(data) = stdin {
                write.data(data).await?;
            }
            write.eof().await
        };
        let reader = async {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let mut status = None;
            let mut failed = false;
            while let Some(msg) = read.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status as i32),
                    ChannelMsg::ExitSignal { signal_name, .. } => {
                        stderr.extend_from_slice(
                            format!("\nkilled by signal {signal_name:?}").as_bytes(),
                        );
                        status = Some(-1);
                    }
                    ChannelMsg::Failure => {
                        failed = true;
                        break;
                    }
                    _ => {}
                }
            }
            (stdout, stderr, status, failed)
        };
        let (written, (stdout, stderr, status, failed)) = tokio::join!(writer, reader);
        if failed {
            return Err(BackendError::CommandFailed {
                program: "ssh".into(),
                code: None,
                stderr: "the server refused to run the command".into(),
            });
        }
        // A command that exits without reading its input closes the channel under the writer;
        // that is only an error if the command did not report a status either.
        if let (Err(e), None) = (written, status) {
            return Err(backend_err(e));
        }
        Ok(CommandOutput {
            status: status.unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};

    use super::*;
    use crate::runner::CommandRunner;
    use crate::ssh::RemoteRunner;

    /// A throwaway `sshd` running as the current user on a free port.
    struct TestSshd {
        child: Child,
        port: u16,
        client_key: String,
        _dir: tempfile::TempDir,
    }

    impl Drop for TestSshd {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn keygen(path: &Path) {
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(path)
            .status()
            .expect("running ssh-keygen")
            .success();
        assert!(ok);
    }

    fn start_sshd() -> TestSshd {
        let dir = tempfile::tempdir().unwrap();
        let host_key = dir.path().join("host_key");
        let client_key = dir.path().join("client_key");
        keygen(&host_key);
        keygen(&client_key);
        let authorized = dir.path().join("authorized_keys");
        std::fs::copy(client_key.with_extension("pub"), &authorized).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = dir.path().join("sshd_config");
        std::fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PidFile {}\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n",
                host_key.display(),
                authorized.display(),
                dir.path().join("pid").display()
            ),
        )
        .unwrap();
        let sshd = which("sshd").expect("sshd in PATH");
        let child = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .spawn()
            .expect("starting sshd");
        for _ in 0..50 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        TestSshd {
            child,
            port,
            client_key: std::fs::read_to_string(client_key).unwrap(),
            _dir: dir,
        }
    }

    fn which(program: &str) -> Option<PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join(program))
            .find(|p| p.is_file())
    }

    #[test]
    fn endpoints() {
        assert_eq!(endpoint("203.0.113.10", 22), "203.0.113.10:22");
        assert_eq!(endpoint(" 2001:db8::1 ", 22), "[2001:db8::1]:22");
        assert_eq!(endpoint("[2001:db8::1]", 2222), "[2001:db8::1]:2222");
        assert_eq!(bare_host("[::1]"), "::1");
    }

    #[test]
    fn auth_serializes_tagged() {
        let auth: SshAuth = serde_json::from_str(r#"{"type":"key","private_key":"k"}"#).unwrap();
        assert_eq!(auth.kind(), "key");
        assert!(!auth.is_empty());
        assert!(SshAuth::Password {
            password: String::new()
        }
        .is_empty());
    }

    /// `cargo test -p vpn-core --features russh -- --ignored` with OpenSSH's `sshd` and
    /// `ssh-keygen` in PATH.
    #[tokio::test]
    #[ignore = "needs sshd and ssh-keygen in PATH"]
    async fn roundtrip_against_real_sshd() {
        let sshd = start_sshd();
        let user = std::env::var("USER").unwrap();
        let auth = SshAuth::Key {
            private_key: sshd.client_key.clone(),
            passphrase: String::new(),
        };
        let profile = SshLogin {
            host: "127.0.0.1",
            port: sshd.port,
            user: &user,
            auth: &auth,
        };

        // Unknown key first, then a wrong one, then the right one.
        let Err(ConnectError::UnknownHostKey { fingerprint, .. }) =
            SshSession::connect(profile, None).await
        else {
            panic!("expected an unknown host key")
        };
        assert!(fingerprint.starts_with("SHA256:"));
        let changed = SshSession::connect(profile, Some("SHA256:wrong".into())).await;
        assert!(matches!(changed, Err(ConnectError::HostKeyChanged { .. })));
        let session = SshSession::connect(profile, Some(fingerprint))
            .await
            .unwrap();

        let r = RemoteRunner::new(session, false);
        let out = r
            .run(
                "printf",
                &["%s|".into(), "a b".into(), "it's".into(), "$HOME".into()],
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, "a b|it's|$HOME|");
        let out = r
            .run("sh", &["-c".into(), "echo err >&2; exit 3".into()])
            .await
            .unwrap();
        assert_eq!((out.status, out.stderr.as_str()), (3, "err\n"));
        let big = "x".repeat(3 << 20);
        let out = r
            .run_with_stdin("wc", &["-c".into()], big.as_bytes())
            .await
            .unwrap();
        assert_eq!(out.stdout.trim(), (3 << 20).to_string());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub dir/config.json");
        assert_eq!(r.read_file(&path).await.unwrap(), None);
        r.write_file(&path, b"{\"a\": 1}", &dir.path().join("missing"))
            .await
            .unwrap();
        assert_eq!(r.read_file(&path).await.unwrap().unwrap(), b"{\"a\": 1}");
        let moved = dir.path().join("moved.json");
        r.rename(&path, &moved).await.unwrap();
        assert_eq!(r.canonicalize(&moved).await, moved.canonicalize().unwrap());
        r.remove_file(&moved).await.unwrap();
        assert!(!moved.exists());
        r.shell().close().await;
    }
}
