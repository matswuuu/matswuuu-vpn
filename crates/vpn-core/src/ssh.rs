use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::error::BackendError;
use crate::runner::{CommandOutput, CommandRunner};

/// Exit code the remote read script uses for "file does not exist".
const MISSING_EXIT: i32 = 44;
/// Exit code `ssh` itself uses for connection and authentication failures.
const SSH_FAILURE_EXIT: i32 = 255;

/// How to log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SshAuth {
    /// OpenSSH or PEM private key text.
    Key {
        private_key: String,
        #[serde(default)]
        passphrase: String,
    },
    Password {
        password: String,
    },
}

impl SshAuth {
    /// `"key"` or `"password"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Key { .. } => "key",
            Self::Password { .. } => "password",
        }
    }

    /// The secret is missing (no key pasted, empty password).
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Key { private_key, .. } => private_key.trim().is_empty(),
            Self::Password { password } => password.is_empty(),
        }
    }
}

/// `host:port` (IPv6 hosts in brackets): the key trusted host keys are stored under.
pub fn endpoint(host: &str, port: u16) -> String {
    let host = bare_host(host);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `host` without surrounding whitespace and IPv6 brackets.
pub fn bare_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// A remote machine reached with the system `ssh` client, so `~/.ssh/config`, keys and
/// the agent all apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTarget {
    /// `user@host`, `host`, or a `~/.ssh/config` alias.
    pub destination: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// Prefix remote commands with `sudo -n` (requires passwordless sudo).
    #[serde(default)]
    pub sudo: bool,
}

impl SshTarget {
    pub fn new(destination: impl Into<String>) -> Self {
        Self {
            destination: destination.into(),
            port: None,
            identity_file: None,
            sudo: false,
        }
    }

    /// The host part of `destination` if it looks like an IP or domain name rather than
    /// an ssh config alias, for use as the public address in client links.
    pub fn public_host(&self) -> Option<&str> {
        let dest = self
            .destination
            .strip_prefix("ssh://")
            .unwrap_or(&self.destination);
        let host = dest.rsplit_once('@').map_or(dest, |(_, h)| h);
        let host = if let Some(rest) = host.strip_prefix('[') {
            rest.split_once(']').map(|(h, _)| h)?
        } else if host.matches(':').count() == 1 {
            host.split_once(':').map(|(h, _)| h)?
        } else {
            host
        };
        (host.contains('.') || host.contains(':')).then_some(host)
    }
}

/// Quote `s` for the remote login shell. Quotes and backslashes are emitted inside
/// double quotes, where POSIX shells and fish agree, so this works for both.
fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | '@' | ',')
        })
    {
        return s.to_string();
    }
    let mut out = String::from("'");
    for c in s.chars() {
        match c {
            '\'' => out.push_str(r#"'"'"'"#),
            '\\' => out.push_str(r#"'"\\"'"#),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Command line as the remote shell will see it, prefixed with `sudo -n --` when `sudo`.
pub fn remote_command_line(sudo: bool, program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 4);
    if sudo {
        parts.extend(["sudo", "-n", "--"].map(str::to_string));
    }
    parts.push(shell_quote(program));
    parts.extend(args.iter().map(|a| shell_quote(a)));
    parts.join(" ")
}

/// Runs a command line in a remote machine's login shell, e.g. over an SSH session.
///
/// [`RemoteRunner`] builds every [`CommandRunner`] operation on top of this, so a new
/// transport (such as an in-process SSH client) only has to implement `exec`.
#[async_trait]
pub trait RemoteShell: Send + Sync {
    /// Run `command`, already quoted for the shell (see [`remote_command_line`]), with
    /// `stdin` as its input (or none). Fails only when the command could not be run at
    /// all; a non-zero exit status is reported in the output.
    async fn exec(
        &self,
        command: String,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, BackendError>;
}

#[async_trait]
impl<S: RemoteShell + ?Sized> RemoteShell for &S {
    async fn exec(
        &self,
        command: String,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, BackendError> {
        (**self).exec(command, stdin).await
    }
}

/// [`CommandRunner`] over a [`RemoteShell`]: programs run through the remote shell (with
/// `sudo -n` when asked) and file operations are small `sh` scripts.
pub struct RemoteRunner<S> {
    shell: S,
    sudo: bool,
}

impl<S> RemoteRunner<S> {
    pub fn new(shell: S, sudo: bool) -> Self {
        Self { shell, sudo }
    }

    pub fn shell(&self) -> &S {
        &self.shell
    }

    pub fn sudo(&self) -> bool {
        self.sudo
    }
}

impl<S: RemoteShell> RemoteRunner<S> {
    async fn sh(&self, script: &str, paths: &[&Path]) -> Result<CommandOutput, BackendError> {
        self.run("sh", &script_args(script, paths)).await
    }
}

enum Transport {
    Ssh,
    /// Runs the remote command string with the local `sh`, to test quoting and scripts.
    #[cfg(test)]
    LocalShell,
}

pub struct SshRunner {
    target: SshTarget,
    transport: Transport,
}

impl SshRunner {
    pub fn new(target: SshTarget) -> Result<Self, BackendError> {
        let dest = &target.destination;
        if dest.is_empty() || dest.starts_with('-') || dest.chars().any(char::is_whitespace) {
            return Err(BackendError::Config(format!(
                "invalid ssh destination: {dest:?}"
            )));
        }
        Ok(Self {
            target,
            transport: Transport::Ssh,
        })
    }

    #[cfg(test)]
    fn local_shell(sudo: bool) -> Self {
        Self {
            target: SshTarget {
                sudo,
                ..SshTarget::new("test")
            },
            transport: Transport::LocalShell,
        }
    }

    pub fn target(&self) -> &SshTarget {
        &self.target
    }

    /// Command line as the remote shell will see it.
    #[cfg(test)]
    fn remote_command(&self, program: &str, args: &[String]) -> String {
        remote_command_line(self.target.sudo, program, args)
    }

    /// `ssh` arguments. Connections are multiplexed so a session authenticates once.
    fn ssh_args(&self, remote: String) -> Vec<String> {
        let control_dir = std::env::temp_dir();
        let control_dir = if control_dir.as_os_str().len() > 60 {
            PathBuf::from("/tmp")
        } else {
            control_dir
        };
        let mut args = vec![
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPath={}/matswuuu-vpn-ssh-%C", control_dir.display()),
            "-o".to_string(),
            "ControlPersist=60".to_string(),
        ];
        if let Some(port) = self.target.port {
            args.extend(["-p".to_string(), port.to_string()]);
        }
        if let Some(identity) = &self.target.identity_file {
            // Without IdentitiesOnly, agent keys are offered first and can exhaust
            // the server's MaxAuthTries before this key is tried.
            args.extend([
                "-i".to_string(),
                identity.display().to_string(),
                "-o".to_string(),
                "IdentitiesOnly=yes".to_string(),
            ]);
        }
        args.extend(["--".to_string(), self.target.destination.clone(), remote]);
        args
    }

    fn command(&self, remote: String) -> tokio::process::Command {
        match self.transport {
            Transport::Ssh => {
                let mut cmd = tokio::process::Command::new("ssh");
                cmd.args(self.ssh_args(remote));
                cmd
            }
            #[cfg(test)]
            Transport::LocalShell => {
                let mut cmd = tokio::process::Command::new("sh");
                cmd.args(["-c", &remote]);
                cmd
            }
        }
    }

    /// Surface ssh's own failures as errors instead of a remote command's exit status,
    /// so e.g. an unreachable host is never mistaken for "xray not installed".
    fn connected(&self, out: CommandOutput) -> Result<CommandOutput, BackendError> {
        if out.status == SSH_FAILURE_EXIT && matches!(self.transport, Transport::Ssh) {
            return Err(BackendError::CommandFailed {
                program: format!("ssh {}", self.target.destination),
                code: Some(out.status),
                stderr: out.stderr.trim_end().to_string(),
            });
        }
        Ok(out)
    }

    fn remote(&self) -> RemoteRunner<&Self> {
        RemoteRunner::new(self, self.target.sudo)
    }
}

fn script_args(script: &str, paths: &[&Path]) -> Vec<String> {
    ["-c", script, "sh"]
        .into_iter()
        .map(str::to_string)
        .chain(paths.iter().map(|p| p.to_string_lossy().into_owned()))
        .collect()
}

fn check(out: CommandOutput, what: &str) -> Result<CommandOutput, BackendError> {
    if out.success() {
        Ok(out)
    } else {
        Err(BackendError::CommandFailed {
            program: format!("ssh: {what}"),
            code: Some(out.status),
            stderr: out.stderr,
        })
    }
}

fn to_output(output: std::process::Output) -> CommandOutput {
    CommandOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[async_trait]
impl RemoteShell for SshRunner {
    async fn exec(
        &self,
        command: String,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, BackendError> {
        let output = match stdin {
            // stdin stays closed so ssh never eats ours; password/host-key prompts use the tty.
            None => self.command(command).stdin(Stdio::null()).output().await?,
            Some(data) => {
                let mut child = self
                    .command(command)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                if let Some(mut si) = child.stdin.take() {
                    si.write_all(data).await?;
                    si.shutdown().await?;
                }
                child.wait_with_output().await?
            }
        };
        self.connected(to_output(output))
    }
}

#[async_trait]
impl CommandRunner for SshRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        self.remote().run(program, args).await
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        self.remote().run_with_stdin(program, args, stdin).await
    }

    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        self.remote().read_file(path).await
    }

    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        self.remote().write_file(path, data, perms_from).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        self.remote().rename(from, to).await
    }

    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        self.remote().remove_file(path).await
    }

    async fn canonicalize(&self, path: &Path) -> PathBuf {
        self.remote().canonicalize(path).await
    }
}

#[async_trait]
impl<S: RemoteShell> CommandRunner for RemoteRunner<S> {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        let command = remote_command_line(self.sudo, program, args);
        self.shell.exec(command, None).await
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        let command = remote_command_line(self.sudo, program, args);
        self.shell.exec(command, Some(stdin)).await
    }

    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        let script =
            format!(r#"if [ -e "$1" ]; then exec cat -- "$1"; else exit {MISSING_EXIT}; fi"#);
        let out = self.sh(&script, &[path]).await?;
        if out.status == MISSING_EXIT {
            return Ok(None);
        }
        Ok(Some(check(out, "read file")?.stdout.into_bytes()))
    }

    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        // mkdir before the umask so new directories stay traversable for the service user.
        let script = r#"set -e
mkdir -p -- "$(dirname -- "$1")"
umask 077
rm -f -- "$1"
cat > "$1"
if [ -e "$2" ]; then
  owner=$(stat -c %u:%g -- "$2")
  [ "$(stat -c %u:%g -- "$1")" = "$owner" ] || chown -- "$owner" "$1"
  chmod "$(stat -c %a -- "$2")" "$1"
fi"#;
        let out = self
            .run_with_stdin("sh", &script_args(script, &[path, perms_from]), data)
            .await?;
        check(out, "write file").map(drop)
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        let out = self.sh(r#"exec mv -f -- "$1" "$2""#, &[from, to]).await?;
        check(out, "rename").map(drop)
    }

    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        let out = self.sh(r#"exec rm -f -- "$1""#, &[path]).await?;
        check(out, "remove file").map(drop)
    }

    async fn canonicalize(&self, path: &Path) -> PathBuf {
        match self.sh(r#"exec readlink -f -- "$1""#, &[path]).await {
            Ok(out) if out.success() && !out.stdout.trim().is_empty() => {
                PathBuf::from(out.stdout.trim_end_matches('\n'))
            }
            _ => path.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("plain/path-1.json"), "plain/path-1.json");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r#"'it'"'"'s'"#);
        assert_eq!(shell_quote(r"a\b"), r#"'a'"\\"'b'"#);
    }

    #[test]
    fn ssh_args_layout() {
        let runner = SshRunner::new(SshTarget {
            destination: "root@1.2.3.4".into(),
            port: Some(2222),
            identity_file: Some("/home/me/.ssh/vps".into()),
            sudo: true,
        })
        .unwrap();
        let remote = runner.remote_command("systemctl", &["restart".into(), "xray".into()]);
        assert_eq!(remote, "sudo -n -- systemctl restart xray");
        let args = runner.ssh_args(remote);
        assert!(args.contains(&"ControlMaster=auto".to_string()));
        let tail = &args[args.len() - 9..];
        assert_eq!(
            tail,
            [
                "-p",
                "2222",
                "-i",
                "/home/me/.ssh/vps",
                "-o",
                "IdentitiesOnly=yes",
                "--",
                "root@1.2.3.4",
                "sudo -n -- systemctl restart xray"
            ]
        );
    }

    #[test]
    fn rejects_bad_destination() {
        assert!(SshRunner::new(SshTarget::new("-oProxyCommand=x")).is_err());
        assert!(SshRunner::new(SshTarget::new("a b")).is_err());
        assert!(SshRunner::new(SshTarget::new("")).is_err());
    }

    #[test]
    fn public_host_from_destination() {
        let host = |d: &str| SshTarget::new(d).public_host().map(str::to_string);
        assert_eq!(host("root@1.2.3.4").as_deref(), Some("1.2.3.4"));
        assert_eq!(host("vpn.example.com").as_deref(), Some("vpn.example.com"));
        assert_eq!(
            host("ssh://admin@vpn.example.com:2222").as_deref(),
            Some("vpn.example.com")
        );
        assert_eq!(host("root@[2001:db8::1]").as_deref(), Some("2001:db8::1"));
        assert_eq!(host("root@2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(host("myvps"), None);
    }

    #[tokio::test]
    async fn remote_file_ops_through_shell() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("dir with 'quote'");
        let path = base.join("sub/config.json");
        let reference = dir.path().join("ref");
        std::fs::write(&reference, "").unwrap();
        std::fs::set_permissions(&reference, std::fs::Permissions::from_mode(0o640)).unwrap();
        // Like the xray installer's `root:xray` 640 config: readable only through the group.
        let group = crate::test_support::secondary_group();
        if let Some(gid) = group {
            std::os::unix::fs::chown(&reference, None, Some(gid)).unwrap();
        }

        let r = SshRunner::local_shell(false);
        assert_eq!(r.read_file(&path).await.unwrap(), None);

        r.write_file(&path, b"{\"a\": 1}\n", &dir.path().join("missing"))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\": 1}\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_ne!(dir_mode & 0o005, 0, "new dirs must stay traversable");

        r.write_file(&path, b"second", &reference).await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        if group.is_some() {
            use crate::test_support::group_of;
            assert_eq!(group_of(&path), group_of(&reference));
        }
        assert_eq!(r.read_file(&path).await.unwrap().unwrap(), b"second");

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            r.canonicalize(&link).await,
            std::fs::canonicalize(&path).unwrap()
        );
        let missing = dir.path().join("nope/x");
        assert_eq!(
            r.canonicalize(&missing)
                .await
                .parent()
                .unwrap()
                .file_name()
                .unwrap(),
            "nope"
        );

        let moved = base.join("moved.json");
        r.rename(&path, &moved).await.unwrap();
        assert!(!path.exists());
        r.remove_file(&moved).await.unwrap();
        r.remove_file(&moved).await.unwrap();
        assert!(!moved.exists());
    }

    #[tokio::test]
    async fn run_preserves_arguments() {
        let r = SshRunner::local_shell(false);
        let out = r
            .run(
                "printf",
                &[
                    "%s|".into(),
                    "a b".into(),
                    "it's".into(),
                    "$HOME".into(),
                    r"a\b".into(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, r"a b|it's|$HOME|a\b|");
    }
}
