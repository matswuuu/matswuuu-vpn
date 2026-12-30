use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;

use crate::error::BackendError;
use crate::ssh::SshRunner;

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

    /// stderr, or the end of stdout for tools (like the xray installer) that report errors there.
    pub fn error_text(self) -> String {
        if !self.stderr.trim().is_empty() {
            return self.stderr;
        }
        let lines: Vec<&str> = self.stdout.trim_end().lines().collect();
        lines[lines.len().saturating_sub(20)..].join("\n")
    }

    /// `self` if the command succeeded, otherwise a [`BackendError::CommandFailed`] naming
    /// `program` with the [`error_text`](Self::error_text).
    pub fn check(self, program: impl Into<String>) -> Result<Self, BackendError> {
        if self.success() {
            Ok(self)
        } else {
            Err(BackendError::CommandFailed {
                program: program.into(),
                code: Some(self.status),
                stderr: self.error_text(),
            })
        }
    }
}

impl From<Output> for CommandOutput {
    fn from(output: Output) -> Self {
        Self {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// Run `cmd` with `stdin` as its input and collect its output.
pub(crate) async fn output_with_stdin(
    cmd: &mut tokio::process::Command,
    stdin: &[u8],
) -> std::io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(stdin).await?;
        input.shutdown().await?;
    }
    child.wait_with_output().await
}

/// Runs commands and file operations on the machine being managed.
///
/// File operations default to the local filesystem; remote runners override them.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError>;

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError>;

    /// File contents, or `None` if it does not exist.
    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        match tokio::fs::read(path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Create (or replace) `path` with `data`, creating parent directories. The file gets
    /// the permissions, owner and group of `perms_from` if that exists, otherwise 0600 and the
    /// caller's. The group matters: the xray installer makes configs `root:xray` mode 640.
    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        let (path, data, perms_from) =
            (path.to_path_buf(), data.to_vec(), perms_from.to_path_buf());
        tokio::task::spawn_blocking(move || write_file_blocking(&path, &data, &perms_from))
            .await
            .map_err(std::io::Error::other)??;
        Ok(())
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        Ok(tokio::fs::rename(from, to).await?)
    }

    /// Remove `path`; a missing file is not an error.
    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        match tokio::fs::remove_file(path).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// `path` with symlinks resolved, or `path` itself if it cannot be resolved.
    async fn canonicalize(&self, path: &Path) -> PathBuf {
        tokio::fs::canonicalize(path)
            .await
            // korsai-ignore[silent-error]: the documented contract: a path that can't be resolved (one not created yet) is used as given, and whatever then reads or writes it reports its own error
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// [`CommandRunner::write_file`] on the local filesystem, run on a blocking thread.
fn write_file_blocking(path: &Path, data: &[u8], perms_from: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let reference = std::fs::metadata(perms_from).ok();
    // Removed first so the file is created anew below, with the mode and owner set there.
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    drop(file);
    #[cfg(unix)]
    if let Some(reference) = reference {
        use std::os::unix::fs::MetadataExt;
        let created = std::fs::metadata(path)?;
        if (created.uid(), created.gid()) != (reference.uid(), reference.gid()) {
            std::os::unix::fs::chown(path, Some(reference.uid()), Some(reference.gid()))?;
        }
        std::fs::set_permissions(path, reference.permissions())?;
    }
    #[cfg(not(unix))]
    if let Some(reference) = reference {
        std::fs::set_permissions(path, reference.permissions())?;
    }
    Ok(())
}

pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        let output = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await?;
        Ok(output.into())
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args);
        Ok(output_with_stdin(&mut cmd, stdin).await?.into())
    }
}

/// Lets several backends share one runner (and so one SSH connection).
#[async_trait]
impl<R: CommandRunner + ?Sized> CommandRunner for std::sync::Arc<R> {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        (**self).run(program, args).await
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        (**self).run_with_stdin(program, args, stdin).await
    }

    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        (**self).read_file(path).await
    }

    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        (**self).write_file(path, data, perms_from).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        (**self).rename(from, to).await
    }

    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        (**self).remove_file(path).await
    }

    async fn canonicalize(&self, path: &Path) -> PathBuf {
        (**self).canonicalize(path).await
    }
}

/// Runner picked at runtime: this machine or a remote one over SSH.
pub enum HostRunner {
    Local(SystemRunner),
    Ssh(SshRunner),
}

impl HostRunner {
    fn inner(&self) -> &dyn CommandRunner {
        match self {
            Self::Local(r) => r,
            Self::Ssh(r) => r,
        }
    }
}

#[async_trait]
impl CommandRunner for HostRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        self.inner().run(program, args).await
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        self.inner().run_with_stdin(program, args, stdin).await
    }

    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        self.inner().read_file(path).await
    }

    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        self.inner().write_file(path, data, perms_from).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        self.inner().rename(from, to).await
    }

    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        self.inner().remove_file(path).await
    }

    async fn canonicalize(&self, path: &Path) -> PathBuf {
        self.inner().canonicalize(path).await
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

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

    #[tokio::test]
    async fn local_file_ops() {
        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("ref");
        std::fs::write(&reference, "").unwrap();
        std::fs::set_permissions(&reference, std::fs::Permissions::from_mode(0o640)).unwrap();
        let group = crate::test_support::secondary_group();
        if let Some(gid) = group {
            std::os::unix::fs::chown(&reference, None, Some(gid)).unwrap();
        }

        let r = SystemRunner;
        let path = dir.path().join("sub/file");
        assert_eq!(r.read_file(&path).await.unwrap(), None);
        r.write_file(&path, b"one", &dir.path().join("missing"))
            .await
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        r.write_file(&path, b"two", &reference).await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        if group.is_some() {
            use crate::test_support::group_of;
            assert_eq!(group_of(&path), group_of(&reference));
        }
        assert_eq!(r.read_file(&path).await.unwrap().unwrap(), b"two");

        let moved = dir.path().join("moved");
        r.rename(&path, &moved).await.unwrap();
        r.remove_file(&moved).await.unwrap();
        r.remove_file(&moved).await.unwrap();
        assert_eq!(r.read_file(&moved).await.unwrap(), None);
    }
}
