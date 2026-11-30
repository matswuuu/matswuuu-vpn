use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use async_trait::async_trait;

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

    pub fn fail(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status: code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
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
        match std::fs::read(path) {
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
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let reference = std::fs::metadata(perms_from).ok();
        let _ = std::fs::remove_file(path);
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

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        Ok(std::fs::rename(from, to)?)
    }

    /// Remove `path`; a missing file is not an error.
    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// `path` with symlinks resolved, or `path` itself if it cannot be resolved.
    async fn canonicalize(&self, path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }
}

pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        let output = tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut si) = child.stdin.take() {
            si.write_all(stdin).await?;
            si.shutdown().await?;
        }
        let output = child.wait_with_output().await?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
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

#[async_trait]
impl CommandRunner for HostRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        match self {
            Self::Local(r) => r.run(program, args).await,
            Self::Ssh(r) => r.run(program, args).await,
        }
    }

    async fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin: &[u8],
    ) -> Result<CommandOutput, BackendError> {
        match self {
            Self::Local(r) => r.run_with_stdin(program, args, stdin).await,
            Self::Ssh(r) => r.run_with_stdin(program, args, stdin).await,
        }
    }

    async fn read_file(&self, path: &Path) -> Result<Option<Vec<u8>>, BackendError> {
        match self {
            Self::Local(r) => r.read_file(path).await,
            Self::Ssh(r) => r.read_file(path).await,
        }
    }

    async fn write_file(
        &self,
        path: &Path,
        data: &[u8],
        perms_from: &Path,
    ) -> Result<(), BackendError> {
        match self {
            Self::Local(r) => r.write_file(path, data, perms_from).await,
            Self::Ssh(r) => r.write_file(path, data, perms_from).await,
        }
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), BackendError> {
        match self {
            Self::Local(r) => r.rename(from, to).await,
            Self::Ssh(r) => r.rename(from, to).await,
        }
    }

    async fn remove_file(&self, path: &Path) -> Result<(), BackendError> {
        match self {
            Self::Local(r) => r.remove_file(path).await,
            Self::Ssh(r) => r.remove_file(path).await,
        }
    }

    async fn canonicalize(&self, path: &Path) -> PathBuf {
        match self {
            Self::Local(r) => r.canonicalize(path).await,
            Self::Ssh(r) => r.canonicalize(path).await,
        }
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
