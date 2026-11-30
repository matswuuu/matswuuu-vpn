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

/// A [`BackendError::Config`] with `msg`.
pub(crate) fn config_err(msg: impl Into<String>) -> BackendError {
    BackendError::Config(msg.into())
}
