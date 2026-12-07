use thiserror::Error;
use vpn_i18n::tr;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("{}", tr!("unsupported: {0}", .0))]
    Unsupported(String),
    #[error("{}", tr!("command `{program}` failed (code {code:?}): {stderr}"))]
    CommandFailed {
        program: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("{}", tr!("backend `{backend}` is not installed"))]
    NotInstalled { backend: &'static str },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{}", tr!("config error: {0}", .0))]
    Config(String),
}

/// A [`BackendError::Config`] with `msg`.
pub(crate) fn config_err(msg: impl Into<String>) -> BackendError {
    BackendError::Config(msg.into())
}
