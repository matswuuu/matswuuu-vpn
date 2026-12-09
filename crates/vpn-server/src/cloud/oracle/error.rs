use vpn_i18n::tr;
/// An error OCI answered with.
#[derive(Debug, Clone)]
pub(super) struct OciError {
    pub(super) status: u16,
    pub(super) code: String,
    pub(super) message: String,
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            return f.write_str(&self.message);
        }
        f.write_str(&tr!(
            "Oracle Cloud: {} {}: {}",
            self.status,
            self.code,
            self.message
        ))
    }
}

impl OciError {
    pub(super) fn local(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            code: String::new(),
            message: message.into(),
        }
    }

    pub(super) fn not_found(&self) -> bool {
        self.status == 404
    }
}

/// Result with an OCI error.
pub(super) type OciResult<T> = Result<T, OciError>;

pub(super) fn text(e: OciError) -> String {
    e.to_string()
}
