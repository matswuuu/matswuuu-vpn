use vpn_i18n::tr;

/// An error EC2 answered with, or one of ours (`status` 0).
#[derive(Debug, Clone)]
pub(super) struct AwsError {
    pub(super) status: u16,
    /// e.g. `InvalidInstanceID.NotFound`.
    pub(super) code: String,
    pub(super) message: String,
}

impl std::fmt::Display for AwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            return f.write_str(&self.message);
        }
        f.write_str(&tr!("AWS: {} {}: {}", self.status, self.code, self.message))
    }
}

impl AwsError {
    pub(super) fn local(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            code: String::new(),
            message: message.into(),
        }
    }

    pub(super) fn is(&self, code: &str) -> bool {
        self.code == code
    }

    /// Whether AWS asked to slow down or was briefly unavailable: trying again may work.
    pub(super) fn busy(&self) -> bool {
        matches!(self.status, 500 | 502 | 503 | 504)
            || matches!(
                self.code.as_str(),
                "RequestLimitExceeded"
                    | "Throttling"
                    | "ThrottlingException"
                    | "InternalError"
                    | "InternalErrorException"
                    | "Unavailable"
            )
    }

    /// Whether the availability zone can't launch the instance type (now): another zone may.
    pub(super) fn zone_capacity(&self) -> bool {
        matches!(
            self.code.as_str(),
            "InsufficientInstanceCapacity" | "Unsupported"
        )
    }
}

/// Result with an AWS error.
pub(super) type AwsResult<T> = Result<T, AwsError>;

pub(super) fn text(e: AwsError) -> String {
    e.to_string()
}
