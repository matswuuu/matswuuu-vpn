use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use vpn_api::runner::ssh_client::ConnectError;

use crate::api::{codes, ErrorBody, NodeProtocol};
use crate::nodes::NodeError;
use crate::state::NodeRecord;
/// An API error: a status and an [`ErrorBody`].
#[derive(Debug)]
pub struct ApiErr {
    pub status: StatusCode,
    pub body: Box<ErrorBody>,
}

impl ApiErr {
    pub(crate) fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: Box::new(ErrorBody {
                error: code.into(),
                message: message.into(),
                node: None,
                endpoint: None,
                fingerprint: None,
            }),
        }
    }

    pub(super) fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, codes::UNAUTHORIZED, message)
    }

    pub(super) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, codes::FORBIDDEN, message)
    }

    pub(crate) fn not_found(what: &str) -> Self {
        // Kept in English for matching by older clients (vpn-app checks it on old servers).
        if what == "endpoint" {
            return Self::new(
                StatusCode::NOT_FOUND,
                codes::NOT_FOUND,
                "endpoint not found",
            );
        }
        let what = match what {
            "account" => vpn_i18n::tr!("account"),
            "connector" => vpn_i18n::tr!("connector"),
            "DNS provider" => vpn_i18n::tr!("DNS provider"),
            "DNS record" => vpn_i18n::tr!("DNS record"),
            "local connector" => vpn_i18n::tr!("local connector"),
            "node" => vpn_i18n::tr!("node"),
            "protocol" => vpn_i18n::tr!("protocol"),
            "provider" => vpn_i18n::tr!("provider"),
            "routing" => vpn_i18n::tr!("routing"),
            "server" => vpn_i18n::tr!("server"),
            "subscription" => vpn_i18n::tr!("subscription"),
            "user" => vpn_i18n::tr!("user"),
            other => other.to_string(),
        };
        Self::new(
            StatusCode::NOT_FOUND,
            codes::NOT_FOUND,
            vpn_i18n::tr!("{what} not found"),
        )
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, codes::BAD_REQUEST, message)
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, codes::CONFLICT, message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        let message = message.into();
        eprintln!("vpn-server: internal error: {message}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL, message)
    }

    pub(crate) fn node(node: &NodeRecord, e: NodeError) -> Self {
        let (status, code, endpoint, fingerprint) = match &e {
            NodeError::Connect(ConnectError::UnknownHostKey {
                endpoint,
                fingerprint,
            }) => (
                StatusCode::CONFLICT,
                codes::UNKNOWN_HOST_KEY,
                Some(endpoint.clone()),
                Some(fingerprint.clone()),
            ),
            NodeError::Connect(ConnectError::HostKeyChanged {
                endpoint, actual, ..
            }) => (
                StatusCode::CONFLICT,
                codes::HOST_KEY_CHANGED,
                Some(endpoint.clone()),
                Some(actual.clone()),
            ),
            _ => (StatusCode::BAD_GATEWAY, codes::NODE_FAILED, None, None),
        };
        let mut err = Self::new(
            status,
            code,
            vpn_i18n::tr!("node {:?}: {e}", node.name, e = e),
        );
        err.body.node = Some(node.id.clone());
        err.body.endpoint = endpoint;
        err.body.fingerprint = fingerprint;
        err
    }

    /// What a non-admin may see of a node error: not how the node is reached.
    pub(super) fn for_caller(self, admin: bool) -> Self {
        let node_error = [
            codes::NODE_FAILED,
            codes::UNKNOWN_HOST_KEY,
            codes::HOST_KEY_CHANGED,
        ]
        .contains(&self.body.error.as_str());
        if admin || !node_error {
            return self;
        }
        eprintln!(
            "vpn-server: node error for a non-admin: {}",
            self.body.message
        );
        Self::new(
            StatusCode::BAD_GATEWAY,
            codes::NODE_FAILED,
            vpn_i18n::tr!(
                "the node could not be reached or refused the change; ask an admin of this server"
            ),
        )
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.status, Json(*self.body)).into_response()
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiErr>;

pub(crate) trait OrNotFound<T> {
    /// The value, or a 404 saying `what` was not found.
    fn or_404(self, what: &str) -> ApiResult<T>;
}

impl<T> OrNotFound<T> for Option<T> {
    fn or_404(self, what: &str) -> ApiResult<T> {
        self.ok_or_else(|| ApiErr::not_found(what))
    }
}

pub(crate) fn protocol_of(node: &NodeRecord, id: &str) -> ApiResult<NodeProtocol> {
    node.protocol(id).cloned().or_404("protocol")
}
