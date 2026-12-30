//! Cross-platform GUI for matswuuu-vpn: a client of `vpn-server`, which keeps the nodes, their
//! protocols and users, and the accounts. Through it the app installs xray / sing-box on
//! nodes, manages their users and chains nodes with connectors; it also sets up new
//! vpn-servers over SSH. A Tauri app: this crate is the backend, `ui/` the React frontend.
//!
//! Every command returns the new [`AppView`] (inside a [`Done`]) or a [`CmdError`]. An
//! unknown host key or certificate comes back as [`CmdError::Trust`]: the UI asks the user,
//! calls [`trust`], and retries the command.

mod app;
mod app_update;
mod blockcheck;
mod cloud;
mod commands;
mod cores;
mod forms;
mod ipcheck;
mod logs;
mod net;
mod ops;
mod progress;
mod qr;
mod releases;
mod remote;
mod run;
mod startup;
pub mod store;
mod templates;
mod trace;
pub mod tunnel;
mod view;
#[cfg(target_os = "android")]
mod widget;

use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use vpn_api::runner::ssh_client::ConnectError;

use crate::ops::OpError;
use crate::remote::RemoteError;
use crate::view::AppView;

pub use crate::app_update::APP_UPDATE_EVENT;
pub use crate::progress::{ProgressEvent, PROGRESS_EVENT};
pub use run::run;
pub use startup::{ConnectorTemplate, InitData, Template, Templates};

pub(crate) use app::App;
pub(crate) use commands::*;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A port number, 1-65535.
fn parse_port(s: &str) -> Option<u16> {
    s.parse().ok().filter(|p| *p != 0)
}

/// What the user is asked to trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustKind {
    /// The SSH host key of a machine vpn-server is being set up on.
    Ssh,
    /// The SSH host key of a vpn-server node (stored on the server).
    Node,
    /// A vpn-server's TLS certificate.
    Cert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CmdError {
    /// Ask the user to trust `fingerprint`, then retry.
    Trust {
        trust: TrustKind,
        endpoint: String,
        fingerprint: String,
        /// The node, for [`TrustKind::Node`].
        node: Option<String>,
    },
    Failed {
        message: String,
    },
}

impl From<OpError> for CmdError {
    fn from(e: OpError) -> Self {
        match e {
            OpError::Connect(ConnectError::UnknownHostKey {
                endpoint,
                fingerprint,
            }) => Self::Trust {
                trust: TrustKind::Ssh,
                endpoint,
                fingerprint,
                node: None,
            },
            OpError::NodeHostKey {
                node,
                endpoint,
                fingerprint,
            } => Self::Trust {
                trust: TrustKind::Node,
                endpoint,
                fingerprint,
                node: Some(node),
            },
            OpError::UnknownCert {
                endpoint,
                fingerprint,
            } => Self::Trust {
                trust: TrustKind::Cert,
                endpoint,
                fingerprint,
                node: None,
            },
            other => {
                let message = other.to_string();
                logs::error(&message);
                Self::Failed { message }
            }
        }
    }
}

impl From<RemoteError> for CmdError {
    fn from(e: RemoteError) -> Self {
        OpError::from(e).into()
    }
}

impl From<String> for CmdError {
    fn from(message: String) -> Self {
        logs::error(&message);
        Self::Failed { message }
    }
}

impl From<&str> for CmdError {
    fn from(message: &str) -> Self {
        logs::error(message);
        Self::Failed {
            message: message.into(),
        }
    }
}

type CmdResult<T> = Result<T, CmdError>;

/// A finished command: the new state, its result, and what to tell the user. `error` is set
/// when the change was made but something after it failed (e.g. reloading).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Done<T> {
    pub view: AppView,
    pub value: T,
    pub info: Option<String>,
    pub error: Option<String>,
}

/// Desktop: run as the privileged helper that keeps a connection up (see [`tunnel::helper`]),
/// when the binary was started with [`HELPER_ARG`] first. Returns the exit code.
#[cfg(desktop)]
pub fn tunnel_helper(args: &[String]) -> i32 {
    tunnel::helper::main(args)
}

#[cfg(desktop)]
pub use tunnel::helper::HELPER_ARG;

/// Windows: install an update downloaded for the installer before the app starts; `true` when
/// the installer runs (and starts the new version), so the app should exit.
#[cfg(windows)]
pub fn install_pending_update() -> bool {
    app_update::install_pending_at_start()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_ask_for_trust() {
        let e: CmdError = OpError::NodeHostKey {
            node: "n1".into(),
            endpoint: "203.0.113.10:22".into(),
            fingerprint: "SHA256:x".into(),
        }
        .into();
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({
                "kind": "trust",
                "trust": "node",
                "endpoint": "203.0.113.10:22",
                "fingerprint": "SHA256:x",
                "node": "n1",
            })
        );
        let e: CmdError = RemoteError::UnknownCert {
            endpoint: "h:8443".into(),
            fingerprint: "SHA256:y".into(),
        }
        .into();
        assert!(matches!(
            e,
            CmdError::Trust {
                trust: TrustKind::Cert,
                ..
            }
        ));
        let e: CmdError = "nope".into();
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({ "kind": "failed", "message": "nope" })
        );
    }
}
