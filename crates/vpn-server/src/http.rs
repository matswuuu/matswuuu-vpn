//! The HTTP API (see [`crate::api`] for the endpoints) and the subscription endpoint.

mod accounts;
mod auth;
mod connectors;
mod error;
mod helpers;
mod local_connectors;
mod nodes;
mod protocols;
mod routes;
mod server;
mod subscription;
mod traffic;
mod users;

pub use auth::Caller;
pub(crate) use connectors::apply as apply_connector;
pub use error::ApiErr;
pub(crate) use error::{protocol_of, ApiResult, OrNotFound};
pub(crate) use helpers::sorted_unique;
pub(crate) use nodes::check_node_spec;
pub use routes::{router, subscription_router};
pub use server::{Server, Shared};
pub(crate) use users::record_new_user;
