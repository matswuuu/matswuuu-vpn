//! `/cloud/...`: provider accounts, and the servers rented from them (see [`crate::api`]).
//!
//! Creating a server returns as soon as the provider has started it, with the admin user's
//! private key (shown only then; kept here only for the node, if one is added). A background task then waits for it to run, for its
//! first-boot script to report on the console, checks the protection over SSH with the
//! reported host key pinned, and adds the server as a node. These tasks pick up again when
//! the server restarts ([`resume`]).

mod delete;
mod firewall;
mod provider;
mod provision;
mod server;

use axum::Router;

pub(crate) use delete::spawn_delete;
pub(crate) use firewall::check_rules;
pub(crate) use provider::provider_failed;
pub use provision::resume;
pub(crate) use server::{launch, Launch};

use crate::http::Shared;
use crate::util::now;

pub fn routes() -> Router<Shared> {
    Router::new()
        .merge(provider::routes())
        .merge(server::routes())
        .merge(firewall::routes())
}

/// Lock for operations on cloud server `id`; separate from node locks.
pub(crate) fn cloud_lock_key(id: &str) -> String {
    format!("cloud:{id}")
}

pub(crate) fn check_name(what: &str, name: &str) -> crate::http::ApiResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(crate::http::ApiErr::bad_request(vpn_i18n::tr!(
            "{what} names are 1-63 letters, digits, '.', '_' and '-'"
        )))
    }
}
