//! What the web UI renders: the saved logins and the open vpn-server, built from the store and
//! the server's snapshot. Everything is addressed by id; the UI filters and selects itself.

mod build;
mod session;
mod shown;
mod types;

pub use build::*;
pub use session::Session;
pub use shown::Shown;
pub use types::*;

#[cfg(test)]
pub(crate) mod tests;
