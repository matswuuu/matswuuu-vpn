//! `vpn-server`: one place that manages VPN nodes for several people.
//!
//! The server keeps a list of **nodes** (machines it reaches over SSH, or itself), the
//! **protocols** installed on each (xray, named xray instances, sing-box) and the
//! **protocol users** of each protocol. It has its own **accounts**, which log in with an API
//! key: admins manage everything, other accounts may use the nodes they were given access to.
//! A protocol user owned by an account is one of its **subscriptions**, and each account has
//! a subscription URL that VPN client apps import.
//!
//! Without the default `server` feature this crate only has [`api`], the HTTP API's types,
//! for clients such as the GUI. The `cloud` feature adds [`cloud`] without its routes: the
//! providers' clients and the first-boot script, for clients that rent servers themselves.

#[cfg(feature = "server")]
pub mod acme;
pub mod api;
// The HTTP API end to end, with fakes put in through `Server`'s `#[cfg(test)]` `with_*` methods.
#[cfg(all(test, feature = "server"))]
mod api_tests;
#[cfg(feature = "server")]
mod blockcheck;

#[cfg(feature = "cloud")]
pub mod cloud;
#[cfg(feature = "server")]
pub mod config;
pub mod cores;
#[cfg(feature = "server")]
pub mod daemon;
#[cfg(feature = "server")]
pub mod http;
#[cfg(feature = "server")]
pub mod maintenance;
#[cfg(feature = "server")]
pub mod migration;
#[cfg(feature = "server")]
pub mod nodes;
#[cfg(feature = "server")]
pub mod pool;
pub mod release;
#[cfg(feature = "server")]
pub mod routing;
#[cfg(feature = "server")]
pub mod secrets;
#[cfg(feature = "server")]
pub mod state;
#[cfg(feature = "server")]
pub mod tls;
#[cfg(feature = "server")]
pub mod traffic;
#[cfg(feature = "server")]
pub mod update;
#[cfg(feature = "cloud")]
pub mod util;
