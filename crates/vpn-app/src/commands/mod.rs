//! The `#[tauri::command]`s the UI calls, by what they act on.

mod accounts;
mod app_update;
mod cloud;
mod connection;
mod deploy;
mod device;
mod installs;
mod local;
mod migrate;
mod nodes;
mod pool;
mod protocols;
mod routing;
mod start;
mod update;
mod users;
mod workspace;

pub(crate) use accounts::*;
pub(crate) use app_update::*;
pub(crate) use cloud::*;
pub(crate) use connection::*;
pub(crate) use deploy::*;
pub(crate) use device::*;
pub(crate) use installs::*;
pub(crate) use local::*;
pub(crate) use migrate::*;
pub(crate) use nodes::*;
pub(crate) use pool::*;
pub(crate) use protocols::*;
pub(crate) use routing::*;
pub(crate) use start::*;
pub(crate) use update::*;
pub(crate) use users::*;
pub(crate) use workspace::*;
