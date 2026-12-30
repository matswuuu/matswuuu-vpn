//! `ru`: English template → translation, one file per area whose messages it translates.
//! `catalog_tests.rs` checks that every `tr!`/`text!` template has an entry here, with the same
//! placeholders, and that no entry is left over. A template used in several areas needs only
//! one entry.
mod api;
mod app;
mod app_update;
mod app_view;
mod blockcheck;
mod core;
mod server;
mod server_cloud;

pub(crate) static CATALOG: &[&[(&str, &str)]] = &[
    core::ENTRIES,
    api::ENTRIES,
    server::ENTRIES,
    server_cloud::ENTRIES,
    app::ENTRIES,
    app_update::ENTRIES,
    app_view::ENTRIES,
    blockcheck::ENTRIES,
];
