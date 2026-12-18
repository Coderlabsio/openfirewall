//! Process lifecycle: bind listeners, accept connections, reload, shut down.

mod admin;
mod connection;
mod listener;
mod proxy_protocol;
mod reloader;
mod run;
#[allow(clippy::module_inception)] // `server::server::Server` keeps one type per file.
mod server;
mod watcher;

pub use run::run;
pub use server::Server;
