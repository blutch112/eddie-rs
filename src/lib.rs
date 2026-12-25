pub mod airvpn;
pub mod apps;
pub mod cli;
pub mod client;
pub mod completions;
pub mod error;
pub mod helper;
pub mod i18n;
pub mod ipc;
pub mod logging;
pub mod profile;
pub mod selector;

pub const INTERFACE_NAME: &str = "eddie-rs0";
pub const MAX_IPC_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;
