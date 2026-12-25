pub mod airvpn;
pub mod client;
pub mod error;
pub mod helper;
pub mod ipc;
pub mod profile;

pub const INTERFACE_NAME: &str = "eddie-rs0";
pub const MAX_IPC_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;
