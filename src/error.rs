use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("profil invalide : {0}")]
    Profile(String),
    #[error("IPC : {0}")]
    Ipc(String),
    #[error("helper : {0}")]
    Helper(String),
    #[error("configuration : {0}")]
    Config(String),
    #[error("AirVPN : {0}")]
    AirVpn(String),
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON : {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML : {0}")]
    Toml(#[from] toml::de::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
