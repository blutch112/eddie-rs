//! Error type with localized display.
//!
//! The `Display` implementation uses English source patterns translated at
//! runtime through the i18n catalog, so error prefixes follow the user's
//! language without changing the error values themselves.

use std::fmt;

use crate::trf;

#[derive(Debug)]
pub enum Error {
    Profile(String),
    Ipc(String),
    Helper(String),
    Config(String),
    AirVpn(String),
    Io(std::io::Error),
    Json(serde_json::Error),
    Toml(toml::de::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Profile(message) => write!(f, "{}", trf!("invalid profile: {0}", message)),
            Error::Ipc(message) => write!(f, "{}", trf!("IPC: {0}", message)),
            Error::Helper(message) => write!(f, "{}", trf!("helper: {0}", message)),
            Error::Config(message) => write!(f, "{}", trf!("configuration: {0}", message)),
            Error::AirVpn(message) => write!(f, "{}", trf!("AirVPN: {0}", message)),
            Error::Io(error) => write!(f, "{}", trf!("I/O: {0}", error)),
            Error::Json(error) => write!(f, "{}", trf!("JSON: {0}", error)),
            Error::Toml(error) => write!(f, "{}", trf!("TOML: {0}", error)),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Io(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Error::Json(error)
    }
}

impl From<toml::de::Error> for Error {
    fn from(error: toml::de::Error) -> Self {
        Error::Toml(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
