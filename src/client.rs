use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::ipc::{self, Request, Response};
use crate::profile::WireGuardProfile;
use crate::{tr, trf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientStatus {
    pub interface_present: bool,
    pub handshake_recent: bool,
    pub degraded: bool,
    pub detail: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Client {
    socket_path: PathBuf,
}

impl Client {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn apply(
        &self,
        profile: WireGuardProfile,
        kill_switch: bool,
        keep_lan: bool,
        apps: Option<Vec<String>>,
        split: Option<Vec<String>>,
    ) -> Result<String> {
        match self.send(Request::Apply {
            profile: Box::new(profile),
            kill_switch,
            keep_lan,
            apps,
            split,
        })? {
            Response::Ok { message } => Ok(message),
            Response::Error { message, .. } => Err(Error::Helper(message)),
            _ => Err(Error::Ipc(tr!("unexpected response to Apply").into_owned())),
        }
    }

    pub fn remove(&self) -> Result<String> {
        match self.send(Request::Remove)? {
            Response::Ok { message } => Ok(message),
            Response::Error { message, .. } => Err(Error::Helper(message)),
            _ => Err(Error::Ipc(
                tr!("unexpected response to Remove").into_owned(),
            )),
        }
    }

    pub fn status(&self) -> Result<ClientStatus> {
        match self.send(Request::Status)? {
            Response::Status {
                interface_present,
                handshake_recent,
                degraded,
                detail,
            } => Ok(ClientStatus {
                interface_present,
                handshake_recent,
                degraded,
                detail,
            }),
            Response::Error { message, .. } => Err(Error::Helper(message)),
            _ => Err(Error::Ipc(
                tr!("unexpected response to Status").into_owned(),
            )),
        }
    }

    fn send(&self, request: Request) -> Result<Response> {
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|error| {
            Error::Ipc(trf!(
                "cannot connect to {0}: {1}",
                self.socket_path.display(),
                error
            ))
        })?;
        let timeout = Some(Duration::from_secs(30));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        ipc::send_request(&mut stream, &request)
    }
}
