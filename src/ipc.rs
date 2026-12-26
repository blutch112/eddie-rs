use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::profile::WireGuardProfile;
use crate::tr;
use crate::MAX_IPC_MESSAGE_BYTES;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Apply {
        // Boxed to keep the enum variants size-comparable (clippy
        // large_enum_variant); serde transparently handles the box.
        profile: Box<WireGuardProfile>,
        kill_switch: bool,
        #[serde(default)]
        keep_lan: bool,
        /// Application split tunneling: `None` is a full tunnel, `Some(list)`
        /// routes only the sockets of the listed process names (comm) through
        /// the tunnel. The root helper re-validates every name (charset,
        /// comm-length truncation, deduplication, cap) before arming the
        /// eBPF marking program.
        #[serde(default)]
        apps: Option<Vec<String>>,
        /// Inverse split tunneling (`connect --split`): `None` leaves the
        /// mode unchanged, `Some(list)` keeps the sockets of the listed
        /// process names (comm) on the direct connection while everything
        /// else uses the tunnel. Mutually exclusive with `apps`; the root
        /// helper re-validates the names exactly like for `apps`.
        #[serde(default)]
        split: Option<Vec<String>>,
    },
    Remove,
    Status,
}

impl Request {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Apply { .. } => "apply",
            Self::Remove => "remove",
            Self::Status => "status",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Ok {
        message: String,
    },
    Status {
        interface_present: bool,
        handshake_recent: bool,
        degraded: bool,
        detail: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

impl Response {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

pub fn send_request(stream: &mut UnixStream, request: &Request) -> Result<Response> {
    let payload = Zeroizing::new(serde_json::to_vec(request)?);
    write_message(stream, &payload)?;
    let response = read_message(stream)?;
    Ok(serde_json::from_slice(&response)?)
}

pub fn read_message(stream: &UnixStream) -> Result<Zeroizing<Vec<u8>>> {
    let clone = stream.try_clone()?;
    let limited = clone.take(MAX_IPC_MESSAGE_BYTES as u64 + 1);
    let mut reader = BufReader::new(limited);
    let mut bytes = Vec::new();
    reader.read_until(b'\n', &mut bytes)?;
    if bytes.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(Error::Ipc(tr!("message too large").into_owned()));
    }
    if !bytes.ends_with(b"\n") {
        return Err(Error::Ipc(
            tr!("incomplete message or missing newline").into_owned(),
        ));
    }
    bytes.pop();
    if bytes.is_empty() {
        return Err(Error::Ipc(tr!("empty message").into_owned()));
    }
    Ok(Zeroizing::new(bytes))
}

pub fn write_message(stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(Error::Ipc(tr!("invalid message size").into_owned()));
    }
    if payload.contains(&b'\n') {
        return Err(Error::Ipc(tr!("internal newline forbidden").into_owned()));
    }
    stream.write_all(payload)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn status_round_trip() {
        let (mut client, mut server) = UnixStream::pair().expect("Unix pair");
        let handle = thread::spawn(move || {
            let request = read_message(&server).expect("request");
            let request: Request = serde_json::from_slice(&request).expect("request JSON");
            assert!(matches!(request, Request::Status));
            let response = Zeroizing::new(
                serde_json::to_vec(&Response::Status {
                    interface_present: true,
                    handshake_recent: false,
                    degraded: false,
                    detail: None,
                })
                .expect("response JSON"),
            );
            write_message(&mut server, &response).expect("write");
        });

        let response = send_request(&mut client, &Request::Status).expect("response");
        assert!(matches!(
            response,
            Response::Status {
                interface_present: true,
                handshake_recent: false,
                ..
            }
        ));
        handle.join().expect("thread");
    }

    #[test]
    fn reject_oversized_message() {
        let (client, mut server) = UnixStream::pair().expect("Unix pair");
        let handle = thread::spawn(move || {
            let payload = vec![b'a'; MAX_IPC_MESSAGE_BYTES + 1];
            server.write_all(&payload).expect("write");
            server.write_all(b"\n").expect("newline");
        });
        assert!(read_message(&client).is_err());
        handle.join().expect("thread");
    }
}
