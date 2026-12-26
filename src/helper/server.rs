use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tracing::{info, warn};

use crate::error::{Error, Result};
use crate::helper::config::HelperConfig;
use crate::helper::system::{
    chown_root, current_uid, is_root, peer_uid, validate_root_ancestors, CommandRunner,
    LinuxCommandRunner,
};
use crate::helper::wireguard::WireGuardManager;
use crate::ipc::{self, Request, Response};
use crate::{tr, trf};

pub fn run(config: HelperConfig) -> Result<()> {
    if !is_root() {
        return Err(Error::Config(
            tr!("eddie-rs-helper must be run as root").into_owned(),
        ));
    }
    config.validate()?;
    let parent = config
        .socket_path()
        .parent()
        .ok_or_else(|| Error::Config(tr!("socket directory missing").into_owned()))?;
    fs::create_dir_all(parent)?;
    validate_root_ancestors(config.socket_path())?;
    let _instance = InstanceGuard::acquire(parent)?;
    let socket = SocketGuard::bind(&config)?;
    socket.listener.set_nonblocking(true)?;
    let state_path = parent.join("state.json");
    // The single dedicated UID, patched into the eBPF marking program so
    // only processes of the allowed user can be marked (issue #6).
    // `validate()` above guarantees exactly one entry.
    let allowed_uid = config.allowed_uid().ok_or_else(|| {
        Error::Config(
            tr!("allowed_uids must contain exactly one UID: the helper is dedicated to a single user")
                .into_owned(),
        )
    })?;
    let manager = WireGuardManager::new(LinuxCommandRunner::new()?, state_path, allowed_uid)?;

    let running = Arc::new(AtomicBool::new(true));
    let signal_running = Arc::clone(&running);
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    thread::spawn(move || {
        if signals.forever().next().is_some() {
            signal_running.store(false, Ordering::SeqCst);
        }
    });

    info!(path = %config.socket_path().display(), "eddie-rs helper listening");
    while running.load(Ordering::SeqCst) {
        match socket.listener.accept() {
            Ok((mut stream, _)) => {
                if let Err(error) = handle_connection(&mut stream, &config, &manager) {
                    warn!(%error, "IPC processing error");
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => {
                warn!(%error, "IPC accept error");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

fn handle_connection<R: CommandRunner>(
    stream: &mut UnixStream,
    config: &HelperConfig,
    manager: &WireGuardManager<R>,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let uid = peer_uid(stream)?;
    if !config.allows_uid(uid) {
        write_response(
            stream,
            &Response::error("unauthorized", tr!("UID not authorized").into_owned()),
        )?;
        return Ok(());
    }

    let payload = match ipc::read_message(stream) {
        Ok(payload) => payload,
        Err(error) => {
            write_response(
                stream,
                &Response::error("invalid_request", error.to_string()),
            )?;
            return Ok(());
        }
    };
    let request: Request = match serde_json::from_slice(&payload) {
        Ok(request) => request,
        Err(_) => {
            write_response(
                stream,
                &Response::error("invalid_request", tr!("invalid request JSON").into_owned()),
            )?;
            return Ok(());
        }
    };
    info!(uid, command = request.name(), "authorized IPC request");

    let response = match request {
        Request::Status => match manager.status() {
            Ok(status) => Response::Status {
                interface_present: status.interface_present,
                handshake_recent: status.handshake_recent,
                degraded: status.degraded,
                detail: status.detail,
            },
            Err(error) => Response::error("status_failed", error.to_string()),
        },
        Request::Remove => match manager.remove() {
            Ok(message) => Response::Ok { message },
            Err(error) => Response::error("remove_failed", error.to_string()),
        },
        Request::Apply {
            profile,
            kill_switch,
            keep_lan,
            apps,
            split,
        } => match manager.apply_with_options(&profile, kill_switch, keep_lan, &apps, &split) {
            Ok(message) => Response::Ok { message },
            Err(error) => Response::error("apply_failed", error.to_string()),
        },
    };
    write_response(stream, &response)
}

fn write_response(stream: &mut UnixStream, response: &Response) -> Result<()> {
    let payload = serde_json::to_vec(response)?;
    ipc::write_message(stream, &payload)
}

struct InstanceGuard {
    _file: fs::File,
}

impl InstanceGuard {
    fn acquire(parent: &Path) -> Result<Self> {
        let path = parent.join("helper.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let metadata = file.metadata()?;
        // Root or effective uid, like validate_root_ancestors(): identical
        // to root-only ownership in production (the helper always runs as
        // root there).
        if (metadata.uid() != 0 && metadata.uid() != current_uid())
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Config(
                tr!("helper.lock must be owned by root or the current user and have mode 0600")
                    .into_owned(),
            ));
        }
        // SAFETY: the descriptor is open and valid; flock retains no pointer.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Helper(trf!(
                "cannot lock {0}: {1}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { _file: file })
    }
}

struct SocketGuard {
    listener: UnixListener,
    path: PathBuf,
    inode: u64,
}

impl SocketGuard {
    fn bind(config: &HelperConfig) -> Result<Self> {
        let path = config.socket_path();
        let parent = path
            .parent()
            .ok_or_else(|| Error::Config(tr!("socket directory missing").into_owned()))?;
        fs::create_dir_all(parent)?;
        validate_root_ancestors(path)?;

        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(Error::Config(trf!(
                        "refusing to replace {0} which is not a socket",
                        path.display()
                    )));
                }
                match UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(Error::Config(trf!(
                            "a helper is already listening on {0}",
                            path.display()
                        )));
                    }
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?;
                    }
                    Err(error) => {
                        return Err(Error::Config(trf!(
                            "undetermined state of socket {0}: {1}; refusing to remove it",
                            path.display(),
                            error
                        )));
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io(error)),
        }

        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        chown_root(path, config.socket_gid())?;
        let inode = fs::metadata(path)?.ino();
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            inode,
        })
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket() && metadata.ino() == self.inode {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::helper::system::{current_uid, CommandOutput, Program};

    struct NoSystem;

    impl CommandRunner for NoSystem {
        fn run(
            &self,
            _program: Program,
            _args: &[String],
            _input: Option<&[u8]>,
        ) -> Result<CommandOutput> {
            panic!("no system command may be called in this test");
        }
    }

    /// Helper validations require ancestors owned by the helper user (root
    /// in production) and not group/other writable: $HOME satisfies this for
    /// both root (Podman) and regular users (CI runners).
    fn test_dir() -> tempfile::TempDir {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/"));
        tempfile::tempdir_in(home).expect("tempdir in home")
    }

    fn config(uid: u32) -> HelperConfig {
        toml::from_str(&format!(
            "socket_path = \"/run/eddie-rs/helper.sock\"\nsocket_gid = 0\nallowed_uids = [{uid}]\n"
        ))
        .expect("configuration")
    }

    #[test]
    fn second_helper_instance_is_refused() {
        let directory = test_dir();
        let _first = InstanceGuard::acquire(directory.path()).expect("first lock");
        assert!(InstanceGuard::acquire(directory.path()).is_err());
    }

    #[test]
    fn refuse_non_socket_at_socket_path() {
        let directory = test_dir();
        let path = directory.path().join("helper.sock");
        fs::write(&path, b"pas un socket").expect("file");
        let config: HelperConfig = toml::from_str(&format!(
            "socket_path = {:?}\nsocket_gid = 0\nallowed_uids = [0]\n",
            path
        ))
        .expect("configuration");
        assert!(SocketGuard::bind(&config).is_err());
    }

    #[test]
    fn unauthorized_uid_is_rejected_before_system_or_request_parsing() {
        let unauthorized = if current_uid() == 0 { 1000 } else { 0 };
        let (client, mut server) = UnixStream::pair().expect("pair");
        let directory = tempfile::tempdir().expect("tempdir");
        let manager =
            WireGuardManager::new(NoSystem, directory.path().join("state.json"), current_uid())
                .expect("manager");
        handle_connection(&mut server, &config(unauthorized), &manager).expect("refusal");
        let payload = ipc::read_message(&client).expect("response");
        let response: Response = serde_json::from_slice(&payload).expect("JSON");
        assert!(matches!(response, Response::Error { code, .. } if code == "unauthorized"));
    }

    #[test]
    fn malformed_json_is_rejected_without_system() {
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        client.write_all(b"{json invalide}\n").expect("request");
        let directory = tempfile::tempdir().expect("tempdir");
        let manager =
            WireGuardManager::new(NoSystem, directory.path().join("state.json"), current_uid())
                .expect("manager");
        handle_connection(&mut server, &config(current_uid()), &manager).expect("refusal");
        let payload = ipc::read_message(&client).expect("response");
        let response: Response = serde_json::from_slice(&payload).expect("JSON");
        assert!(matches!(response, Response::Error { code, .. } if code == "invalid_request"));
    }
}
