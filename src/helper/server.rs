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
    chown_root, is_root, peer_uid, validate_root_ancestors, CommandRunner, LinuxCommandRunner,
};
use crate::helper::wireguard::WireGuardManager;
use crate::ipc::{self, Request, Response};

pub fn run(config: HelperConfig) -> Result<()> {
    if !is_root() {
        return Err(Error::Config(
            "eddie-rs-helper doit être exécuté en root".into(),
        ));
    }
    config.validate()?;
    let parent = config
        .socket_path()
        .parent()
        .ok_or_else(|| Error::Config("répertoire du socket absent".into()))?;
    fs::create_dir_all(parent)?;
    validate_root_ancestors(config.socket_path())?;
    let _instance = InstanceGuard::acquire(parent)?;
    let socket = SocketGuard::bind(&config)?;
    socket.listener.set_nonblocking(true)?;
    let state_path = parent.join("state.json");
    let manager = WireGuardManager::new(LinuxCommandRunner::new()?, state_path)?;

    let running = Arc::new(AtomicBool::new(true));
    let signal_running = Arc::clone(&running);
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    thread::spawn(move || {
        if signals.forever().next().is_some() {
            signal_running.store(false, Ordering::SeqCst);
        }
    });

    info!(path = %config.socket_path().display(), "helper eddie-rs à l’écoute");
    while running.load(Ordering::SeqCst) {
        match socket.listener.accept() {
            Ok((mut stream, _)) => {
                if let Err(error) = handle_connection(&mut stream, &config, &manager) {
                    warn!(%error, "erreur de traitement IPC");
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => {
                warn!(%error, "erreur accept IPC");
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
        write_response(stream, &Response::error("unauthorized", "UID non autorisé"))?;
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
                &Response::error("invalid_request", "JSON de requête invalide"),
            )?;
            return Ok(());
        }
    };
    info!(uid, command = request.name(), "requête IPC autorisée");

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
        } => match manager.apply_with_options(&profile, kill_switch, keep_lan) {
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
        if metadata.uid() != 0 || metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config(
                "helper.lock doit appartenir à root et être en 0600".into(),
            ));
        }
        // SAFETY: the descriptor is open and valid; flock retains no pointer.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Helper(format!(
                "impossible de verrouiller {} : {}",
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
            .ok_or_else(|| Error::Config("répertoire du socket absent".into()))?;
        fs::create_dir_all(parent)?;
        validate_root_ancestors(path)?;

        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(Error::Config(format!(
                        "refus de remplacer {} qui n’est pas un socket",
                        path.display()
                    )));
                }
                match UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(Error::Config(format!(
                            "un helper écoute déjà sur {}",
                            path.display()
                        )));
                    }
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?;
                    }
                    Err(error) => {
                        return Err(Error::Config(format!(
                            "état indéterminé du socket {} : {error} ; refus de le supprimer",
                            path.display()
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
            panic!("aucune commande système ne doit être appelée dans ce test");
        }
    }

    fn config(uid: u32) -> HelperConfig {
        toml::from_str(&format!(
            "socket_path = \"/run/eddie-rs/helper.sock\"\nsocket_gid = 0\nallowed_uids = [{uid}]\n"
        ))
        .expect("configuration")
    }

    #[test]
    fn second_helper_instance_is_refused() {
        let directory = tempfile::tempdir_in("/run").expect("tempdir root");
        let _first = InstanceGuard::acquire(directory.path()).expect("premier verrou");
        assert!(InstanceGuard::acquire(directory.path()).is_err());
    }

    #[test]
    fn refuse_non_socket_at_socket_path() {
        let directory = tempfile::tempdir_in("/run").expect("tempdir root");
        let path = directory.path().join("helper.sock");
        fs::write(&path, b"pas un socket").expect("fichier");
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
        let (client, mut server) = UnixStream::pair().expect("paire");
        let directory = tempfile::tempdir().expect("tempdir");
        let manager =
            WireGuardManager::new(NoSystem, directory.path().join("state.json")).expect("manager");
        handle_connection(&mut server, &config(unauthorized), &manager).expect("refus");
        let payload = ipc::read_message(&client).expect("réponse");
        let response: Response = serde_json::from_slice(&payload).expect("JSON");
        assert!(matches!(response, Response::Error { code, .. } if code == "unauthorized"));
    }

    #[test]
    fn malformed_json_is_rejected_without_system() {
        let (mut client, mut server) = UnixStream::pair().expect("paire");
        client.write_all(b"{json invalide}\n").expect("requête");
        let directory = tempfile::tempdir().expect("tempdir");
        let manager =
            WireGuardManager::new(NoSystem, directory.path().join("state.json")).expect("manager");
        handle_connection(&mut server, &config(current_uid()), &manager).expect("refus");
        let payload = ipc::read_message(&client).expect("réponse");
        let response: Response = serde_json::from_slice(&payload).expect("JSON");
        assert!(matches!(response, Response::Error { code, .. } if code == "invalid_request"));
    }
}
