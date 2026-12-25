use std::ffi::CString;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use wait_timeout::ChildExt;

use crate::error::{Error, Result};
use crate::{tr, trf};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Program {
    Ip,
    Wg,
    Resolvectl,
    Nft,
}

impl Program {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Wg => "wg",
            Self::Resolvectl => "resolvectl",
            Self::Nft => "nft",
        }
    }

    fn candidates(self) -> &'static [&'static str] {
        match self {
            Self::Ip => &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
            Self::Wg => &["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg", "/sbin/wg"],
            Self::Resolvectl => &["/usr/bin/resolvectl", "/usr/sbin/resolvectl"],
            Self::Nft => &["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"],
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub fn successful() -> Self {
        Self {
            code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    pub fn failure(code: i32) -> Self {
        Self {
            code: Some(code),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }
}

pub trait CommandRunner {
    fn run(&self, program: Program, args: &[String], input: Option<&[u8]>)
        -> Result<CommandOutput>;
}

pub struct LinuxCommandRunner {
    ip: PathBuf,
    wg: PathBuf,
    resolvectl: PathBuf,
    nft: Option<PathBuf>,
}

impl LinuxCommandRunner {
    pub fn new() -> Result<Self> {
        Ok(Self {
            ip: find_executable(Program::Ip)?,
            wg: find_executable(Program::Wg)?,
            resolvectl: find_executable(Program::Resolvectl)?,
            nft: find_executable(Program::Nft).ok(),
        })
    }

    fn path(&self, program: Program) -> Result<&Path> {
        match program {
            Program::Ip => Ok(&self.ip),
            Program::Wg => Ok(&self.wg),
            Program::Resolvectl => Ok(&self.resolvectl),
            Program::Nft => self.nft.as_deref().ok_or_else(|| {
                Error::Helper(tr!("nft is only required for the Network Lock").into_owned())
            }),
        }
    }
}

impl CommandRunner for LinuxCommandRunner {
    fn run(
        &self,
        program: Program,
        args: &[String],
        input: Option<&[u8]>,
    ) -> Result<CommandOutput> {
        let mut command = Command::new(self.path(program)?);
        command
            .args(args)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .map_err(|error| Error::Helper(trf!("cannot start {0}: {1}", program.name(), error)))?;
        if let Some(input) = input {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| Error::Helper(trf!("stdin unavailable for {0}", program.name())))?;
            stdin.write_all(input)?;
        }

        match child.wait_timeout(COMMAND_TIMEOUT)? {
            Some(_) => {
                let output = child.wait_with_output()?;
                Ok(CommandOutput {
                    code: output.status.code(),
                    stdout: output.stdout,
                    stderr: output.stderr,
                })
            }
            None => {
                let _ = child.kill();
                let _ = child.wait();
                Err(Error::Helper(trf!(
                    "command {0} timed out after {1} s",
                    program.name(),
                    COMMAND_TIMEOUT.as_secs()
                )))
            }
        }
    }
}

fn find_executable(program: Program) -> Result<PathBuf> {
    for candidate in program.candidates() {
        let Ok(path) = fs::canonicalize(candidate) else {
            continue;
        };
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if metadata.is_file()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o022 == 0
            && metadata.permissions().mode() & 0o111 != 0
            && validate_root_ancestors(&path).is_ok()
        {
            return Ok(path);
        }
    }
    Err(Error::Helper(trf!(
        "executable {0} not found or not approved: root ownership, non-writable permissions and secure ancestors required",
        program.name()
    )))
}

pub fn validate_root_ancestors(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Config(
            tr!("an absolute path is required").into_owned(),
        ));
    }
    for ancestor in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)?;
        // Ownership rule: root or the effective uid, like the user-side
        // checks in airvpn/files.rs. The helper refuses to start unless it
        // runs as root, so this is identical to root-only ownership in
        // production; it also lets the tests run unprivileged. The
        // group/other-writability check is unchanged.
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || (metadata.uid() != 0 && metadata.uid() != current_uid())
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(Error::Config(trf!(
                "unapproved ancestor: {0} must be owned by root or the current user and not writable by group or others",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

pub fn is_root() -> bool {
    // SAFETY: geteuid takes no argument and has no prerequisite.
    unsafe { libc::geteuid() == 0 }
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid takes no argument and has no prerequisite.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    // SAFETY: ucred is a C structure that can be zero-initialized; getsockopt receives a
    // valid pointer and the exact size. The descriptor stays alive during the call.
    unsafe {
        let mut credentials: libc::ucred = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        );
        if result != 0 {
            return Err(Error::Ipc(trf!(
                "SO_PEERCRED failed: {0}",
                std::io::Error::last_os_error()
            )));
        }
        if length as usize != std::mem::size_of::<libc::ucred>() {
            return Err(Error::Ipc(
                tr!("unexpected SO_PEERCRED response size").into_owned(),
            ));
        }
        Ok(credentials.uid)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn peer_uid(_stream: &UnixStream) -> Result<u32> {
    Err(Error::Ipc(
        tr!("SO_PEERCRED is only available on Linux").into_owned(),
    ))
}

pub fn chown_root(path: &Path, gid: u32) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::Config(tr!("path contains a NUL byte").into_owned()))?;
    // SAFETY: the CString is NUL-terminated and stays alive during the call. The ancestors have
    // been validated as root non-writable before this call by the server.
    let result = unsafe { libc::chown(path.as_ptr(), 0, gid) };
    if result != 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Memory-only file, inherited by the `wg` process during `setconf`.
/// It never contains an on-disk copy of the private key.
pub struct MemoryFile {
    file: fs::File,
}

impl MemoryFile {
    pub fn new(data: &[u8]) -> Result<Self> {
        let name = CString::new("eddie-rs-wg").expect("static memfd name");
        // SAFETY: the name is a valid CString. Without MFD_CLOEXEC, the descriptor is
        // intentionally inherited by the only child spawned during its lifetime.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING) };
        if fd < 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: fd was just created and its ownership is transferred exactly once to File.
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        file.write_all(data)?;
        file.seek(SeekFrom::Start(0))?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        // SAFETY: fd is open on a memfd created with MFD_ALLOW_SEALING.
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == -1 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(Self { file })
    }

    pub fn path(&self) -> String {
        format!("/proc/self/fd/{}", self.file.as_raw_fd())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_credentials_match_current_user() {
        let (client, _server) = UnixStream::pair().expect("pair");
        assert_eq!(peer_uid(&client).expect("peer uid"), current_uid());
    }

    #[test]
    fn memory_file_is_readable_without_a_disk_path() {
        let file = MemoryFile::new(b"configuration secrete").expect("memfd");
        let path = file.path();
        assert!(path.starts_with("/proc/self/fd/"));
        assert_eq!(
            fs::read(path).expect("memfd read"),
            b"configuration secrete"
        );
    }
}
