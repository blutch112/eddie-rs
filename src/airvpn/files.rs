//! Reading and writing private files (credentials, configuration, cache).
//!
//! Common rules: regular file opened with `O_NOFOLLOW`, controlled owner,
//! restrictive permissions, size capped before reading, parent directory
//! owned by the user (or root for configuration) and not
//! writable by group or others. Writes use a temporary file with a random
//! name in `O_CREAT|O_EXCL|O_NOFOLLOW`, forced to `0600`,
//! then an atomic rename. An existing directory is never chmod-ed:
//! only a newly created directory is set to `0700`.
//!
//! Documented limitation: intermediate components of the parent path are
//! resolved by the kernel (a parent directory itself replaced by a
//! symbolic link remains possible for a local attacker who already has
//! write rights in the ancestors, which assumes prior compromise).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::{tr, trf};

// SAFETY: geteuid takes no argument and has no security prerequisite.
fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn check_parent_dir(dir: &Path, allow_root: bool) -> Result<()> {
    let metadata = fs::metadata(dir).map_err(|error| {
        Error::Config(trf!("cannot read directory {0}: {1}", dir.display(), error))
    })?;
    if !metadata.is_dir() {
        return Err(Error::Config(trf!("{0} is not a directory", dir.display())));
    }
    let owner_ok = metadata.uid() == euid() || (allow_root && metadata.uid() == 0);
    if !owner_ok {
        return Err(Error::Config(if allow_root {
            trf!(
                "directory {0} must be owned by the current user or root",
                dir.display()
            )
        } else {
            trf!(
                "directory {0} must be owned by the current user",
                dir.display()
            )
        }));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(Error::Config(trf!(
            "directory {0} is writable by group or others",
            dir.display()
        )));
    }
    Ok(())
}

fn read_bounded(file: fs::File, path: &Path, max_bytes: usize) -> Result<Zeroizing<String>> {
    // Zeroizing from the start of reading: even error paths destroy the
    // content by zeroizing it.
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(Error::Config(trf!(
            "{0} is too large (limit {1} bytes)",
            path.display(),
            max_bytes
        )));
    }
    // Validation by borrowing before conversion: no non-zeroized
    // plaintext copy on the error path.
    std::str::from_utf8(&bytes)
        .map_err(|_| Error::Config(trf!("{0} is not valid UTF-8", path.display())))?;
    Ok(Zeroizing::new(
        String::from_utf8(bytes.to_vec()).expect("UTF-8 validated by borrowing"),
    ))
}

/// Secret file (credentials, key cache): strict `0600` mode and
/// owner = current user.
pub fn read_private_file(path: &Path, max_bytes: usize) -> Result<Zeroizing<String>> {
    if let Some(parent) = path.parent() {
        check_parent_dir(parent, false)?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| Error::Config(trf!("cannot open {0}: {1}", path.display(), error)))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Config(trf!(
            "{0} must be a regular file",
            path.display()
        )));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(Error::Config(trf!(
            "{0} is too large (limit {1} bytes)",
            path.display(),
            max_bytes
        )));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Config(trf!(
            "permissions too open on {0}; run chmod 600",
            path.display()
        )));
    }
    if metadata.uid() != euid() {
        return Err(Error::Config(trf!(
            "{0} must be owned by the current user",
            path.display()
        )));
    }
    read_bounded(file, path, max_bytes)
}

/// Configuration file: no secret, but it controls the bootstrap URLs
/// and the trusted RSA key. Owner user or root,
/// no write for group and others, `O_NOFOLLOW`, bounded.
pub fn read_config_file(path: &Path, max_bytes: usize) -> Result<Zeroizing<String>> {
    if let Some(parent) = path.parent() {
        check_parent_dir(parent, true)?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| Error::Config(trf!("cannot open {0}: {1}", path.display(), error)))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Config(trf!(
            "{0} must be a regular file",
            path.display()
        )));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(Error::Config(trf!(
            "{0} is too large (limit {1} bytes)",
            path.display(),
            max_bytes
        )));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(Error::Config(trf!(
            "{0} is writable by group or others; fix the permissions",
            path.display()
        )));
    }
    if metadata.uid() != euid() && metadata.uid() != 0 {
        return Err(Error::Config(trf!(
            "{0} must be owned by the current user or root",
            path.display()
        )));
    }
    read_bounded(file, path, max_bytes)
}

pub fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Config(trf!("path has no parent directory: {0}", path.display())))?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        // Only a directory we just created is set to 0700.
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    check_parent_dir(parent, false)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| Error::Config(trf!("invalid file name: {0}", path.display())))?;
    let temporary = parent.join(format!(
        ".{}.{}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        // Forces 0600 and checks the actually opened file.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.uid() != euid() {
            return Err(Error::Config(
                tr!("unexpected temporary file (type or owner)").into_owned(),
            ));
        }
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        // rename does not follow symbolic links: a link target is
        // replaced itself, never followed.
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_round_trip_and_permission_checks() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("secret.toml");
        write_private_file(&path, b"login = \"foo\"\n").expect("write");
        let metadata = fs::metadata(&path).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let content = read_private_file(&path, 1024).expect("read");
        assert_eq!(content.as_str(), "login = \"foo\"\n");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = read_private_file(&path, 1024).expect_err("0644 refused");
        assert!(error.to_string().contains("chmod 600"));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let error = read_private_file(&path, 4).expect_err("size limit");
        assert!(error.to_string().contains("too large"));
    }

    #[test]
    fn rejects_symlinks() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("cible");
        write_private_file(&target, b"secret").expect("write");
        let link = directory.path().join("lien");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(read_private_file(&link, 1024).is_err());
        assert!(read_config_file(&link, 1024).is_err());
    }

    #[test]
    fn rejects_group_writable_parents_and_files() {
        let directory = tempfile::tempdir().expect("tempdir");
        let open_dir = directory.path().join("ouvert");
        fs::create_dir(&open_dir).expect("directory");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).expect("chmod");
        let path = open_dir.join("secret");
        assert!(write_private_file(&path, b"x").is_err());
        fs::write(&path, b"x").expect("direct write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(read_private_file(&path, 1024).is_err());
        assert!(read_config_file(&path, 1024).is_err());
    }

    #[test]
    fn config_file_accepts_0644_but_not_group_writable() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("airvpn.toml");
        fs::write(&path, "require_tls = true\n").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let content = read_config_file(&path, 1024).expect("0644 accepted");
        assert_eq!(content.as_str(), "require_tls = true\n");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).expect("chmod");
        assert!(read_config_file(&path, 1024).is_err());
    }

    #[test]
    fn write_does_not_chmod_existing_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let sub = directory.path().join("cache");
        fs::create_dir(&sub).expect("directory");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("chmod");
        let path = sub.join("manifest.xml");
        write_private_file(&path, b"<manifest/>").expect("write");
        // The pre-existing directory keeps its permissions.
        let mode = fs::metadata(&sub).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
            0o600
        );
    }
}
