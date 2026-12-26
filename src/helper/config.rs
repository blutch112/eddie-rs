use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::helper::system::{current_uid, validate_root_ancestors};
use crate::tr;

const MAX_CONFIG_BYTES: u64 = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperConfig {
    socket_path: PathBuf,
    socket_gid: u32,
    allowed_uids: Vec<u32>,
}

impl HelperConfig {
    pub fn load(path: &Path) -> Result<Self> {
        validate_root_ancestors(path)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(Error::Config(
                tr!("the helper configuration must be a regular file").into_owned(),
            ));
        }
        // Root or effective uid, like validate_root_ancestors(): identical
        // to root-only ownership in production (the helper always runs as
        // root there).
        if metadata.uid() != 0 && metadata.uid() != current_uid() {
            return Err(Error::Config(
                tr!("the helper configuration must be owned by root or the current user")
                    .into_owned(),
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(Error::Config(
                tr!("the helper configuration must not be writable by group or others")
                    .into_owned(),
            ));
        }
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config(tr!("configuration too large").into_owned()));
        }
        let mut content = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut content)?;
        if content.len() > MAX_CONFIG_BYTES as usize {
            return Err(Error::Config(tr!("configuration too large").into_owned()));
        }
        let config: Self = toml::from_str(&content)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.socket_path.is_absolute()
            || self.socket_path.file_name().and_then(|name| name.to_str()) != Some("helper.sock")
            || self
                .socket_path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::Config(
                tr!("socket_path must be a normalized absolute path ending in helper.sock")
                    .into_owned(),
            ));
        }
        if self.allowed_uids.len() != 1 {
            return Err(Error::Config(
                tr!("allowed_uids must contain exactly one UID: the helper is dedicated to a single user")
                    .into_owned(),
            ));
        }
        Ok(())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn socket_gid(&self) -> u32 {
        self.socket_gid
    }

    pub fn allows_uid(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }

    /// The single UID this helper is dedicated to, or `None` when the
    /// configuration is invalid. `validate()` guarantees exactly one entry;
    /// the eBPF marking program patches this UID into its bytecode so only
    /// processes of the allowed user can be marked (issue #6).
    pub fn allowed_uid(&self) -> Option<u32> {
        (self.allowed_uids.len() == 1).then(|| self.allowed_uids[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> HelperConfig {
        HelperConfig {
            socket_path: PathBuf::from("/run/eddie-rs/helper.sock"),
            socket_gid: 1000,
            allowed_uids: vec![1000],
        }
    }

    #[test]
    fn fail_closed_without_exactly_one_user() {
        let mut empty = config();
        empty.allowed_uids.clear();
        assert!(empty.validate().is_err());

        let mut multiple = config();
        multiple.allowed_uids = vec![1000, 1001];
        assert!(multiple.validate().is_err());
    }

    #[test]
    fn reject_relative_socket() {
        let mut relative = config();
        relative.socket_path = PathBuf::from("relative/helper.sock");
        assert!(relative.validate().is_err());
    }

    #[test]
    fn allowed_uid_returns_the_single_dedicated_uid() {
        assert_eq!(config().allowed_uid(), Some(1000));
        let mut empty = config();
        empty.allowed_uids.clear();
        assert_eq!(empty.allowed_uid(), None);
        let mut multiple = config();
        multiple.allowed_uids = vec![1000, 1001];
        assert_eq!(multiple.allowed_uid(), None);
    }
}
