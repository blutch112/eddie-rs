use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::helper::system::validate_root_ancestors;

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
                "la configuration du helper doit être un fichier régulier".into(),
            ));
        }
        if metadata.uid() != 0 {
            return Err(Error::Config(
                "la configuration du helper doit appartenir à root".into(),
            ));
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(Error::Config(
                "la configuration du helper ne doit pas être modifiable par le groupe ou les autres"
                    .into(),
            ));
        }
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config("configuration trop volumineuse".into()));
        }
        let mut content = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut content)?;
        if content.len() > MAX_CONFIG_BYTES as usize {
            return Err(Error::Config("configuration trop volumineuse".into()));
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
                "socket_path doit être un chemin absolu normalisé finissant par helper.sock".into(),
            ));
        }
        if self.allowed_uids.len() != 1 {
            return Err(Error::Config(
                "allowed_uids doit contenir exactement un UID : le helper est dédié à un seul utilisateur"
                    .into(),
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
}
