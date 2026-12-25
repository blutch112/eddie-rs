//! Local cache of the AirVPN manifest and user node.
//!
//! `user.xml` contains the WireGuard private keys: it is stored as `0600`
//! in a `0700` directory and re-read with the same checks as the
//! credentials file. It is never logged or displayed.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::airvpn::files::{read_private_file, write_private_file};
use crate::error::{Error, Result};
use crate::trf;

pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_USER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    pub fn save_manifest(&self, xml: &str) -> Result<()> {
        if xml.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Config(trf!(
                "manifest too large for the cache (limit {0} bytes)",
                MAX_MANIFEST_BYTES
            )));
        }
        write_private_file(&self.dir.join("manifest.xml"), xml.as_bytes())
    }

    pub fn save_user(&self, xml: &Zeroizing<String>) -> Result<()> {
        if xml.len() > MAX_USER_BYTES {
            return Err(Error::Config(trf!(
                "user node too large for the cache (limit {0} bytes)",
                MAX_USER_BYTES
            )));
        }
        write_private_file(&self.dir.join("user.xml"), xml.as_bytes())
    }

    pub fn load_manifest(&self) -> Result<Zeroizing<String>> {
        read_private_file(&self.dir.join("manifest.xml"), MAX_MANIFEST_BYTES)
    }

    pub fn load_user(&self) -> Result<Zeroizing<String>> {
        read_private_file(&self.dir.join("user.xml"), MAX_USER_BYTES)
    }
}
