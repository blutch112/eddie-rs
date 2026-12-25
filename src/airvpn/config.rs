//! AirVPN client configuration (TOML file, safe default values).
//!
//! The file controls the bootstrap URLs and the trusted RSA key: it is
//! read with `O_NOFOLLOW`, owned by user or root, with no write permission
//! for group or others, and with a bounded size.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rsa::RsaPublicKey;
use serde::Deserialize;

use crate::airvpn::build::IpLayer;
use crate::airvpn::crypto::{self, AIRVPN_RSA_EXPONENT_B64, AIRVPN_RSA_MODULUS_B64};
use crate::airvpn::files::read_config_file;
use crate::airvpn::DEFAULT_BOOTSTRAP_URLS;
use crate::error::{Error, Result};
use crate::{tr, trf};

pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 20;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    credentials_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    bootstrap_urls: Option<Vec<String>>,
    key: Option<String>,
    require_tls: Option<bool>,
    skip_connect_check: Option<bool>,
    timeout_secs: Option<u64>,
    max_response_bytes: Option<usize>,
    entry_ip_layer: Option<String>,
    mtu: Option<u16>,
    /// Client identifier sent to the bootstrap (`software`). Default: eddie-rs_<version>.
    software: Option<String>,
    /// Protocol version sent to the bootstrap (`version`).
    /// Default: "305" (Eddie 2.27.3 protocol), required by the AirVPN server.
    version: Option<String>,
    rsa_modulus: Option<String>,
    rsa_exponent: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub credentials_file: PathBuf,
    pub cache_dir: PathBuf,
    pub bootstrap_urls: Vec<String>,
    pub key: Option<String>,
    pub require_tls: bool,
    /// Explicitly disables the `act=connect` check (default: false,
    /// i.e. blocking failure). To be reserved for offline troubleshooting.
    pub skip_connect_check: bool,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub entry_ip_layer: IpLayer,
    pub mtu: Option<u16>,
    pub software: Option<String>,
    pub version: Option<String>,
    rsa_modulus: Option<String>,
    rsa_exponent: Option<String>,
}

impl Config {
    /// Loads the configuration; an absent file gives the default values
    /// (paths derived from the configuration file's directory).
    pub fn load(path: &Path) -> Result<Self> {
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        // symlink_metadata also detects a broken symlink, which must not
        // be silently ignored as an absent file.
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Self::from_file(FileConfig::default(), base)
            }
            Err(error) => {
                return Err(Error::Config(trf!(
                    "cannot read {0}: {1}",
                    path.display(),
                    error
                )))
            }
        }
        let content = read_config_file(path, MAX_CONFIG_BYTES)?;
        let file: FileConfig = toml::from_str(&content).map_err(|error| {
            // message() alone, without the full rendering that quotes the source line.
            Error::Config(trf!(
                "invalid configuration {0}: {1}",
                path.display(),
                error.message()
            ))
        })?;
        Self::from_file(file, base)
    }

    fn from_file(file: FileConfig, base: &Path) -> Result<Self> {
        let (rsa_modulus, rsa_exponent) = match (file.rsa_modulus, file.rsa_exponent) {
            (Some(modulus), Some(exponent)) => (Some(modulus), Some(exponent)),
            (None, None) => (None, None),
            _ => {
                return Err(Error::Config(
                    tr!("rsa_modulus and rsa_exponent must be set together").into_owned(),
                ))
            }
        };
        let entry_ip_layer = match file.entry_ip_layer.as_deref() {
            Some(value) => value.parse::<IpLayer>().map_err(Error::Config)?,
            None => IpLayer::default(),
        };
        let timeout_secs = file
            .timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, 120);
        let max_response_bytes = file
            .max_response_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
            .clamp(4096, MAX_RESPONSE_BYTES_LIMIT);
        let bootstrap_urls = file.bootstrap_urls.unwrap_or_else(|| {
            DEFAULT_BOOTSTRAP_URLS
                .iter()
                .map(|url| (*url).to_string())
                .collect()
        });
        if bootstrap_urls.is_empty() {
            return Err(Error::Config(
                tr!("bootstrap_urls cannot be empty").into_owned(),
            ));
        }
        for url in &bootstrap_urls {
            crate::airvpn::transport::check_url_scheme(url)?;
        }
        let config = Self {
            credentials_file: file
                .credentials_file
                .unwrap_or_else(|| base.join("airvpn-credentials.toml")),
            cache_dir: file.cache_dir.unwrap_or_else(|| base.join("cache")),
            bootstrap_urls,
            key: file.key,
            require_tls: file.require_tls.unwrap_or(false),
            skip_connect_check: file.skip_connect_check.unwrap_or(false),
            timeout: Duration::from_secs(timeout_secs),
            max_response_bytes,
            entry_ip_layer,
            mtu: file.mtu,
            software: file.software,
            version: file.version,
            rsa_modulus,
            rsa_exponent,
        };
        // Validates the key at load time to fail early and clearly.
        config.public_key()?;
        Ok(config)
    }

    /// Public key used to wrap session keys: the one from the
    /// configuration if provided (manual RSA-4096 rotation), otherwise the
    /// AirVPN key pinned in the binary. A rotation proposed by the
    /// remote manifest is always refused (see `check_rsa_rotation`).
    pub fn public_key(&self) -> Result<RsaPublicKey> {
        match (&self.rsa_modulus, &self.rsa_exponent) {
            (Some(modulus), Some(exponent)) => crypto::public_key_from_base64(modulus, exponent),
            _ => crypto::pinned_public_key(),
        }
    }

    pub fn expected_rsa_modulus_b64(&self) -> &str {
        self.rsa_modulus
            .as_deref()
            .unwrap_or(AIRVPN_RSA_MODULUS_B64)
    }

    pub fn expected_rsa_exponent_b64(&self) -> &str {
        self.rsa_exponent
            .as_deref()
            .unwrap_or(AIRVPN_RSA_EXPONENT_B64)
    }
}

/// Sets (or clears, when `key` is `None`) the default WireGuard key in the
/// configuration file, preserving all other settings and comments.
/// The file is rewritten with the same protections as the credentials:
/// mode 0600, no symlink following, atomic rename.
pub fn set_default_key(path: &Path, key: Option<&str>) -> Result<()> {
    let content = match fs::symlink_metadata(path) {
        Ok(_) => read_config_file(path, MAX_CONFIG_BYTES).map(|content| content.to_string())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(Error::Config(trf!(
                "cannot inspect {0}: {1}",
                path.display(),
                error
            )))
        }
    };
    let mut document = content
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| Error::Config(trf!("invalid TOML in {0}: {1}", path.display(), error)))?;
    match key {
        Some(key) => document["key"] = toml_edit::value(key),
        None => {
            document.remove("key");
        }
    }
    crate::airvpn::files::write_private_file(path, document.to_string().as_bytes())
}

#[cfg(test)]
impl Config {
    /// Direct configuration for tests with mock (mock's RSA-4096 key).
    pub(crate) fn test_config(
        bootstrap_urls: Vec<String>,
        rsa_modulus: String,
        rsa_exponent: String,
    ) -> Self {
        Self {
            credentials_file: PathBuf::from("/dev/null"),
            cache_dir: PathBuf::from("/tmp/eddie-rs-test-cache"),
            bootstrap_urls,
            key: None,
            require_tls: false,
            skip_connect_check: false,
            timeout: Duration::from_secs(5),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            entry_ip_layer: IpLayer::default(),
            mtu: None,
            software: None,
            version: None,
            rsa_modulus: Some(rsa_modulus),
            rsa_exponent: Some(rsa_exponent),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    #[test]
    fn defaults_are_safe() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("airvpn.toml");
        let config = Config::load(&path).expect("defaults");
        assert!(!config.require_tls);
        assert!(!config.skip_connect_check);
        assert_eq!(config.bootstrap_urls.len(), DEFAULT_BOOTSTRAP_URLS.len());
        assert_eq!(config.entry_ip_layer, IpLayer::Ipv4Ipv6);
        assert_eq!(
            config.credentials_file,
            directory.path().join("airvpn-credentials.toml")
        );
        assert_eq!(config.public_key().expect("key").size(), 512);
    }

    #[test]
    fn rejects_unknown_fields_and_bad_urls() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("airvpn.toml");
        fs::write(&path, "inconnu = true\n").expect("write");
        assert!(Config::load(&path).is_err());
        fs::write(&path, "bootstrap_urls = [\"ftp://example.com\"]\n").expect("write");
        assert!(Config::load(&path).is_err());
        fs::write(&path, "rsa_modulus = \"AAAA\"\n").expect("write");
        assert!(Config::load(&path).is_err());
        // The old automatic rotation option has been removed.
        fs::write(&path, "allow_manifest_key_rotation = true\n").expect("write");
        assert!(Config::load(&path).is_err());
        fs::write(&path, "entry_ip_layer = \"ipv6-only\"\nmtu = 1320\n").expect("write");
        let config = Config::load(&path).expect("valid configuration");
        assert_eq!(config.entry_ip_layer, IpLayer::Ipv6Only);
        assert_eq!(config.mtu, Some(1320));
    }

    #[test]
    fn rejects_symlink_and_group_writable_config() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("cible.toml");
        fs::write(&target, "").expect("write");
        let link = directory.path().join("airvpn.toml");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(Config::load(&link).is_err());

        fs::remove_file(&link).expect("removal");
        fs::write(&link, "").expect("write");
        fs::set_permissions(&link, fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(Config::load(&link).is_err());
    }
}
