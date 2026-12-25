//! AirVPN credentials read from a `0600` file, never logged.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::airvpn::files::{read_private_file, write_private_file};
use crate::error::{Error, Result};

pub const MAX_CREDENTIALS_BYTES: usize = 4096;

#[derive(Clone)]
pub struct Credentials {
    pub login: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("login", &self.login.as_str())
            .field("password", &"<masqué>")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    login: String,
    password: String,
}

#[derive(Serialize)]
struct CredentialsRef<'a> {
    login: &'a str,
    password: &'a str,
}

/// Writes credentials with the same guarantees as the cache: regular file,
/// `O_NOFOLLOW`, random temporary name in `O_EXCL`, mode `0600`, atomic rename.
/// The TOML serializer handles escaping; the password is never logged.
pub fn write_credentials(path: &Path, login: &str, password: &str) -> Result<()> {
    if login.is_empty() || password.is_empty() {
        return Err(Error::Config(
            "login et mot de passe doivent être non vides".into(),
        ));
    }
    let content = toml::to_string(&CredentialsRef { login, password })
        .map_err(|error| Error::Config(format!("sérialisation des identifiants : {error}")))?;
    write_private_file(path, content.as_bytes())
}

pub fn read_credentials(path: &Path) -> Result<Credentials> {
    let content = read_private_file(path, MAX_CREDENTIALS_BYTES)?;
    let parsed: CredentialsFile = toml::from_str(&content).map_err(|_error| {
        // Include no detail from the TOML error: its rendering may contain
        // an excerpt of the offending line, hence the password.
        Error::Config(format!(
            "fichier d’identifiants TOML invalide ({})",
            path.display()
        ))
    })?;
    if parsed.login.is_empty() || parsed.password.is_empty() {
        return Err(Error::Config(format!(
            "login et password doivent être non vides dans {}",
            path.display()
        )));
    }
    Ok(Credentials {
        login: Zeroizing::new(parsed.login),
        password: Zeroizing::new(parsed.password),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airvpn::files::write_private_file;

    #[test]
    fn reads_valid_credentials() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("credentials.toml");
        write_private_file(&path, b"login = \"foo\"\npassword = \"bar\"\n").expect("écriture");
        let credentials = read_credentials(&path).expect("identifiants");
        assert_eq!(credentials.login.as_str(), "foo");
        assert_eq!(credentials.password.as_str(), "bar");
    }

    #[test]
    fn debug_masque_le_mot_de_passe() {
        let credentials = Credentials {
            login: Zeroizing::new("foo".to_string()),
            password: Zeroizing::new("mot-de-passe-secret".to_string()),
        };
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("mot-de-passe-secret"));
        assert!(debug.contains("<masqué>"));
    }

    #[test]
    fn rejects_empty_and_unknown_fields() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("credentials.toml");
        write_private_file(&path, b"login = \"\"\npassword = \"bar\"\n").expect("écriture");
        assert!(read_credentials(&path).is_err());
        write_private_file(
            &path,
            b"login = \"foo\"\npassword = \"bar\"\nother = \"x\"\n",
        )
        .expect("écriture");
        assert!(read_credentials(&path).is_err());
    }

    #[test]
    fn toml_error_does_not_leak_the_password() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("credentials.toml");
        write_private_file(
            &path,
            b"login = \"foo\"\npassword = \"mot-de-passe-secret\"\nligne invalide ===\n",
        )
        .expect("écriture");
        let error = read_credentials(&path).expect_err("TOML invalide");
        let message = error.to_string();
        assert!(
            !message.contains("mot-de-passe-secret"),
            "fuite : {message}"
        );
    }
}
