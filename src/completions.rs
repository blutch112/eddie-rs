//! Installation of shell completion scripts.
//!
//! Target directories vary between distributions; candidates are probed in
//! order and the first existing directory wins. System-wide installation
//! requires root (the CLI re-execs through `sudo` when needed); `--user`
//! installation needs no privileges.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use clap_complete::Shell;

use crate::error::{Error, Result};
use crate::trf;

/// Canonical shell name for messages.
pub fn shell_name(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => "bash",
        Shell::Zsh => "zsh",
        Shell::Fish => "fish",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    System,
    User,
}

/// Environment-dependent paths, injectable for tests.
pub struct Env {
    pub home: PathBuf,
    pub xdg_data_home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
}

impl Env {
    pub fn detect() -> Self {
        Self {
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default(),
            xdg_data_home: std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        }
    }

    fn data_home(&self) -> PathBuf {
        self.xdg_data_home
            .clone()
            .unwrap_or_else(|| self.home.join(".local/share"))
    }

    fn config_home(&self) -> PathBuf {
        self.xdg_config_home
            .clone()
            .unwrap_or_else(|| self.home.join(".config"))
    }
}

pub struct InstallReport {
    pub path: PathBuf,
    /// Extra step the user must perform (e.g. zsh `fpath` configuration).
    pub note: Option<String>,
}

/// Candidate directories per shell and scope, in decreasing priority.
/// Distribution variants are handled by probing several standard locations.
fn candidates(shell: Shell, scope: Scope, env: &Env) -> (Vec<PathBuf>, String, Option<String>) {
    match (shell, scope) {
        (Shell::Bash, Scope::System) => (
            vec![
                PathBuf::from("/usr/share/bash-completion/completions"),
                PathBuf::from("/etc/bash_completion.d"),
            ],
            "eddie-rs".into(),
            None,
        ),
        (Shell::Bash, Scope::User) => (
            vec![env.data_home().join("bash-completion/completions")],
            "eddie-rs".into(),
            None,
        ),
        (Shell::Zsh, Scope::System) => (
            vec![
                PathBuf::from("/usr/share/zsh/site-functions"),
                PathBuf::from("/usr/local/share/zsh/site-functions"),
            ],
            "_eddie-rs".into(),
            None,
        ),
        (Shell::Zsh, Scope::User) => (
            vec![env.home.join(".zfunc")],
            "_eddie-rs".into(),
            Some("add `fpath=(~/.zfunc $fpath)` before `compinit` in ~/.zshrc".into()),
        ),
        (Shell::Fish, Scope::System) => (
            vec![
                PathBuf::from("/usr/share/fish/vendor_completions.d"),
                PathBuf::from("/etc/fish/completions"),
            ],
            "eddie-rs.fish".into(),
            None,
        ),
        (Shell::Fish, Scope::User) => (
            vec![env.config_home().join("fish/completions")],
            "eddie-rs.fish".into(),
            None,
        ),
        _ => unreachable!("clap_complete::Shell is limited to bash, zsh and fish here"),
    }
}

fn pick_directory(candidates: &[PathBuf], create: bool) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|dir| dir.is_dir())
        .cloned()
        .or_else(|| {
            if create {
                candidates.first().cloned()
            } else {
                None
            }
        })
}

/// Installs a generated completion script and returns the installed path.
pub fn install(shell: Shell, scope: Scope, script: &[u8], env: &Env) -> Result<InstallReport> {
    let (directories, file_name, note) = candidates(shell, scope, env);
    let directory = pick_directory(&directories, scope == Scope::User).ok_or_else(|| {
        Error::Config(trf!(
            "no completion directory found for {0}; checked: {1}",
            shell_name(shell),
            directories
                .iter()
                .map(|dir| dir.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    if scope == Scope::User {
        std::fs::create_dir_all(&directory)?;
    }
    let path = directory.join(&file_name);
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    tracing::info!(path = %path.display(), ?shell, "completion script installed");
    Ok(InstallReport { path, note })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn fake_env(root: &Path) -> Env {
        Env {
            home: root.join("home"),
            xdg_data_home: None,
            xdg_config_home: None,
        }
    }

    #[test]
    fn user_install_creates_directory_and_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let env = fake_env(temp.path());
        let report =
            install(Shell::Fish, Scope::User, b"# fish completion", &env).expect("install");
        assert_eq!(
            report.path,
            env.home.join(".config/fish/completions/eddie-rs.fish")
        );
        assert_eq!(
            std::fs::read(&report.path).expect("read back"),
            b"# fish completion"
        );
        let mode = std::fs::metadata(&report.path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn user_bash_respects_xdg_data_home() {
        let temp = tempfile::tempdir().expect("tempdir");
        let env = Env {
            home: temp.path().join("home"),
            xdg_data_home: Some(temp.path().join("xdg-data")),
            xdg_config_home: None,
        };
        let report = install(Shell::Bash, Scope::User, b"# bash", &env).expect("install");
        assert_eq!(
            report.path,
            temp.path()
                .join("xdg-data/bash-completion/completions/eddie-rs")
        );
    }

    #[test]
    fn zsh_user_install_returns_fpath_note() {
        let temp = tempfile::tempdir().expect("tempdir");
        let env = fake_env(temp.path());
        let report = install(Shell::Zsh, Scope::User, b"# zsh", &env).expect("install");
        assert_eq!(report.path, env.home.join(".zfunc/_eddie-rs"));
        assert!(report.note.expect("note").contains("fpath"));
    }

    #[test]
    fn system_install_fails_when_no_directory_exists() {
        let temp = tempfile::tempdir().expect("tempdir");
        let env = fake_env(temp.path());
        // Both system candidates are absolute system paths; simulate the
        // selection logic with non-existent directories instead.
        assert!(pick_directory(
            &[temp.path().join("missing-a"), temp.path().join("missing-b")],
            false
        )
        .is_none());
        let _ = env;
    }

    #[test]
    fn pick_directory_prefers_existing_and_first_created() {
        let temp = tempfile::tempdir().expect("tempdir");
        let existing = temp.path().join("existing");
        std::fs::create_dir(&existing).expect("mkdir");
        let missing = temp.path().join("missing");
        assert_eq!(
            pick_directory(&[missing.clone(), existing.clone()], false),
            Some(existing.clone())
        );
        assert_eq!(
            pick_directory(&[missing.clone(), existing.clone()], true),
            Some(existing)
        );
        assert_eq!(
            pick_directory(std::slice::from_ref(&missing), true),
            Some(missing.clone())
        );
        assert_eq!(pick_directory(&[missing], false), None);
    }
}
