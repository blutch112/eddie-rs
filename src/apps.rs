//! Application inventory and selection for application-based split tunneling.
//!
//! Installed applications are discovered from the freedesktop `.desktop`
//! files (XDG data directories). Each entry maps a display name to the
//! binary basename, which is what the kernel `comm` of the process matches.
//! Two independent selections are persisted next to the AirVPN
//! configuration (mode 0600, atomic writes) and sent to the root helper on
//! connect:
//! - [`SelectionKind::Apps`] (`apps.toml`, key `apps`): the applications
//!   that use the VPN (`eddie-rs apps`, `connect --apps`);
//! - [`SelectionKind::Split`] (`split.toml`, key `excluded`): the
//!   applications excluded from the VPN (`eddie-rs split`,
//!   `connect --split`), everything else uses the tunnel.
//!
//! Known limits (documented in README):
//! - matching is by process name (comm, 15 characters), not by executable
//!   path: two different binaries with the same name are indistinguishable;
//! - wrapper launchers (`flatpak run ...`, `env ...`) resolve to the wrapper
//!   binary, which may mark more processes than intended;
//! - only sockets created after the selection is armed are marked, so an
//!   already-running application must be restarted.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::profile::comm_key;
use crate::{tr, trf};

/// Size cap for selection files: they hold a handful of binary names, so
/// 64 KiB is generous (issue #10 — protected reads are size-capped).
const MAX_SELECTION_BYTES: usize = 64 * 1024;

/// One installed application: display name and binary basename (the comm
/// the kernel matches against).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppEntry {
    pub name: String,
    pub binary: String,
}

/// Which selection a command manages: the applications that use the VPN
/// (`eddie-rs apps`, `connect --apps`) or the applications excluded from
/// the VPN (`eddie-rs split`, `connect --split`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionKind {
    Apps,
    Split,
}

impl SelectionKind {
    /// Selection file name, next to the AirVPN configuration.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Apps => "apps.toml",
            Self::Split => "split.toml",
        }
    }

    /// TOML key holding the binary names in the selection file.
    fn toml_key(self) -> &'static str {
        match self {
            Self::Apps => "apps",
            Self::Split => "excluded",
        }
    }

    /// Command name used in user-facing hints.
    pub fn command(self) -> &'static str {
        match self {
            Self::Apps => "eddie-rs apps",
            Self::Split => "eddie-rs split",
        }
    }

    /// Header of the interactive checkbox list (English source string).
    fn interactive_header(self) -> &'static str {
        match self {
            Self::Apps => "Applications (checked = traffic through the VPN):",
            Self::Split => {
                "Applications (checked = traffic OUTSIDE the VPN, on the direct connection):"
            }
        }
    }

    /// First comment line of the persisted selection file.
    fn file_header(self) -> &'static str {
        match self {
            Self::Apps => "# eddie-rs application split-tunnel selection",
            Self::Split => "# eddie-rs inverse split-tunnel selection (excluded applications)",
        }
    }

    /// Column header of the list table (English source string): what a
    /// checked application means for its traffic.
    pub fn table_column(self) -> &'static str {
        match self {
            Self::Apps => "VPN",
            Self::Split => "Outside VPN",
        }
    }
}

#[derive(Debug, Deserialize)]
struct SelectionFile {
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    excluded: Vec<String>,
}

/// Directories scanned for `.desktop` files, in increasing priority order
/// (later directories override earlier ones for the same file name).
fn scan_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("XDG_DATA_HOME") {
        dirs.push(PathBuf::from(home).join("applications"));
    } else if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    let data_dirs = std::env::var_os("XDG_DATA_DIRS")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    for dir in data_dirs.split(':') {
        if !dir.is_empty() {
            dirs.push(PathBuf::from(dir).join("applications"));
        }
    }
    dirs
}

/// Takes the next whitespace-separated token, honoring single and double
/// quotes (freedesktop Exec quoting).
fn take_exec_token(rest: &mut &str) -> Option<String> {
    let s = rest.trim_start();
    if s.is_empty() {
        return None;
    }
    for quote in ['"', '\''] {
        if let Some(stripped) = s.strip_prefix(quote) {
            let end = stripped.find(quote)?;
            *rest = &stripped[end + 1..];
            return Some(stripped[..end].to_string());
        }
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    *rest = &s[end..];
    Some(s[..end].to_string())
}

/// Extracts the binary basename from an `Exec=` value: first token, with
/// `env` wrappers and `VAR=value` assignments skipped, quotes removed and
/// freedesktop field codes (`%f`, `%u`, ...) stripped.
pub fn binary_from_exec(exec: &str) -> Option<String> {
    let mut rest = exec;
    let mut token = take_exec_token(&mut rest)?;
    if token == "env" {
        // Skip the env binary and any VAR=value assignments.
        loop {
            token = take_exec_token(&mut rest)?;
            if !token.contains('=') || token.starts_with('%') {
                break;
            }
        }
    }
    let token = token.split('%').next().unwrap_or(&token);
    let base = token.rsplit('/').next().unwrap_or(token);
    if base.is_empty() || base.starts_with('%') {
        return None;
    }
    Some(base.to_string())
}

/// Parses one `.desktop` file content into an application entry.
/// Returns `None` for files that are not displayable applications.
pub fn parse_desktop(content: &str) -> Option<AppEntry> {
    let mut in_entry = false;
    let mut type_ok = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut hidden = false;
    let mut nodisplay = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Type" => type_ok = value == "Application",
            "Name" => name = Some(value.to_string()),
            "Exec" => exec = Some(value.to_string()),
            "Hidden" => hidden = value == "true",
            "NoDisplay" => nodisplay = value == "true",
            _ => {}
        }
    }
    if !type_ok || hidden || nodisplay {
        return None;
    }
    let binary = binary_from_exec(&exec?)?;
    Some(AppEntry {
        name: name?,
        binary,
    })
}

/// Scans the XDG application directories. Entries are deduplicated by
/// binary name (first occurrence wins, user directories take precedence).
pub fn scan_installed() -> Vec<AppEntry> {
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_binaries: BTreeSet<String> = BTreeSet::new();
    let mut entries = Vec::new();
    // User directories first so they override system ones.
    let mut dirs = scan_dirs();
    dirs.reverse();
    for dir in dirs {
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = read_dir
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "desktop"))
            .collect();
        files.sort();
        for path in files {
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            let Some(entry) = parse_desktop(&content) else {
                continue;
            };
            if !seen_files.insert(path.clone()) || !seen_binaries.insert(entry.binary.clone()) {
                continue;
            }
            entries.push(entry);
        }
    }
    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    entries
}

/// Path of the selection file, next to the AirVPN configuration.
pub fn selection_path(config_path: &Path, kind: SelectionKind) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(kind.file_name())
}

/// Loads the persisted selection (binary names). A missing file is an empty
/// selection; an unreadable one is an error. Reads go through the protected
/// file primitive: `O_NOFOLLOW` (symlinked selection files are refused),
/// owner and 0600 mode checks, size cap and parent-directory validation
/// (issue #10).
pub fn load_selection(path: &Path, kind: SelectionKind) -> Result<BTreeSet<String>> {
    // Missing file is an empty selection. The existence check does not
    // follow symlinks; an existing path is then read through the protected
    // primitive, which re-validates everything on the opened descriptor.
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeSet::new());
        }
        Err(error) => return Err(Error::Io(error)),
    }
    let content = crate::airvpn::read_private_file(path, MAX_SELECTION_BYTES)?;
    let file: SelectionFile = toml::from_str(&content)
        .map_err(|e| Error::Config(trf!("invalid application selection file: {0}", e)))?;
    let names = match kind {
        SelectionKind::Apps => file.apps,
        SelectionKind::Split => file.excluded,
    };
    let mut set = BTreeSet::new();
    for name in names {
        if !crate::profile::valid_app_name(&name) {
            return Err(Error::Config(trf!(
                "invalid application name '{0}' in {1}",
                name,
                path.display()
            )));
        }
        set.insert(name);
    }
    Ok(set)
}

/// Persists the selection atomically, mode 0600, through the protected write
/// primitive: random `O_CREAT|O_EXCL|O_NOFOLLOW` temporary file, forced 0600,
/// owner-checked, atomic rename, parent directory validated (issue #10).
pub fn save_selection(
    path: &Path,
    selection: &BTreeSet<String>,
    kind: SelectionKind,
) -> Result<()> {
    let mut content = String::from(kind.file_header());
    content.push('\n');
    content.push_str("# Binary names (process comm), one per line of the list.\n");
    content.push_str(kind.toml_key());
    content.push_str(" = [");
    for (index, name) in selection.iter().enumerate() {
        if index > 0 {
            content.push_str(", ");
        }
        content.push_str(&format!("{:?}", name));
    }
    content.push_str("]\n");
    crate::airvpn::write_private_file(path, content.as_bytes())
}

/// Interactive checkbox list. Requires a terminal on stdin; returns the
/// updated selection (the caller persists it).
pub fn run_interactive(
    entries: &[AppEntry],
    selected: &BTreeSet<String>,
    kind: SelectionKind,
) -> Result<BTreeSet<String>> {
    if entries.is_empty() {
        return Err(Error::Config(
            tr!("no installed application found (.desktop files)").into_owned(),
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::Config(trf!(
            "interactive selection requires a terminal; use '{0} list', 'enable' and 'disable'",
            kind.command()
        )));
    }
    let mut selection = selected.clone();
    let stdin = std::io::stdin();
    loop {
        println!("{}", tr!(kind.interactive_header()));
        for (index, entry) in entries.iter().enumerate() {
            let mark = if selection.contains(&entry.binary) {
                "x"
            } else {
                " "
            };
            println!(
                "  [{}] {:>3}. {} ({})",
                mark,
                index + 1,
                entry.name,
                entry.binary
            );
        }
        println!(
            "{}",
            tr!("Commands: <number> toggle, t select all, n select none, q save and quit")
        );
        print!("> ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            break; // EOF: keep the current selection
        }
        let command = line.trim();
        match command {
            "q" | "" => break,
            "t" => {
                for entry in entries {
                    selection.insert(entry.binary.clone());
                }
            }
            "n" => selection.clear(),
            _ => match command.parse::<usize>() {
                Ok(number) if number >= 1 && number <= entries.len() => {
                    let binary = &entries[number - 1].binary;
                    if !selection.remove(binary) {
                        selection.insert(binary.clone());
                    }
                }
                _ => println!("{}", tr!("unknown command")),
            },
        }
    }
    Ok(selection)
}

/// The 16-byte comm map key for a binary name (shared with the helper).
pub fn app_comm_key(binary: &str) -> [u8; crate::profile::COMM_LEN] {
    comm_key(binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_from_exec_handles_common_forms() {
        assert_eq!(binary_from_exec("firefox %u").as_deref(), Some("firefox"));
        assert_eq!(
            binary_from_exec("/usr/bin/chromium --incognito").as_deref(),
            Some("chromium")
        );
        assert_eq!(
            binary_from_exec("env FOO=bar /opt/app/bin/myapp --flag").as_deref(),
            Some("myapp")
        );
        assert_eq!(
            binary_from_exec("\"/opt/My App/app\" %F").as_deref(),
            Some("app")
        );
        assert_eq!(binary_from_exec("%f").as_deref(), None);
        assert_eq!(binary_from_exec("").as_deref(), None);
    }

    #[test]
    fn parse_desktop_filters_and_extracts() {
        let content =
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\nNoDisplay=false\n";
        let entry = parse_desktop(content).expect("entry");
        assert_eq!(entry.name, "Firefox");
        assert_eq!(entry.binary, "firefox");

        let hidden = "[Desktop Entry]\nType=Application\nName=X\nExec=x\nHidden=true\n";
        assert!(parse_desktop(hidden).is_none());
        let nodisplay = "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay=true\n";
        assert!(parse_desktop(nodisplay).is_none());
        let link = "[Desktop Entry]\nType=Link\nName=X\nExec=x\nURL=http://x\n";
        assert!(parse_desktop(link).is_none());
        // Keys outside [Desktop Entry] are ignored.
        let other_section = "[Desktop Action new-window]\nName=New\nExec=firefox %u\n";
        assert!(parse_desktop(other_section).is_none());
    }

    #[test]
    fn selection_round_trip() {
        let directory = tempfile::tempdir().expect("tempdir");
        for kind in [SelectionKind::Apps, SelectionKind::Split] {
            let path = directory.path().join(kind.file_name());
            let mut selection = BTreeSet::new();
            selection.insert("firefox".to_string());
            selection.insert("chromium".to_string());
            save_selection(&path, &selection, kind).expect("save");
            let loaded = load_selection(&path, kind).expect("load");
            assert_eq!(loaded, selection);
            // Mode 0600.
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // The file uses the kind's TOML key.
            let content = fs::read_to_string(&path).expect("content");
            assert!(content.contains(&format!("{} = [", kind.toml_key())));
            // Missing file is an empty selection.
            assert!(load_selection(&directory.path().join("absent.toml"), kind)
                .expect("absent")
                .is_empty());
        }
    }

    #[test]
    fn symlinked_selection_file_is_refused() {
        // Issue #10: reads go through O_NOFOLLOW — a symlinked selection
        // file must be refused, not followed.
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real.toml");
        let mut selection = BTreeSet::new();
        selection.insert("firefox".to_string());
        save_selection(&real, &selection, SelectionKind::Apps).expect("save");
        let link = directory.path().join("apps.toml");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(load_selection(&link, SelectionKind::Apps).is_err());
    }

    #[test]
    fn too_open_selection_file_is_refused() {
        // Issue #10: the protected read refuses modes broader than 0600.
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("apps.toml");
        let mut selection = BTreeSet::new();
        selection.insert("firefox".to_string());
        save_selection(&path, &selection, SelectionKind::Apps).expect("save");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = load_selection(&path, SelectionKind::Apps).expect_err("0644 refused");
        assert!(error.to_string().contains("chmod 600"));
    }

    #[test]
    fn kinds_use_independent_files_and_keys() {
        let directory = tempfile::tempdir().expect("tempdir");
        let config = directory.path().join("airvpn.toml");
        assert_eq!(
            selection_path(&config, SelectionKind::Apps),
            directory.path().join("apps.toml")
        );
        assert_eq!(
            selection_path(&config, SelectionKind::Split),
            directory.path().join("split.toml")
        );
        // A selection saved for one kind is invisible to the other.
        let mut selection = BTreeSet::new();
        selection.insert("firefox".to_string());
        save_selection(
            &selection_path(&config, SelectionKind::Apps),
            &selection,
            SelectionKind::Apps,
        )
        .expect("save apps");
        assert!(load_selection(
            &selection_path(&config, SelectionKind::Split),
            SelectionKind::Split
        )
        .expect("load split")
        .is_empty());
    }
}
