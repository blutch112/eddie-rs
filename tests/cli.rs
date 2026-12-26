use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use predicates::prelude::*;

fn valid_profile() -> (String, String, String) {
    let private = BASE64.encode([11_u8; 32]);
    let public = BASE64.encode([12_u8; 32]);
    let preshared = BASE64.encode([13_u8; 32]);
    let profile = format!(
        "[Interface]\nPrivateKey = {private}\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\nMTU = 1420\nListenPort = 51820\n[Peer]\nPublicKey = {public}\nPresharedKey = {preshared}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\nPersistentKeepalive = 25\n"
    );
    (profile, private, preshared)
}

fn write_profile(directory: &Path, content: &str, mode: u32) -> PathBuf {
    let path = directory.join("profile.conf");
    fs::write(&path, content).expect("profile write");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("permissions");
    path
}

#[test]
fn validate_accepts_profile_without_leaking_keys() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, private, preshared) = valid_profile();
    let path = write_profile(directory.path(), &content, 0o600);

    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("validate")
        .arg("--profile")
        .arg(path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Valid profile"))
        .stdout(predicate::str::contains(private).not())
        .stdout(predicate::str::contains(preshared).not());
}

#[test]
fn validate_rejects_insecure_permissions_and_symlinks() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, _, _) = valid_profile();
    let insecure = write_profile(directory.path(), &content, 0o644);
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("validate")
        .arg("--profile")
        .arg(&insecure)
        .assert()
        .failure()
        .stderr(predicate::str::contains("permissions too broad"));

    fs::set_permissions(&insecure, fs::Permissions::from_mode(0o600)).expect("chmod");
    let link = directory.path().join("link.conf");
    std::os::unix::fs::symlink(&insecure, &link).expect("symlink");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("validate")
        .arg("--profile")
        .arg(link)
        .assert()
        .failure();
}

#[test]
fn validate_rejects_shell_directives() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, _, _) = valid_profile();
    let content = content.replace("MTU = 1420", "PostUp = touch /tmp/interdit");
    let path = write_profile(directory.path(), &content, 0o600);
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("validate")
        .arg("--profile")
        .arg(path)
        .assert()
        .failure()
        .stderr(predicate::str::contains("forbidden or unknown directive"));
}

#[test]
fn status_fails_cleanly_without_helper() {
    let directory = tempfile::tempdir().expect("tempdir");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("--socket")
        .arg(directory.path().join("absent.sock"))
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot connect"));
}

#[test]
fn helper_rejects_insecure_configuration() {
    // The helper validates config ancestors (owned by the helper user, not
    // group/other writable): $HOME works for root (Podman) and CI users.
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    let directory = tempfile::tempdir_in(home).expect("tempdir in home");
    let path = directory.path().join("helper.toml");
    fs::write(
        &path,
        format!(
            "socket_path = {:?}\nsocket_gid = 0\nallowed_uids = [0]\n",
            directory.path().join("helper.sock")
        ),
    )
    .expect("configuration");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("permissions");

    Command::cargo_bin("eddie-rs-helper")
        .expect("helper binary")
        .arg("--config")
        .arg(path)
        .assert()
        .failure()
        .stderr(predicate::str::contains("must not be writable"));
}

#[test]
fn connect_apps_flag_is_validated_by_the_cli() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, _, _) = valid_profile();
    let profile = write_profile(directory.path(), &content, 0o600);
    let absent_socket = directory.path().join("absent.sock");

    // --apps conflicts with --kill-switch and --keep-lan.
    for conflicting in [
        vec!["connect", "--apps", "--kill-switch"],
        vec!["connect", "--apps", "--keep-lan"],
    ] {
        Command::cargo_bin("eddie-rs")
            .expect("binary")
            .args(conflicting)
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }

    // With an empty selection, --apps fails before reaching the helper.
    let home = directory.path().join("home");
    fs::create_dir_all(home.join(".config/eddie-rs")).expect("config dir");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .arg("connect")
        .arg("--profile")
        .arg(&profile)
        .arg("--apps")
        .arg("--socket")
        .arg(&absent_socket)
        .assert()
        .failure()
        .stderr(predicate::str::contains("no application selected"));
}

#[test]
fn apps_subcommand_lists_and_edits_the_selection() {
    let directory = tempfile::tempdir().expect("tempdir");
    let home = directory.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    fs::create_dir_all(&apps_dir).expect("apps dir");
    fs::write(
        apps_dir.join("firefox.desktop"),
        "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n",
    )
    .expect("desktop file");
    fs::write(
        apps_dir.join("hidden.desktop"),
        "[Desktop Entry]\nType=Application\nName=Hidden\nExec=hidden\nNoDisplay=true\n",
    )
    .expect("desktop file");

    // `apps list` shows the installed application and not the hidden one.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["apps", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Firefox"))
        .stdout(predicate::str::contains("Hidden").not());

    // `apps enable` persists the selection (mode 0600 file).
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["apps", "enable", "firefox"])
        .assert()
        .success();
    let selection = home.join(".config/eddie-rs/apps.toml");
    let content = fs::read_to_string(&selection).expect("selection file");
    assert!(content.contains("firefox"));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&selection)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Unknown application names are refused.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["apps", "enable", "not-installed"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown application"));

    // `apps disable` removes the selection.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["apps", "disable", "firefox"])
        .assert()
        .success();
    let content = fs::read_to_string(&selection).expect("selection file");
    assert!(!content.contains("\"firefox\""));
}

#[test]
fn connect_split_flag_is_validated_by_the_cli() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, _, _) = valid_profile();
    let profile = write_profile(directory.path(), &content, 0o600);
    let absent_socket = directory.path().join("absent.sock");

    // --split conflicts with --kill-switch and --apps.
    for conflicting in [
        vec!["connect", "--split", "--kill-switch"],
        vec!["connect", "--split", "--apps"],
    ] {
        Command::cargo_bin("eddie-rs")
            .expect("binary")
            .args(conflicting)
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }

    // With an empty exclusion selection, --split fails before reaching the
    // helper.
    let home = directory.path().join("home");
    fs::create_dir_all(home.join(".config/eddie-rs")).expect("config dir");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .arg("connect")
        .arg("--profile")
        .arg(&profile)
        .arg("--split")
        .arg("--socket")
        .arg(&absent_socket)
        .assert()
        .failure()
        .stderr(predicate::str::contains("no application selected"));
}

#[test]
fn split_subcommand_lists_and_edits_the_exclusion_selection() {
    let directory = tempfile::tempdir().expect("tempdir");
    let home = directory.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    fs::create_dir_all(&apps_dir).expect("apps dir");
    fs::write(
        apps_dir.join("firefox.desktop"),
        "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n",
    )
    .expect("desktop file");

    // `split list` shows the installed application with the exclusion
    // column, and does not touch the apps.toml selection.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Firefox"))
        .stdout(predicate::str::contains("Outside VPN"));

    // `split enable` persists the exclusion selection (mode 0600 file,
    // `excluded` key) independently from apps.toml.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "enable", "firefox"])
        .assert()
        .success();
    let selection = home.join(".config/eddie-rs/split.toml");
    let content = fs::read_to_string(&selection).expect("selection file");
    assert!(content.contains("excluded"));
    assert!(content.contains("firefox"));
    assert_eq!(
        fs::metadata(&selection)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!home.join(".config/eddie-rs/apps.toml").exists());

    // Unknown application names are refused.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "enable", "not-installed"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown application"));

    // `split disable` removes the exclusion.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "disable", "firefox"])
        .assert()
        .success();
    let content = fs::read_to_string(&selection).expect("selection file");
    assert!(!content.contains("\"firefox\""));

    // `split clear` empties the selection.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "enable", "firefox"])
        .assert()
        .success();
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args(["split", "clear"])
        .assert()
        .success();
    let content = fs::read_to_string(&selection).expect("selection file");
    assert!(!content.contains("\"firefox\""));
}
