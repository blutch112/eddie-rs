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
fn connect_split_tunnel_options_are_validated_by_the_cli() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (content, _, _) = valid_profile();
    let profile = write_profile(directory.path(), &content, 0o600);
    let absent_socket = directory.path().join("absent.sock");

    // Valid prefix lists parse (CIDRs, plain IPs, both families): the run
    // reaches the helper socket, which is absent here.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("connect")
        .arg("--profile")
        .arg(&profile)
        .args(["--only", "203.0.113.0/24,198.51.100.7,2001:db8::/32"])
        .arg("--socket")
        .arg(&absent_socket)
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot connect"));

    // Invalid prefixes are rejected at parse time.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .args(["connect", "--only", "not-a-prefix"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid IP network"));

    // --only conflicts with --kill-switch, --keep-lan and --except.
    for conflicting in [
        vec!["connect", "--only", "203.0.113.0/24", "--kill-switch"],
        vec!["connect", "--only", "203.0.113.0/24", "--keep-lan"],
        vec![
            "connect",
            "--only",
            "203.0.113.0/24",
            "--except",
            "198.51.100.0/24",
        ],
    ] {
        Command::cargo_bin("eddie-rs")
            .expect("binary")
            .args(conflicting)
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }

    // --except accepts the combinations that --only refuses.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("connect")
        .arg("--profile")
        .arg(&profile)
        .args(["--except", "192.168.1.0/24", "--kill-switch", "--keep-lan"])
        .arg("--socket")
        .arg(&absent_socket)
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot connect"));
}
