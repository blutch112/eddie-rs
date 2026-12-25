//! Integration tests for the new features: profiles/default key, account
//! information, automatic server selection, completion installation,
//! localization and logging. Local fixtures only, no external network.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use predicates::prelude::*;

fn manifest_xml() -> String {
    format!(
        "<manifest time=\"1700000000\" next_update=\"4102444800\" force_reauth_ts=\"0\" auth_rsa_modulus=\"{}\" auth_rsa_exponent=\"AQAB\">\n  <servers_groups>\n    <servers_group group=\"eu\" country_code=\"fr\" location=\"Paris\" ips_entry=\"192.0.2.10\" support_ipv4=\"1\" users=\"50\" scorebase=\"1000\"/>\n  </servers_groups>\n  <servers>\n    <server name=\"Aldebaran\" group=\"eu\"/>\n    <server name=\"Adhara\" country_code=\"de\" location=\"Frankfurt\" ips_entry=\"198.51.100.20\" support_ipv4=\"1\" users=\"5\" scorebase=\"2000\"/>\n    <server name=\"Bloque\" country_code=\"ch\" location=\"Zurich\" ips_entry=\"203.0.113.5\" warning_closed=\"maintenance\" users=\"1\" scorebase=\"3000\"/>\n  </servers>\n  <modes>\n    <mode title=\"WireGuard\" type=\"wireguard\" protocol=\"UDP\" port=\"1637\" entry_index=\"0\"/>\n  </modes>\n</manifest>",
        eddie_rs::airvpn::crypto::AIRVPN_RSA_MODULUS_B64
    )
}

fn user_xml() -> String {
    format!(
        "<user login=\"utilisateur-test\" ts=\"1700000000\" expirationdate=\"2028-03-14 05:30:54\" wg_public_key=\"{}\">\n  <keys>\n    <key name=\"Default\" wg_private_key=\"{}\" wg_ipv4=\"10.66.66.2\" wg_dns_ipv4=\"10.66.66.1\" wg_preshared=\"{}\"/>\n    <key name=\"Secondary\" wg_private_key=\"{}\" wg_ipv4=\"10.67.67.2\" wg_dns_ipv4=\"10.67.67.1\"/>\n  </keys>\n</user>",
        BASE64.encode([2_u8; 32]),
        BASE64.encode([1_u8; 32]),
        BASE64.encode([3_u8; 32]),
        BASE64.encode([4_u8; 32])
    )
}

fn write_private(path: &Path, content: &str) {
    fs::write(path, content).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("permissions");
}

/// Config directory with a fresh manifest, a two-key user node and matching
/// credentials; `config_content` is appended to the configuration.
fn prepared_config(config_content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("airvpn.toml");
    fs::write(&config, config_content).expect("configuration");
    let cache = directory.path().join("cache");
    fs::create_dir_all(&cache).expect("cache");
    write_private(&cache.join("manifest.xml"), &manifest_xml());
    write_private(&cache.join("user.xml"), &user_xml());
    write_private(
        &directory.path().join("airvpn-credentials.toml"),
        "login = \"utilisateur-test\"\npassword = \"x\"\n",
    );
    (directory, config)
}

#[test]
fn profiles_lists_keys_then_sets_and_clears_the_default() {
    let (_directory, config) = prepared_config("");

    // List: both keys are shown, no default yet.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("profiles")
        .arg("--config")
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("Default"))
        .stdout(predicate::str::contains("Secondary"))
        .stdout(predicate::str::contains(BASE64.encode([1_u8; 32])).not())
        .stdout(predicate::str::contains(BASE64.encode([3_u8; 32])).not());

    // Unknown key name is rejected.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("profiles")
        .arg("default")
        .arg("Nope")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Nope"));

    // Set the default: persisted in the configuration file.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("profiles")
        .arg("default")
        .arg("Secondary")
        .arg("--config")
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("Secondary"));
    let content = fs::read_to_string(&config).expect("read config");
    assert!(content.contains("key = \"Secondary\""), "config: {content}");
    let mode = fs::metadata(&config)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "config must stay private");

    // The default is marked in the list.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("profiles")
        .arg("--config")
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("yes"));

    // Clear it again.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("profiles")
        .arg("default")
        .arg("--clear")
        .arg("--config")
        .arg(&config)
        .assert()
        .success();
    let content = fs::read_to_string(&config).expect("read config");
    assert!(!content.contains("key ="), "config: {content}");
}

#[test]
fn account_shows_information_without_leaking_secrets() {
    let (_directory, config) = prepared_config("");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("account")
        .arg("--config")
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("utilisateur-test"))
        .stdout(predicate::str::contains("2028-03-14 05:30:54"))
        .stdout(predicate::str::contains("Secondary"))
        .stdout(predicate::str::contains("read-only"))
        // Never leak private or preshared keys.
        .stdout(predicate::str::contains(BASE64.encode([1_u8; 32])).not())
        .stdout(predicate::str::contains(BASE64.encode([3_u8; 32])).not())
        .stdout(predicate::str::contains(BASE64.encode([4_u8; 32])).not());
}

#[test]
fn connect_auto_requires_a_default_key_with_several_keys() {
    let (_directory, config) = prepared_config("skip_connect_check = true\n");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("connect")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("profiles default"));
}

#[test]
fn connect_auto_selects_by_country_with_load_fallback() {
    let (_directory, config) = prepared_config("skip_connect_check = true\nkey = \"Default\"\n");
    let missing_socket = config.with_extension("sock-absent");

    // No `ping` in PATH: deterministic load-heuristic fallback. Adhara (de)
    // has the fewest users among usable servers; Bloque (ch) is closed.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("PATH", "")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("connect")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Selected server Adhara"))
        .stdout(predicate::str::contains("load-based"));

    // Country filter: only the German server is usable.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("PATH", "")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("connect")
        .arg("de")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Selected server Adhara (de"));

    // Country without any usable server (the only ch server is closed).
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("PATH", "")
        .arg("connect")
        .arg("ch")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("no usable server"));
}

#[test]
fn connect_explicit_server_still_works() {
    let (_directory, config) = prepared_config("skip_connect_check = true\nkey = \"Default\"\n");
    let missing_socket = config.with_extension("sock-absent");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("connect")
        .arg("Aldebaran")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Generated profile"))
        .stdout(predicate::str::contains("endpoint=192.0.2.10:1637"));
}

#[test]
fn completions_install_user_targets_user_directories() {
    let home = tempfile::tempdir().expect("tempdir");

    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", home.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .arg("completions")
        .arg("fish")
        .arg("--install")
        .arg("--user")
        .assert()
        .success()
        .stdout(predicate::str::contains("eddie-rs.fish"));
    let installed = home.path().join(".config/fish/completions/eddie-rs.fish");
    assert!(installed.is_file(), "fish completion installed");
    let content = fs::read_to_string(&installed).expect("read completion");
    assert!(content.contains("complete -c eddie-rs"));

    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", home.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .arg("completions")
        .arg("bash")
        .arg("--install")
        .arg("--user")
        .assert()
        .success();
    assert!(home
        .path()
        .join(".local/share/bash-completion/completions/eddie-rs")
        .is_file());

    // Zsh prints the fpath note.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("HOME", home.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .arg("completions")
        .arg("zsh")
        .arg("--install")
        .arg("--user")
        .assert()
        .success()
        .stdout(predicate::str::contains("fpath"));
    assert!(home.path().join(".zfunc/_eddie-rs").is_file());
}

#[test]
fn help_and_errors_follow_the_detected_language() {
    let (_directory, config) = prepared_config("");

    // English by default.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("EDDIE_RS_LANG", "en")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("WireGuard client for Linux"));

    // French when requested through the environment.
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("EDDIE_RS_LANG", "fr_FR.UTF-8")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Client WireGuard pour Linux"));

    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("EDDIE_RS_LANG", "fr")
        .arg("servers")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Liste les serveurs AirVPN"));

    // Error prefix and message are translated too.
    let directory = tempfile::tempdir().expect("tempdir");
    let empty_config = directory.path().join("airvpn.toml");
    fs::write(&empty_config, "").expect("configuration");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .env("EDDIE_RS_LANG", "fr")
        .arg("servers")
        .arg("--config")
        .arg(&empty_config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Erreur"))
        .stderr(predicate::str::contains("manifest en cache illisible"));

    let _ = config;
}

#[test]
fn log_file_is_created_private_and_records_events() {
    let directory = tempfile::tempdir().expect("tempdir");
    let log = directory.path().join("eddie-rs.log");
    let missing_socket = directory.path().join("absent.sock");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("--log-file")
        .arg(&log)
        .arg("-vv")
        .arg("status")
        .assert()
        .failure();
    let mode = fs::metadata(&log)
        .expect("log metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "log file must be private");
    let content = fs::read_to_string(&log).expect("read log");
    assert!(
        content.contains("command received"),
        "log content: {content}"
    );
}
