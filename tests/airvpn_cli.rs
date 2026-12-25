//! CLI tests for the AirVPN integration: local fixtures and controlled
//! failures only, no real credentials and no external network access.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use predicates::prelude::*;

fn manifest_xml() -> String {
    format!(
        "<manifest time=\"1700000000\" next_update=\"60\" force_reauth_ts=\"0\" auth_rsa_modulus=\"{}\" auth_rsa_exponent=\"AQAB\">\n  <servers_groups>\n    <servers_group group=\"eu\" country_code=\"fr\" location=\"Paris\" ips_entry=\"192.0.2.10,2001:db8::10\" support_ipv4=\"1\" support_ipv6=\"1\"/>\n  </servers_groups>\n  <servers>\n    <server name=\"Aldebaran\" group=\"eu\"/>\n    <server name=\"Bloque\" group=\"eu\" warning_closed=\"maintenance\"/>\n    <server name=\"Adhara\" country_code=\"de\" location=\"Frankfurt\" ips_entry=\"198.51.100.20\" support_ipv4=\"1\"/>\n  </servers>\n  <modes>\n    <mode title=\"WireGuard\" type=\"wireguard\" protocol=\"UDP\" port=\"1637\" entry_index=\"0\"/>\n  </modes>\n</manifest>",
        eddie_rs::airvpn::crypto::AIRVPN_RSA_MODULUS_B64
    )
}

fn user_xml() -> String {
    format!(
        "<user login=\"utilisateur-test\" ts=\"1700000000\" wg_public_key=\"{}\">\n  <keys>\n    <key name=\"Default\" wg_private_key=\"{}\" wg_ipv4=\"10.66.66.2\" wg_ipv6=\"fd00::2\" wg_dns_ipv4=\"10.66.66.1\" wg_dns_ipv6=\"fd00::1\" wg_preshared=\"{}\"/>\n  </keys>\n</user>",
        BASE64.encode([2_u8; 32]),
        BASE64.encode([1_u8; 32]),
        BASE64.encode([3_u8; 32])
    )
}

fn write_private(path: &Path, content: &str) {
    fs::write(path, content).expect("écriture");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("permissions");
}

/// Prepares a configuration directory with manifest and user node in cache.
fn prepared_config() -> (tempfile::TempDir, std::path::PathBuf) {
    prepared_config_with("")
}

fn prepared_config_with(config_content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("airvpn.toml");
    fs::write(&config, config_content).expect("configuration");
    let cache = directory.path().join("cache");
    fs::create_dir_all(&cache).expect("cache");
    write_private(&cache.join("manifest.xml"), &manifest_xml());
    write_private(&cache.join("user.xml"), &user_xml());
    (directory, config)
}

#[test]
fn servers_prints_a_table_without_leaking_keys() {
    let (_directory, config) = prepared_config();
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("servers")
        .arg("--config")
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("Serveur"))
        .stdout(predicate::str::contains("Aldebaran"))
        .stdout(predicate::str::contains("Adhara"))
        .stdout(predicate::str::contains("1637"))
        .stdout(predicate::str::contains("192.0.2.10"))
        .stdout(predicate::str::contains("indisponible"))
        .stdout(predicate::str::contains(BASE64.encode([1_u8; 32])).not())
        .stdout(predicate::str::contains(BASE64.encode([3_u8; 32])).not());
}

#[test]
fn servers_filters_country_search_and_limit() {
    let (_directory, config) = prepared_config();
    // Country filter: only the German server remains.
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("servers")
        .arg("--config")
        .arg(&config)
        .arg("--country")
        .arg("de")
        .assert()
        .success()
        .stdout(predicate::str::contains("Adhara"))
        .stdout(predicate::str::contains("Aldebaran").not());

    // Search filter on the city name, case-insensitive.
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("servers")
        .arg("--config")
        .arg(&config)
        .arg("--search")
        .arg("PARIS")
        .assert()
        .success()
        .stdout(predicate::str::contains("Aldebaran"))
        .stdout(predicate::str::contains("Adhara").not());

    // Limit: a single row is displayed.
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("servers")
        .arg("--config")
        .arg(&config)
        .arg("--limit")
        .arg("1")
        .assert()
        .success()
        .stdout(predicate::str::contains("1 serveur(s) affiché(s) sur 3"));
}

#[test]
fn servers_without_cache_points_to_login() {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("airvpn.toml");
    fs::write(&config, "").expect("configuration");
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("servers")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("eddie-rs login"));
}

#[test]
fn connect_builds_valid_profile_then_requires_helper() {
    // Explicit skip_connect_check to reach the apply step without network.
    let (_directory, config) = prepared_config_with("skip_connect_check = true\n");
    let missing_socket = config.with_extension("sock-absent");
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("connect")
        .arg("Aldebaran")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Profil généré"))
        .stdout(predicate::str::contains("endpoint=192.0.2.10:1637"))
        .stdout(predicate::str::contains(BASE64.encode([1_u8; 32])).not())
        .stderr(predicate::str::contains("skip_connect_check"))
        .stderr(predicate::str::contains("connexion impossible"));
}

#[test]
fn connect_fails_closed_without_credentials() {
    // Fail-closed default: without readable credentials, no profile is
    // generated and no connection is attempted.
    let (_directory, config) = prepared_config();
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("connect")
        .arg("Aldebaran")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Profil généré").not())
        .stderr(predicate::str::contains("airvpn-credentials.toml"));
}

#[test]
fn connect_refuses_stale_manifest_in_fail_closed_mode() {
    // The fixture has time=1700000000 and next_update=60: it is stale.
    let (directory, config) = prepared_config();
    write_private(
        &directory.path().join("airvpn-credentials.toml"),
        "login = \"utilisateur-test\"\npassword = \"x\"\n",
    );
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("connect")
        .arg("Aldebaran")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stdout(predicate::str::contains("Profil généré").not())
        .stderr(predicate::str::contains("périmé"));
}

#[test]
fn connect_rejects_unknown_and_blocked_servers() {
    let (_directory, config) = prepared_config();
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("connect")
        .arg("Inconnu")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("absent du manifest"));

    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("connect")
        .arg("Bloque")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("maintenance"));
}

#[test]
fn login_rejects_insecure_credentials_before_network() {
    let directory = tempfile::tempdir().expect("tempdir");
    let credentials = directory.path().join("credentials.toml");
    fs::write(&credentials, "login = \"foo\"\npassword = \"bar\"\n").expect("identifiants");
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o644)).expect("permissions");
    let config = directory.path().join("airvpn.toml");
    fs::write(
        &config,
        format!(
            "credentials_file = \"{}\"\nbootstrap_urls = [\"http://127.0.0.1:9\"]\ntimeout_secs = 1\n",
            credentials.display()
        ),
    )
    .expect("configuration");
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("login")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("chmod 600"));
}

#[test]
fn login_fails_cleanly_when_bootstrap_is_unreachable() {
    let directory = tempfile::tempdir().expect("tempdir");
    let credentials = directory.path().join("airvpn-credentials.toml");
    write_private(&credentials, "login = \"foo\"\npassword = \"bar\"\n");
    let config = directory.path().join("airvpn.toml");
    fs::write(
        &config,
        "bootstrap_urls = [\"http://127.0.0.1:9\"]\ntimeout_secs = 1\n",
    )
    .expect("configuration");
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("login")
        .arg("--config")
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("bootstrap"))
        // The password must never appear in error messages.
        .stderr(predicate::str::contains("bar").not());
}

#[test]
fn status_prints_a_table() {
    let directory = tempfile::tempdir().expect("tempdir");
    let missing_socket = directory.path().join("absent.sock");
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("connexion impossible"));
}

#[test]
fn completions_are_generated_for_each_shell() {
    for (shell, expected) in [
        ("bash", "complete"),
        ("zsh", "#compdef"),
        ("fish", "complete -c eddie-rs"),
    ] {
        Command::cargo_bin("eddie-rs")
            .expect("binaire")
            .arg("completions")
            .arg(shell)
            .assert()
            .success()
            .stdout(predicate::str::contains(expected))
            .stdout(predicate::str::contains("eddie-rs"));
    }
}

#[test]
fn init_writes_credentials_securely_and_refuses_overwrite() {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("airvpn.toml");
    fs::write(&config, "").expect("configuration");
    let credentials = directory.path().join("airvpn-credentials.toml");

    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("init")
        .arg("--config")
        .arg(&config)
        .arg("--login")
        .arg("utilisateur-test")
        .arg("--password-stdin")
        .arg("--no-login")
        .write_stdin("mot-de-passe-secret\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("mode 0600"))
        // The password must not appear in the output.
        .stdout(predicate::str::contains("mot-de-passe-secret").not());

    let metadata = fs::metadata(&credentials).expect("métadonnées");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let content = fs::read_to_string(&credentials).expect("lecture");
    assert!(content.contains("utilisateur-test"));

    // No overwrite without --force.
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("init")
        .arg("--config")
        .arg(&config)
        .arg("--login")
        .arg("autre")
        .arg("--password-stdin")
        .arg("--no-login")
        .write_stdin("x\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("--force"));

    // --login is required with --password-stdin.
    Command::cargo_bin("eddie-rs")
        .expect("binaire")
        .arg("init")
        .arg("--config")
        .arg(&config)
        .arg("--password-stdin")
        .arg("--force")
        .arg("--no-login")
        .write_stdin("x\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("--login"));
}
