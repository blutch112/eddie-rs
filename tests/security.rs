//! Security invariants, checked on every push by
//! `.github/workflows/security.yml`. They complement the static tripwires in
//! `scripts/security-check.sh` and the rest of the test suite: if any of
//! these fail, a security property of the project has regressed.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use eddie_rs::airvpn::crypto::{AIRVPN_RSA_EXPONENT_B64, AIRVPN_RSA_MODULUS_B64};
use eddie_rs::helper::config::HelperConfig;

#[test]
fn connect_authorization_is_fail_closed_by_default() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("airvpn.toml");
    fs::write(&path, "").expect("config");
    let config = eddie_rs::airvpn::Config::load(&path).expect("default config");
    assert!(
        !config.skip_connect_check,
        "act=connect must stay fail-closed by default"
    );
}

#[test]
fn helper_is_dedicated_to_a_single_uid() {
    let multiple: HelperConfig = toml::from_str(
        "socket_path = \"/run/eddie-rs/helper.sock\"\nsocket_gid = 1000\nallowed_uids = [1000, 1001]\n",
    )
    .expect("parse");
    assert!(
        multiple.validate().is_err(),
        "several allowed UIDs must be refused"
    );
    let zero: HelperConfig = toml::from_str(
        "socket_path = \"/run/eddie-rs/helper.sock\"\nsocket_gid = 1000\nallowed_uids = []\n",
    )
    .expect("parse");
    assert!(
        zero.validate().is_err(),
        "an empty UID list must be refused"
    );
    let single: HelperConfig = toml::from_str(
        "socket_path = \"/run/eddie-rs/helper.sock\"\nsocket_gid = 1000\nallowed_uids = [1000]\n",
    )
    .expect("parse");
    assert!(single.validate().is_ok(), "a single UID must be accepted");
}

#[test]
fn helper_socket_path_must_be_normalized() {
    // Note: interior "." components are normalized away by Path::components()
    // and are therefore accepted, like the OS itself normalizes them.
    for socket_path in [
        "/tmp/../run/eddie-rs/helper.sock",
        "/run/eddie-rs/other.sock",
        "relative/helper.sock",
    ] {
        let config: HelperConfig = toml::from_str(&format!(
            "socket_path = \"{socket_path}\"\nsocket_gid = 0\nallowed_uids = [0]\n"
        ))
        .expect("parse");
        assert!(
            config.validate().is_err(),
            "socket_path must be refused: {socket_path}"
        );
    }
}

#[test]
fn pinned_rsa_key_is_4096_bits() {
    let modulus = BASE64
        .decode(AIRVPN_RSA_MODULUS_B64)
        .expect("base64 modulus");
    assert_eq!(
        modulus.len(),
        512,
        "the pinned AirVPN RSA key must remain 4096 bits"
    );
    assert_eq!(AIRVPN_RSA_EXPONENT_B64, "AQAB");
}

#[test]
fn manifest_rsa_rotation_is_refused() {
    let rotated = format!(
        "<manifest time=\"1\" next_update=\"2\" force_reauth_ts=\"0\" auth_rsa_modulus=\"{}\" auth_rsa_exponent=\"AQAB\"></manifest>",
        BASE64.encode([9_u8; 512])
    );
    let manifest = eddie_rs::airvpn::parse_manifest(&rotated).expect("parse");
    assert!(
        manifest
            .check_rsa_rotation(AIRVPN_RSA_MODULUS_B64, AIRVPN_RSA_EXPONENT_B64)
            .is_err(),
        "a manifest proposing a different RSA key must be refused"
    );

    let pinned = format!(
        "<manifest time=\"1\" next_update=\"2\" force_reauth_ts=\"0\" auth_rsa_modulus=\"{AIRVPN_RSA_MODULUS_B64}\" auth_rsa_exponent=\"AQAB\"></manifest>"
    );
    let manifest = eddie_rs::airvpn::parse_manifest(&pinned).expect("parse");
    assert!(
        manifest
            .check_rsa_rotation(AIRVPN_RSA_MODULUS_B64, AIRVPN_RSA_EXPONENT_B64)
            .is_ok(),
        "the pinned key itself must be accepted"
    );
}

#[test]
fn logs_never_contain_key_material() {
    let directory = tempfile::tempdir().expect("tempdir");
    let private = BASE64.encode([11_u8; 32]);
    let public = BASE64.encode([12_u8; 32]);
    let preshared = BASE64.encode([13_u8; 32]);
    let profile = directory.path().join("dummy.conf");
    fs::write(
        &profile,
        format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\n\n[Peer]\nPublicKey = {public}\nPresharedKey = {preshared}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n"
        ),
    )
    .expect("profile");
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).expect("chmod");

    let log = directory.path().join("eddie-rs.log");
    let missing_socket = directory.path().join("absent.sock");
    Command::cargo_bin("eddie-rs")
        .expect("binary")
        .arg("--socket")
        .arg(&missing_socket)
        .arg("--log-file")
        .arg(&log)
        .arg("-vvv")
        .arg("connect")
        .arg("--profile")
        .arg(&profile)
        .assert()
        .failure();

    let content = fs::read_to_string(&log).expect("log file");
    assert!(
        !content.contains(&private),
        "private key leaked into the logs"
    );
    assert!(
        !content.contains(&preshared),
        "preshared key leaked into the logs"
    );
    assert_eq!(
        fs::metadata(&log).expect("metadata").permissions().mode() & 0o777,
        0o600,
        "the log file must stay private"
    );
}
