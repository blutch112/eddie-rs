//! End-to-end test of the AirVPN protocol through a real local HTTP
//! server: the server opens the RSA envelope, decrypts the parameters with the
//! client's session key, checks their content then returns an encrypted XML
//! response. No external network access, no real data.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use eddie_rs::airvpn::crypto::{self, SessionKey};
use eddie_rs::airvpn::{parse_user, AirVpnClient, Config, Credentials, HttpTransport};
use rand::rngs::SysRng;
use rsa::pkcs1v15::Pkcs1v15Encrypt;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use zeroize::Zeroizing;

fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).expect("hex");
            output.push(u8::from_str_radix(hex, 16).expect("byte"));
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    output
}

fn user_xml() -> String {
    format!(
        "<user login=\"utilisateur-test\" ts=\"1700000000\" wg_public_key=\"{}\">\n  <keys>\n    <key name=\"Default\" wg_private_key=\"{}\" wg_ipv4=\"10.66.66.2\" wg_dns_ipv4=\"10.66.66.1\"/>\n  </keys>\n</user>",
        BASE64.encode([2_u8; 32]),
        BASE64.encode([1_u8; 32])
    )
}

#[test]
fn login_over_real_http_with_encrypted_envelope() {
    let private_key = PrivateKey::new(&mut SysRng, 4096).expect("RSA key");
    let public_key = PublicKey::from(&private_key);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut content_length = 0_usize;
        let mut request_line = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("line");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if request_line.is_empty() {
                request_line = line.clone();
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = value.trim().parse().expect("content-length");
            }
        }
        let mut body = vec![0_u8; content_length];
        reader.read_exact(&mut body).expect("body");
        assert!(request_line.starts_with("POST / HTTP/1.1"));

        // Opens the envelope like the AirVPN server would.
        let body = String::from_utf8(body).expect("UTF-8 body");
        let (s_part, d_part) = body.split_once("&d=").expect("s and d fields");
        let wrapped = BASE64
            .decode(percent_decode(s_part.strip_prefix("s=").expect("s")))
            .expect("s Base64");
        let plain = private_key
            .decrypt(Pkcs1v15Encrypt, &wrapped)
            .expect("RSA unwrap");
        let session_params = crypto::decode_assoc(&plain).expect("session parameters");
        let key: [u8; 32] = session_params[0].1.clone().try_into().expect("32-byte key");
        let iv: [u8; 16] = session_params[1].1.clone().try_into().expect("16-byte IV");
        let session = SessionKey::from_raw(key, iv);

        let encrypted = BASE64.decode(percent_decode(d_part)).expect("d Base64");
        let decrypted = crypto::decrypt_response(&session, &encrypted).expect("parameters");
        let params = crypto::decode_assoc(decrypted.as_bytes()).expect("assoc");
        let find = |name: &str| {
            params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(find("act").as_deref(), Some(b"user".as_slice()));
        assert_eq!(
            find("login").as_deref(),
            Some(b"utilisateur-test".as_slice())
        );
        assert_eq!(
            find("password").as_deref(),
            Some(b"mot-de-passe-test".as_slice())
        );
        assert!(find("software")
            .expect("software")
            .starts_with(b"eddie-rs_"));

        // Responds with the user XML encrypted with the session key.
        let response = crypto::encrypt_raw(&session, user_xml().as_bytes());
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        );
        stream.write_all(headers.as_bytes()).expect("headers");
        stream.write_all(&response).expect("body");
    });

    let directory = tempfile::tempdir().expect("tempdir");
    let config_path = directory.path().join("airvpn.toml");
    std::fs::write(
        &config_path,
        format!(
            "bootstrap_urls = [\"http://{address}/\"]\nrsa_modulus = \"{}\"\nrsa_exponent = \"{}\"\ntimeout_secs = 5\n",
            BASE64.encode(public_key.n().as_ref().to_be_bytes()),
            BASE64.encode(public_key.e().to_be_bytes())
        ),
    )
    .expect("configuration");
    let config = Config::load(&config_path).expect("config");
    let client = AirVpnClient::new(HttpTransport::default(), config).expect("client");
    let credentials = Credentials {
        login: Zeroizing::new("utilisateur-test".to_string()),
        password: Zeroizing::new("mot-de-passe-test".to_string()),
    };

    let xml = client.login(&credentials).expect("login HTTP");
    let user = parse_user(&xml).expect("user");
    assert_eq!(user.login, "utilisateur-test");
    assert_eq!(user.keys.len(), 1);
    server.join().expect("server");
}
