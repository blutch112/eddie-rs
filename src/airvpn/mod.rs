//! AirVPN provider client, limited to WireGuard.
//!
//! Flow reproduced from Eddie: `act=manifest` (list of servers and modes),
//! `act=user` (account WireGuard keys and addresses), `act=connect`
//! (authorization before connecting), then generation of a validated profile and
//! application via the existing root helper.
//!
//! Deliberate security differences:
//! - the bootstrap RSA key is pinned in the binary and any rotation
//!   proposed by the remote manifest is refused by default;
//! - no HTTP redirect is followed and responses are bounded;
//! - credentials and the key cache are read/written as `0600` with
//!   `O_NOFOLLOW`, and secrets are zeroized;
//! - the decrypted XML is validated syntactically and semantically (AES-CBC
//!   without MAC remains malleable, as in Eddie).

mod build;
mod cache;
mod config;
mod credentials;
pub mod crypto;
mod files;
mod manifest;
mod transport;

#[cfg(test)]
mod fixtures;

pub(crate) use build::is_dangerous_endpoint;
pub use build::{build_profile, ConnectOptions, IpLayer, DEFAULT_PERSISTENT_KEEPALIVE};
pub use cache::Cache;
pub use config::{set_default_key, Config};
pub use credentials::{read_credentials, write_credentials, Credentials};
pub(crate) use files::{read_private_file, write_private_file};
pub use manifest::{
    check_envelope, parse_manifest, parse_user, Manifest, Mode, Server, UserData, UserKey,
};
pub use transport::{HttpTransport, Transport};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rsa::PublicKey;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::{tr, trf};

/// Bootstrap URLs shipped with Eddie (`resources/providers/AirVPN.json`).
pub const DEFAULT_BOOTSTRAP_URLS: [&str; 6] = [
    "http://63.33.78.166",
    "http://54.93.175.114",
    "http://82.196.3.205",
    "http://63.33.116.50",
    "http://[2a03:b0c0:0:1010::9b:c001]",
    "http://bootme.org",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectAuthorization {
    Granted,
    Denied {
        message: String,
        action: Option<String>,
    },
}

pub struct AirVpnClient<T: Transport> {
    transport: T,
    config: Config,
    public_key: PublicKey,
}

impl<T: Transport> AirVpnClient<T> {
    pub fn new(transport: T, config: Config) -> Result<Self> {
        let public_key = config.public_key()?;
        Ok(Self {
            transport,
            config,
            public_key,
        })
    }

    /// `act=user`: authenticates and returns the user node XML.
    pub fn login(&self, credentials: &Credentials) -> Result<Zeroizing<String>> {
        self.fetch(&[("act", "user".to_string())], credentials)
    }

    /// `act=manifest`: returns the manifest XML (servers, modes, URLs).
    pub fn refresh_manifest(
        &self,
        credentials: &Credentials,
        last_ts: i64,
    ) -> Result<Zeroizing<String>> {
        self.fetch(
            &[("act", "manifest".to_string()), ("ts", last_ts.to_string())],
            credentials,
        )
    }

    /// `act=connect`: AirVPN authorization before establishing the session.
    /// The `<connect>` root is required: any other form is refused.
    pub fn authorize_connect(
        &self,
        credentials: &Credentials,
        server: &str,
    ) -> Result<ConnectAuthorization> {
        let xml = self.fetch(
            &[
                ("act", "connect".to_string()),
                ("server", server.to_string()),
            ],
            credentials,
        )?;
        let document = manifest::parse_xml(&xml)?;
        let root = document.root_element();
        if root.tag_name().name() != "connect" {
            return Err(Error::AirVpn(trf!(
                "unexpected act=connect response (root <{0}>)",
                root.tag_name().name()
            )));
        }
        match root.attribute("message") {
            Some(message) if !message.is_empty() => Ok(ConnectAuthorization::Denied {
                message: message.to_string(),
                action: root.attribute("message_action").map(str::to_string),
            }),
            _ => Ok(ConnectAuthorization::Granted),
        }
    }

    /// Sends an encrypted request trying each bootstrap URL, like
    /// `Service.FetchUrls()` in Eddie. A new session key is generated
    /// for each host contacted.
    pub fn fetch(
        &self,
        params: &[(&str, String)],
        credentials: &Credentials,
    ) -> Result<Zeroizing<String>> {
        let mut attempted = 0_usize;
        let mut last_error: Option<String> = None;
        for url in &self.config.bootstrap_urls {
            if self.config.require_tls && !url.starts_with("https://") {
                continue;
            }
            attempted += 1;
            match self.fetch_url(url, params, credentials) {
                Ok(xml) => return Ok(xml),
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        if attempted == 0 {
            return Err(Error::AirVpn(
                tr!("no usable bootstrap URL (require_tls demands https://)").into_owned(),
            ));
        }
        Err(Error::AirVpn(trf!(
            "failure on the {0} bootstrap server(s) contacted; last error: {1}",
            attempted,
            last_error.unwrap_or_else(|| tr!("unknown").into_owned())
        )))
    }

    fn fetch_url(
        &self,
        url: &str,
        params: &[(&str, String)],
        credentials: &Credentials,
    ) -> Result<Zeroizing<String>> {
        transport::check_url_scheme(url)?;
        let session = crypto::SessionKey::generate();

        let mut full = SecretParams::default();
        for (key, value) in params {
            full.push(key, value.clone());
        }
        full.push("login", credentials.login.as_str().to_owned());
        full.push("password", credentials.password.as_str().to_owned());
        full.push(
            "software",
            self.config
                .software
                .clone()
                .unwrap_or_else(|| format!("eddie-rs_{}", env!("CARGO_PKG_VERSION"))),
        );
        full.push("arch", std::env::consts::ARCH.to_string());
        full.push("system", format!("linux_{}", std::env::consts::ARCH));
        full.push(
            "version",
            self.config.version.clone().unwrap_or_else(|| {
                // Protocol version required by the AirVPN bootstrap:
                // 305 corresponds to Eddie 2.27.3. The server refuses clients
                // whose version is not supported ("Incompatible version")
                // before even authenticating; the `software` name, however, is
                // not filtered (observed on the real service). To be updated if
                // AirVPN raises the minimum accepted version.
                "305".to_string()
            }),
        );

        let wrapped = crypto::wrap_session(&self.public_key, &session)?;
        let encrypted = crypto::encrypt_params(&session, &full.0);
        // Every encoding step carries (encrypted) credential material:
        // keep each temporary zeroized (issue #11).
        let wrapped_b64 = Zeroizing::new(BASE64.encode(&wrapped));
        let encrypted_b64 = Zeroizing::new(BASE64.encode(&encrypted));
        let s_part = Zeroizing::new(percent_encode(&wrapped_b64));
        let d_part = Zeroizing::new(percent_encode(&encrypted_b64));
        let body = Zeroizing::new(format!("s={}&d={}", s_part.as_str(), d_part.as_str()));

        let ciphertext = Zeroizing::new(self.transport.post_form(
            url,
            body.as_bytes(),
            self.config.timeout,
            self.config.max_response_bytes,
        )?);
        let xml = crypto::decrypt_response(&session, &ciphertext)?;
        check_envelope(&xml)?;
        Ok(xml)
    }
}

/// Parameters containing secrets, zeroized on destruction.
#[derive(Default)]
struct SecretParams(Vec<(String, String)>);

impl SecretParams {
    fn push(&mut self, key: &str, value: String) {
        self.0.push((key.to_string(), value));
    }
}

impl Drop for SecretParams {
    fn drop(&mut self) {
        for (key, value) in &mut self.0 {
            key.zeroize();
            value.zeroize();
        }
    }
}

/// Encoding identical to `Uri.EscapeDataString` (used by Eddie for the POST).
fn percent_encode(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char)
            }
            _ => output.push_str(&format!("%{byte:02X}")),
        }
    }
    output
}

#[cfg(test)]
fn percent_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(Error::AirVpn("encodage percent invalide".into()));
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| Error::AirVpn("encodage percent invalide".into()))?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| Error::AirVpn("encodage percent invalide".into()))?;
            output.push(value);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airvpn::crypto::SessionKey;
    use crate::airvpn::fixtures;
    use rsa::pkcs1v15::Pkcs1v15Encrypt;
    use rsa::traits::PublicKeyParts;
    use rsa::PrivateKey;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    type Requests = Arc<Mutex<Vec<Vec<(String, Vec<u8>)>>>>;

    /// Mock that plays the role of the AirVPN server: it opens the RSA envelope,
    /// decrypts the parameters, records them, then encrypts its XML response
    /// with the client's session key.
    struct MockTransport {
        private_key: &'static PrivateKey,
        response_xml: Arc<Mutex<String>>,
        requests: Requests,
        fail: bool,
    }

    impl MockTransport {
        fn new(response_xml: &str) -> (Self, Arc<Mutex<String>>, Requests) {
            let response = Arc::new(Mutex::new(response_xml.to_string()));
            let requests = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    private_key: crypto::tests::test_private_key(),
                    response_xml: Arc::clone(&response),
                    requests: Arc::clone(&requests),
                    fail: false,
                },
                response,
                requests,
            )
        }

        fn config(&self, urls: &[&str]) -> Config {
            let public = PublicKey::from(self.private_key);
            Config::test_config(
                urls.iter().map(|url| (*url).to_string()).collect(),
                BASE64.encode(public.n().to_be_bytes()),
                BASE64.encode(public.e().to_be_bytes()),
            )
        }
    }

    impl Transport for MockTransport {
        fn post_form(
            &self,
            _url: &str,
            body: &[u8],
            _timeout: Duration,
            _max_response_bytes: usize,
        ) -> Result<Vec<u8>> {
            let body =
                std::str::from_utf8(body).map_err(|_| Error::AirVpn("corps non UTF-8".into()))?;
            let (s_part, d_part) = body
                .split_once("&d=")
                .ok_or_else(|| Error::AirVpn("corps POST mal formé".into()))?;
            let s_b64 = s_part
                .strip_prefix("s=")
                .ok_or_else(|| Error::AirVpn("champ s absent".into()))?;
            let wrapped = BASE64
                .decode(percent_decode(s_b64)?)
                .map_err(|_| Error::AirVpn("s Base64 invalide".into()))?;
            let plain = self
                .private_key
                .decrypt(Pkcs1v15Encrypt, &wrapped)
                .map_err(|_| Error::AirVpn("ouverture RSA impossible".into()))?;
            let session_params = crypto::decode_assoc(&plain)?;
            let key: [u8; 32] = session_params[0]
                .1
                .clone()
                .try_into()
                .map_err(|_| Error::AirVpn("clé de session de taille invalide".into()))?;
            let iv: [u8; 16] = session_params[1]
                .1
                .clone()
                .try_into()
                .map_err(|_| Error::AirVpn("IV de session de taille invalide".into()))?;
            let session = SessionKey::from_raw(key, iv);

            let encrypted = BASE64
                .decode(percent_decode(d_part)?)
                .map_err(|_| Error::AirVpn("d Base64 invalide".into()))?;
            let decrypted = crypto::decrypt_response(&session, &encrypted)?;
            let request_params = crypto::decode_assoc(decrypted.as_bytes())?;
            self.requests.lock().expect("lock").push(request_params);

            if self.fail {
                return Err(Error::AirVpn("échec simulé du mock".into()));
            }
            let response = self.response_xml.lock().expect("lock").clone();
            Ok(crypto::encrypt_raw(&session, response.as_bytes()).to_vec())
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            login: Zeroizing::new("utilisateur-test".to_string()),
            password: Zeroizing::new("mot-de-passe-test".to_string()),
        }
    }

    fn param<'a>(request: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
        request
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_slice())
    }

    #[test]
    fn login_exchange_matches_eddie_protocol() {
        let (mock, _response, requests) = MockTransport::new(&fixtures::user_xml());
        let config = mock.config(&["http://mock.local"]);
        let client = AirVpnClient::new(mock, config).expect("client");

        let xml = client.login(&credentials()).expect("login");
        let user = parse_user(&xml).expect("parsed user");
        assert_eq!(user.login, "utilisateur-test");

        let requests = requests.lock().expect("lock");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(param(request, "act"), Some(b"user".as_slice()));
        assert_eq!(
            param(request, "login"),
            Some(b"utilisateur-test".as_slice())
        );
        assert_eq!(
            param(request, "password"),
            Some(b"mot-de-passe-test".as_slice())
        );
        assert!(param(request, "software")
            .expect("software")
            .starts_with(b"eddie-rs_"));
        assert_eq!(
            param(request, "arch"),
            Some(std::env::consts::ARCH.as_bytes())
        );
        assert!(param(request, "system").is_some());
        assert!(param(request, "version").is_some());
    }

    #[test]
    fn manifest_and_connect_authorization_flow() {
        let (mock, response, requests) = MockTransport::new(&fixtures::manifest_xml());
        let config = mock.config(&["http://mock.local"]);
        let client = AirVpnClient::new(mock, config).expect("client");

        let xml = client
            .refresh_manifest(&credentials(), 42)
            .expect("manifest");
        let manifest = parse_manifest(&xml).expect("parsed manifest");
        assert!(manifest.server("Aldebaran").is_some());
        {
            let requests = requests.lock().expect("lock");
            let request = &requests[0];
            assert_eq!(param(request, "act"), Some(b"manifest".as_slice()));
            assert_eq!(param(request, "ts"), Some(b"42".as_slice()));
        }

        response
            .lock()
            .expect("lock")
            .replace_range(.., "<connect/>");
        assert_eq!(
            client
                .authorize_connect(&credentials(), "Aldebaran")
                .expect("authorization"),
            ConnectAuthorization::Granted
        );

        response.lock().expect("lock").replace_range(
            ..,
            "<connect message=\"trop de connexions\" message_action=\"stop\"/>",
        );
        assert_eq!(
            client
                .authorize_connect(&credentials(), "Aldebaran")
                .expect("authorization"),
            ConnectAuthorization::Denied {
                message: "trop de connexions".to_string(),
                action: Some("stop".to_string())
            }
        );
        let requests = requests.lock().expect("lock");
        let last = requests.last().expect("connect request");
        assert_eq!(param(last, "act"), Some(b"connect".as_slice()));
        assert_eq!(param(last, "server"), Some(b"Aldebaran".as_slice()));
    }

    #[test]
    fn error_attribute_and_transport_failures_try_next_bootstrap() {
        // Response with error attribute: each URL is tried then global failure.
        let (mock, _response, requests) = MockTransport::new("<manifest error=\"denied\"/>");
        let config = mock.config(&["http://a.local", "http://b.local"]);
        let client = AirVpnClient::new(mock, config).expect("client");
        let error = client.login(&credentials()).expect_err("expected error");
        assert!(error.to_string().contains("2 bootstrap server(s)"));
        assert_eq!(requests.lock().expect("lock").len(), 2);

        // Transport failing on the first URL, success on the second:
        // the single mock fails everywhere, hence the final error.
        let (mock, _response, _requests) = MockTransport::new(&fixtures::user_xml());
        let config = mock.config(&["http://a.local"]);
        let mut client = AirVpnClient::new(mock, config).expect("client");
        client.transport.fail = true;
        assert!(client.login(&credentials()).is_err());
    }

    #[test]
    fn require_tls_skips_plain_http_urls() {
        let (mock, _response, requests) = MockTransport::new(&fixtures::user_xml());
        let mut config = mock.config(&["http://mock.local"]);
        config.require_tls = true;
        let client = AirVpnClient::new(mock, config).expect("client");
        let error = client.login(&credentials()).expect_err("http refused");
        assert!(error.to_string().contains("require_tls"));
        assert!(requests.lock().expect("lock").is_empty());
    }

    #[test]
    fn corrupted_response_is_rejected() {
        let (mock, _response, _requests) = MockTransport::new(&fixtures::user_xml());
        let config = mock.config(&["http://mock.local"]);
        let client = AirVpnClient::new(mock, config).expect("client");
        // Malformed XML response once decrypted.
        client
            .transport
            .response_xml
            .lock()
            .expect("lock")
            .replace_range(.., "<user><keys>");
        assert!(client.login(&credentials()).is_err());
    }

    #[test]
    fn connect_authorization_rejects_unexpected_root() {
        let (mock, response, _requests) = MockTransport::new("<connect/>");
        let config = mock.config(&["http://mock.local"]);
        let client = AirVpnClient::new(mock, config).expect("client");
        response
            .lock()
            .expect("lock")
            .replace_range(.., "<user login=\"x\"/>");
        let error = client
            .authorize_connect(&credentials(), "Aldebaran")
            .expect_err("unexpected root refused");
        assert!(error.to_string().contains("unexpected"));
    }

    #[test]
    fn percent_round_trip() {
        let encoded = percent_encode("a+b/c=d%e");
        assert_eq!(encoded, "a%2Bb%2Fc%3Dd%25e");
        assert_eq!(percent_decode(&encoded).expect("decoding"), b"a+b/c=d%e");
        assert!(percent_decode("%2").is_err());
        assert!(percent_decode("%ZZ").is_err());
    }
}
