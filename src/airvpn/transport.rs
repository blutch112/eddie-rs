//! Bounded HTTP transport for the AirVPN bootstrap.
//!
//! Guarantees: `http`/`https` schemes only, no redirect followed
//! (the POST body contains encrypted credentials that must never be
//! sent to another host), global timeout, capped response size and
//! error messages that never reproduce the response body.

use std::io::Read;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::trf;

pub trait Transport {
    fn post_form(
        &self,
        url: &str,
        body: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>>;
}

#[derive(Clone, Debug)]
pub struct HttpTransport {
    agent: ureq::Agent,
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                // Never follow a redirect: the body contains
                // credentials (encrypted) and a redirect could
                // send them to a third-party host.
                .redirects(0)
                .build(),
        }
    }
}

impl Transport for HttpTransport {
    fn post_form(
        &self,
        url: &str,
        body: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>> {
        check_url_scheme(url)?;
        let request = self
            .agent
            .post(url)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .set(
                "User-Agent",
                concat!("eddie-rs/", env!("CARGO_PKG_VERSION")),
            )
            .timeout(timeout);
        match request.send_bytes(body) {
            Ok(response) => {
                // Eddie only accepts HTTP 200; with redirects(0), ureq
                // returns 3xx as Ok responses: they must be refused
                // explicitly to never treat a redirect as
                // an API response.
                if response.status() != 200 {
                    return Err(Error::AirVpn(trf!(
                        "the bootstrap server answered HTTP {0}",
                        response.status()
                    )));
                }
                read_limited(response, max_response_bytes)
            }
            Err(ureq::Error::Status(code, _)) => Err(Error::AirVpn(trf!(
                "the bootstrap server answered HTTP {0}",
                code
            ))),
            Err(ureq::Error::Transport(transport)) => Err(Error::AirVpn(trf!(
                "cannot contact the bootstrap server: {0}",
                transport
            ))),
        }
    }
}

pub fn check_url_scheme(url: &str) -> Result<()> {
    if url.starts_with("https://") || url.starts_with("http://") {
        Ok(())
    } else {
        Err(Error::Config(trf!(
            "unsupported bootstrap URL (http/https only): {0}",
            url
        )))
    }
}

fn read_limited(response: ureq::Response, max_response_bytes: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(max_response_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_response_bytes {
        return Err(Error::AirVpn(trf!(
            "response too large (limit {0} bytes)",
            max_response_bytes
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    /// Small throwaway HTTP server that returns a prepared raw response.
    fn serve_once(
        status_line: &'static str,
        headers: &'static str,
        body: Vec<u8>,
    ) -> (String, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut received = Vec::new();
            let mut content_length = 0_usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("line");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse().expect("content-length");
                }
                received.extend_from_slice(line.as_bytes());
            }
            let mut body_received = vec![0_u8; content_length];
            reader.read_exact(&mut body_received).expect("body");
            received.extend_from_slice(&body_received);
            let response = format!("{status_line}\r\n{headers}\r\n");
            stream.write_all(response.as_bytes()).expect("headers");
            stream.write_all(&body).expect("body");
            received
        });
        (format!("http://{address}/"), handle)
    }

    #[test]
    fn post_form_returns_bounded_body() {
        let (url, handle) = serve_once(
            "HTTP/1.1 200 OK",
            "Content-Length: 5\r\nConnection: close\r\n",
            b"hello".to_vec(),
        );
        let transport = HttpTransport::default();
        let body = transport
            .post_form(&url, b"s=abc&d=def", Duration::from_secs(5), 1024)
            .expect("response");
        assert_eq!(body, b"hello");
        let received = handle.join().expect("server");
        let received = String::from_utf8(received).expect("UTF-8 request");
        assert!(received.starts_with("POST / HTTP/1.1"));
        assert!(received
            .to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded"));
        assert!(received.ends_with("s=abc&d=def"));
    }

    #[test]
    fn post_form_rejects_error_status_and_redirect() {
        let transport = HttpTransport::default();
        let (url, handle) = serve_once(
            "HTTP/1.1 500 Internal Server Error",
            "Content-Length: 0\r\nConnection: close\r\n",
            Vec::new(),
        );
        let error = transport
            .post_form(&url, b"x", Duration::from_secs(5), 1024)
            .expect_err("HTTP 500 refused");
        assert!(error.to_string().contains("500"));
        handle.join().expect("server");

        let (url, handle) = serve_once(
            "HTTP/1.1 302 Found",
            "Location: http://127.0.0.1:9/\r\nContent-Length: 0\r\nConnection: close\r\n",
            Vec::new(),
        );
        let error = transport
            .post_form(&url, b"x", Duration::from_secs(5), 1024)
            .expect_err("redirect refused");
        assert!(error.to_string().contains("302"));
        handle.join().expect("server");
    }

    #[test]
    fn post_form_enforces_size_limit() {
        let (url, handle) = serve_once(
            "HTTP/1.1 200 OK",
            "Content-Length: 100\r\nConnection: close\r\n",
            vec![b'A'; 100],
        );
        let transport = HttpTransport::default();
        let error = transport
            .post_form(&url, b"x", Duration::from_secs(5), 16)
            .expect_err("oversized response refused");
        assert!(error.to_string().contains("too large"));
        handle.join().expect("server");
    }

    #[test]
    fn rejects_non_http_schemes() {
        assert!(check_url_scheme("ftp://example.com").is_err());
        assert!(check_url_scheme("file:///etc/passwd").is_err());
        assert!(check_url_scheme("https://example.com").is_ok());
        assert!(check_url_scheme("http://127.0.0.1").is_ok());
    }
}
