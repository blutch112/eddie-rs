use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::MAX_PROFILE_BYTES;
use crate::{tr, trf};

pub const WG_FW_MARK: u32 = 51_820;
pub const ROUTE_TABLE: u32 = 51_820;
pub const RULE_PRIORITY: u32 = 32_764;
/// Inverse split tunnel (`connect --split`): excluded applications are
/// marked by the eBPF program and looked up in the main table at this
/// priority, before the tunnel diversion rule ([`RULE_PRIORITY`]).
pub const SPLIT_RULE_PRIORITY_MAIN: u32 = 32_760;
/// Fail-closed companion of [`SPLIT_RULE_PRIORITY_MAIN`]: marked traffic
/// whose main-table lookup fails is answered `unreachable` here instead of
/// falling through to the tunnel diversion rule (no silent leak into the
/// tunnel for an excluded application).
pub const SPLIT_RULE_PRIORITY_UNREACHABLE: u32 = 32_761;
/// Length of a kernel comm (including the terminating NUL): process names
/// are matched on at most 15 characters.
pub const COMM_LEN: usize = 16;

/// Builds the 16-byte map key for a process name: truncated to the kernel
/// comm limit (15 usable characters) and NUL-padded. Both the client (which
/// stores selections) and the root helper (which populates the eBPF map) use
/// this so a stored name always matches the kernel comm of the process.
pub fn comm_key(name: &str) -> [u8; COMM_LEN] {
    let mut key = [0u8; COMM_LEN];
    let bytes = name.as_bytes();
    let len = bytes.len().min(COMM_LEN - 1);
    key[..len].copy_from_slice(&bytes[..len]);
    key
}

/// Validates an application (process) name for the split-tunnel selection:
/// ASCII alphanumerics plus '.', '_', '-' and '+', non-empty. The root
/// helper re-checks this authoritatively on every apply.
pub fn valid_app_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

#[derive(Serialize, Deserialize)]
pub struct WireGuardProfile {
    pub addresses: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    private_key: String,
    pub peer: PeerConfig,
}

#[derive(Serialize, Deserialize)]
pub struct PeerConfig {
    pub public_key: String,
    preshared_key: Option<String>,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
}

impl WireGuardProfile {
    /// Builds a profile programmatically (for example from AirVPN data)
    /// by applying exactly the same validations as file parsing.
    pub fn new(
        addresses: Vec<IpNet>,
        dns: Vec<IpAddr>,
        mtu: Option<u16>,
        listen_port: Option<u16>,
        private_key: String,
        peer: PeerConfig,
    ) -> Result<Self> {
        let profile = Self {
            addresses,
            dns,
            mtu,
            listen_port,
            private_key,
            peer,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        if self.addresses.is_empty() {
            return Err(Error::Profile(
                tr!("at least one interface address is required").into_owned(),
            ));
        }
        if self.dns.is_empty() {
            return Err(Error::Profile(
                tr!("at least one DNS server is required to prevent a DNS leak").into_owned(),
            ));
        }
        if self.peer.allowed_ips.is_empty() {
            return Err(Error::Profile(
                tr!("AllowedIPs cannot be empty").into_owned(),
            ));
        }
        if self.peer.endpoint.port() == 0 {
            return Err(Error::Profile(
                tr!("the endpoint port must be non-zero").into_owned(),
            ));
        }
        if self.peer.endpoint.ip().is_unspecified()
            || self.peer.endpoint.ip().is_multicast()
            || self.peer.endpoint.ip().is_loopback()
        {
            return Err(Error::Profile(tr!("invalid endpoint IP").into_owned()));
        }
        if self
            .dns
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
        {
            return Err(Error::Profile(
                tr!("loopback, unspecified or multicast DNS server refused").into_owned(),
            ));
        }
        for dns in &self.dns {
            let covered =
                self.peer.allowed_ips.iter().any(|network| {
                    network.addr().is_ipv4() == dns.is_ipv4() && network.contains(dns)
                });
            if !covered {
                return Err(Error::Profile(trf!(
                    "DNS {0} is not covered by any AllowedIPs of the same family",
                    dns
                )));
            }
        }
        if self.mtu.is_some_and(|mtu| mtu < 1280) {
            return Err(Error::Profile(
                tr!("the minimum accepted MTU is 1280").into_owned(),
            ));
        }
        if self.listen_port == Some(0) {
            return Err(Error::Profile(
                tr!("ListenPort must be non-zero").into_owned(),
            ));
        }
        validate_key("PrivateKey", &self.private_key)?;
        validate_key("PublicKey", &self.peer.public_key)?;
        if let Some(key) = &self.peer.preshared_key {
            validate_key("PresharedKey", key)?;
        }
        Ok(())
    }

    pub fn to_wg_config(&self) -> Zeroizing<String> {
        // The private key goes straight into the zeroized output buffer:
        // no intermediate plain copy is ever created.
        let mut output =
            Zeroizing::new(format!("[Interface]\nPrivateKey = {}\n", self.private_key));
        if let Some(port) = self.listen_port {
            output.push_str(&format!("ListenPort = {port}\n"));
        }
        output.push_str(&format!("FwMark = {}\n", WG_FW_MARK));
        output.push_str("\n[Peer]\n");
        output.push_str(&format!("PublicKey = {}\n", self.peer.public_key));
        if let Some(key) = &self.peer.preshared_key {
            // The format! temporary carries the preshared key: zeroize it.
            let line = Zeroizing::new(format!("PresharedKey = {key}\n"));
            output.push_str(&line);
        }
        output.push_str(&format!(
            "AllowedIPs = {}\n",
            join_networks(&self.peer.allowed_ips)
        ));
        output.push_str(&format!("Endpoint = {}\n", self.peer.endpoint));
        if let Some(keepalive) = self.peer.persistent_keepalive {
            output.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
        output
    }

    pub fn summary(&self) -> String {
        trf!(
            "addresses={0} dns={1} endpoint={2} allowed_ips={3} mtu={4}",
            join_networks(&self.addresses),
            join_ips(&self.dns),
            self.peer.endpoint,
            join_networks(&self.peer.allowed_ips),
            self.mtu
                .map(|value| value.to_string())
                .unwrap_or_else(|| "auto".into())
        )
    }
}

impl fmt::Debug for WireGuardProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardProfile")
            .field("addresses", &self.addresses)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("listen_port", &self.listen_port)
            .field("private_key", &tr!("<hidden>"))
            .field("peer", &self.peer)
            .finish()
    }
}

impl Drop for WireGuardProfile {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerConfig")
            .field("public_key", &self.public_key)
            .field("preshared_key", &tr!("<hidden>"))
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

impl Drop for PeerConfig {
    fn drop(&mut self) {
        if let Some(key) = &mut self.preshared_key {
            key.zeroize();
        }
    }
}

impl PeerConfig {
    pub fn new(
        public_key: String,
        preshared_key: Option<String>,
        endpoint: SocketAddr,
        allowed_ips: Vec<IpNet>,
        persistent_keepalive: Option<u16>,
    ) -> Self {
        Self {
            public_key,
            preshared_key,
            endpoint,
            allowed_ips,
            persistent_keepalive,
        }
    }

    pub fn preshared_key(&self) -> Option<&str> {
        self.preshared_key.as_deref()
    }
}

pub fn parse(input: &str) -> Result<WireGuardProfile> {
    if input.len() > MAX_PROFILE_BYTES {
        return Err(Error::Profile(tr!("profile too large").into_owned()));
    }

    // Directive values can carry the PrivateKey/PresharedKey: the maps hold
    // zeroizing strings so every return path erases them (issue #11).
    let mut interface: Option<BTreeMap<String, Zeroizing<String>>> = None;
    let mut peers: Vec<BTreeMap<String, Zeroizing<String>>> = Vec::new();
    let mut section = Section::None;

    for (index, raw_line) in input.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(profile_line(line_number, &tr!("malformed section")));
            }
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => {
                    if interface.is_some() {
                        return Err(profile_line(
                            line_number,
                            &tr!("duplicate [Interface] section"),
                        ));
                    }
                    interface = Some(BTreeMap::new());
                    Section::Interface
                }
                "peer" => {
                    peers.push(BTreeMap::new());
                    Section::Peer(peers.len() - 1)
                }
                _ => return Err(profile_line(line_number, &tr!("unknown section"))),
            };
            continue;
        }

        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| profile_line(line_number, &tr!("directive without '='")))?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            return Err(profile_line(line_number, &tr!("empty key or value")));
        }
        let target = match section {
            Section::None => {
                return Err(profile_line(
                    line_number,
                    &tr!("directive outside a section"),
                ))
            }
            Section::Interface => interface.as_mut().expect("interface initialized"),
            Section::Peer(index) => &mut peers[index],
        };
        if target
            .insert(key, Zeroizing::new(value.to_string()))
            .is_some()
        {
            return Err(profile_line(line_number, &tr!("duplicate directive")));
        }
    }

    let interface =
        interface.ok_or_else(|| Error::Profile(tr!("missing [Interface] section").into_owned()))?;
    if peers.len() != 1 {
        return Err(Error::Profile(trf!(
            "exactly one [Peer] section is required for the MVP; {0} found",
            peers.len()
        )));
    }
    let peer = peers.pop().expect("peer present");

    ensure_known(
        &interface,
        &["privatekey", "address", "dns", "mtu", "listenport"],
    )?;
    ensure_known(
        &peer,
        &[
            "publickey",
            "presharedkey",
            "allowedips",
            "endpoint",
            "persistentkeepalive",
        ],
    )?;

    let private_key = required(&interface, "privatekey")?.to_string();
    let addresses = parse_networks(required(&interface, "address")?)?;
    let dns = parse_ips(required(&interface, "dns")?)?;
    let mtu = optional(&interface, "mtu")
        .map(|value| parse_number("MTU", value))
        .transpose()?;
    let listen_port = optional(&interface, "listenport")
        .map(|value| parse_number("ListenPort", value))
        .transpose()?;

    let peer = PeerConfig {
        public_key: required(&peer, "publickey")?.to_string(),
        preshared_key: optional(&peer, "presharedkey").map(str::to_string),
        endpoint: required(&peer, "endpoint")?
            .parse::<SocketAddr>()
            .map_err(|_| {
                Error::Profile(tr!("Endpoint must be a numeric IP with a port").into_owned())
            })?,
        allowed_ips: parse_networks(required(&peer, "allowedips")?)?,
        persistent_keepalive: optional(&peer, "persistentkeepalive")
            .map(|value| parse_number("PersistentKeepalive", value))
            .transpose()?,
    };

    let profile = WireGuardProfile {
        addresses,
        dns,
        mtu,
        listen_port,
        private_key,
        peer,
    };
    profile.validate()?;
    Ok(profile)
}

pub fn read_file(path: &Path) -> Result<WireGuardProfile> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Profile(
            tr!("the profile must be a regular file").into_owned(),
        ));
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        return Err(Error::Profile(tr!("profile too large").into_owned()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Profile(
            tr!("permissions too broad; run chmod 600 on the profile").into_owned(),
        ));
    }
    // SAFETY: geteuid takes no argument and has no security prerequisite.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(Error::Profile(
            tr!("the profile must be owned by the current user").into_owned(),
        ));
    }
    // Zeroizing from the start of reading: the buffer holds the
    // PrivateKey/PresharedKey and is erased on every return path.
    let mut content = Zeroizing::new(String::new());
    file.take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_string(&mut content)?;
    if content.len() > MAX_PROFILE_BYTES {
        return Err(Error::Profile(tr!("profile too large").into_owned()));
    }
    parse(&content)
}

#[derive(Clone, Copy)]
enum Section {
    None,
    Interface,
    Peer(usize),
}

fn ensure_known(values: &BTreeMap<String, Zeroizing<String>>, allowed: &[&str]) -> Result<()> {
    for key in values.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(Error::Profile(trf!(
                "forbidden or unknown directive '{0}'",
                key
            )));
        }
    }
    Ok(())
}

fn required<'a>(values: &'a BTreeMap<String, Zeroizing<String>>, key: &str) -> Result<&'a str> {
    values
        .get(key)
        .map(|value| value.as_str())
        .ok_or_else(|| Error::Profile(trf!("missing required directive '{0}'", key)))
}

fn optional<'a>(values: &'a BTreeMap<String, Zeroizing<String>>, key: &str) -> Option<&'a str> {
    values.get(key).map(|value| value.as_str())
}

fn parse_networks(value: &str) -> Result<Vec<IpNet>> {
    split_list(value)?.into_iter().map(parse_network).collect()
}

pub(crate) fn parse_network(item: &str) -> Result<IpNet> {
    if let Ok(network) = item.parse::<IpNet>() {
        return Ok(network);
    }
    if let Ok(ip) = item.parse::<IpAddr>() {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        return IpNet::new(ip, prefix)
            .map_err(|_| Error::Profile(trf!("invalid IP network '{0}'", item)));
    }
    Err(Error::Profile(trf!("invalid IP network '{0}'", item)))
}

pub(crate) fn parse_ips(value: &str) -> Result<Vec<IpAddr>> {
    split_list(value)?
        .into_iter()
        .map(|item| {
            item.parse::<IpAddr>()
                .map_err(|_| Error::Profile(trf!("invalid IP address '{0}'", item)))
        })
        .collect()
}

fn split_list(value: &str) -> Result<Vec<&str>> {
    let items: Vec<&str> = value.split(',').map(str::trim).collect();
    if items.is_empty() || items.iter().any(|item| item.is_empty()) {
        return Err(Error::Profile(
            tr!("empty list or empty element").into_owned(),
        ));
    }
    Ok(items)
}

fn parse_number<T: std::str::FromStr>(name: &str, value: &str) -> Result<T> {
    value
        .parse::<T>()
        .map_err(|_| Error::Profile(trf!("invalid numeric value for {0}", name)))
}

fn validate_key(name: &str, value: &str) -> Result<()> {
    // The decoded raw key is secret material: zeroize the temporary.
    match BASE64.decode(value).map(Zeroizing::new) {
        Ok(bytes) if bytes.len() == 32 => Ok(()),
        _ => Err(Error::Profile(trf!(
            "{0} must be a 32-byte Base64 key",
            name
        ))),
    }
}

fn join_networks(values: &[IpNet]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn join_ips(values: &[IpAddr]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn profile_line(line: usize, message: &str) -> Error {
    Error::Profile(trf!("line {0}: {1}", line, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_profile() -> String {
        let private = BASE64.encode([1_u8; 32]);
        let public = BASE64.encode([2_u8; 32]);
        let preshared = BASE64.encode([3_u8; 32]);
        format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\nMTU = 1420\nListenPort = 51820\n\n[Peer]\nPublicKey = {public}\nPresharedKey = {preshared}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\nPersistentKeepalive = 25\n"
        )
    }

    #[test]
    fn parse_valid_profile_and_redact_debug() {
        let profile = parse(&valid_profile()).expect("valid profile");
        assert_eq!(profile.addresses.len(), 1);
        assert_eq!(profile.peer.allowed_ips.len(), 2);
        assert_eq!(profile.listen_port, Some(51820));
        let debug = format!("{profile:?}");
        assert!(!debug.contains(&BASE64.encode([1_u8; 32])));
        assert!(!debug.contains(&BASE64.encode([3_u8; 32])));
        assert!(profile.to_wg_config().contains("FwMark = 51820"));
    }

    #[test]
    fn reject_shell_directives() {
        let input = valid_profile().replace("MTU = 1420", "PostUp = touch /tmp/interdit");
        assert!(parse(&input).is_err());
    }

    #[test]
    fn reject_unknown_duplicate_and_multiple_peers() {
        assert!(parse(&valid_profile().replace("MTU = 1420", "Unknown = value")).is_err());
        assert!(parse(&valid_profile().replace("MTU = 1420", "MTU = 1420\nMTU = 1400")).is_err());
        let peer =
            "[Peer]\nPublicKey = clave\nAllowedIPs = 10.0.0.0/24\nEndpoint = 192.0.2.11:51820\n";
        assert!(parse(&format!("{}{}", valid_profile(), peer)).is_err());
    }

    #[test]
    fn reject_hostname_endpoint_and_missing_dns() {
        assert!(
            parse(&valid_profile().replace("192.0.2.10:51820", "vpn.example.com:51820")).is_err()
        );
        assert!(parse(&valid_profile().replace("DNS = 10.66.66.1\n", "")).is_err());
    }

    #[test]
    fn reject_dns_outside_allowed_ips_and_loopback() {
        let outside =
            valid_profile().replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.0.0.0/24");
        assert!(parse(&outside).is_err());
        let loopback = valid_profile().replace("DNS = 10.66.66.1", "DNS = 127.0.0.1");
        assert!(parse(&loopback).is_err());
    }

    #[test]
    fn reject_invalid_keys() {
        assert!(parse(&valid_profile().replace(&BASE64.encode([1_u8; 32]), "courte")).is_err());
    }

    #[test]
    fn wg_config_is_returned_zeroizing() {
        // Compile-time tripwire (issue #11): the generated WireGuard
        // configuration carries the PrivateKey/PresharedKey and must stay a
        // zeroizing buffer so the helper erases it after `wg setconf`.
        let profile = parse(&valid_profile()).expect("valid profile");
        let config: Zeroizing<String> = profile.to_wg_config();
        assert!(config.contains("PrivateKey = "));
        assert!(config.contains("PresharedKey = "));
    }

    #[test]
    fn parse_errors_never_echo_key_material() {
        let private = BASE64.encode([1_u8; 32]);
        // Duplicate directive: the error names the line, never the value.
        let duplicated =
            valid_profile().replace("MTU = 1420", &format!("MTU = 1420\nPrivateKey = {private}"));
        let error = parse(&duplicated).expect_err("duplicate refused");
        assert!(!error.to_string().contains(&private), "leak: {error}");
        // Unknown directive: the error names the directive, never its value.
        let unknown = valid_profile().replace("MTU = 1420", &format!("Unknown = {private}"));
        let error = parse(&unknown).expect_err("unknown refused");
        assert!(!error.to_string().contains(&private), "leak: {error}");
    }
}
