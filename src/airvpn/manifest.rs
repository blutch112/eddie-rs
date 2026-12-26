//! Strict and bounded parsing of the AirVPN manifest and the `<user>` node.
//!
//! The XML is parsed with `roxmltree`: DTD refused, no entity expansion,
//! node count capped. Non-numeric `ips_entry` entries are
//! **refused** (no silent filtering that would shift `entry_index`):
//! the affected server is marked invalid and unusable, the others remain
//! listed. Unlike Eddie, this client does not resolve DNS names.

use std::fmt;
use std::net::IpAddr;

use roxmltree::{Document, Node, ParsingOptions};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::{tr, trf};

/// XML node limit per document (protection against memory exhaustion).
pub const MAX_XML_NODES: u32 = 200_000;
/// Maximum nesting depth of XML elements.
pub const MAX_XML_DEPTH: usize = 64;

#[derive(Clone, Debug)]
pub struct Manifest {
    pub time: i64,
    pub next_update: i64,
    pub force_reauth_ts: i64,
    pub auth_rsa_modulus: Option<String>,
    pub auth_rsa_exponent: Option<String>,
    pub servers: Vec<Server>,
    pub modes: Vec<Mode>,
}

#[derive(Clone, Debug)]
pub struct Server {
    pub name: String,
    pub country_code: String,
    pub location: String,
    pub ips_entry: Vec<IpAddr>,
    /// Present if an `ips_entry` entry is invalid: the server is then
    /// unusable for connecting (indexes are never shifted).
    pub entry_error: Option<String>,
    /// `None` if the attribute is absent (unknown behavior), `Some(false)`
    /// if the server declares not supporting the family.
    pub support_ipv4: Option<bool>,
    pub support_ipv6: Option<bool>,
    pub warning_closed: String,
    /// Current user count, used only as a load heuristic for automatic
    /// server selection when latency probing is unavailable.
    pub users: Option<u64>,
    /// AirVPN base score, used as a secondary load heuristic.
    pub scorebase: Option<i64>,
}

impl Server {
    pub fn ips_entry_v4(&self) -> Vec<IpAddr> {
        self.ips_entry
            .iter()
            .copied()
            .filter(IpAddr::is_ipv4)
            .collect()
    }

    pub fn ips_entry_v6(&self) -> Vec<IpAddr> {
        self.ips_entry
            .iter()
            .copied()
            .filter(IpAddr::is_ipv6)
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct Mode {
    pub kind: String,
    pub protocol: String,
    pub port: u16,
    pub entry_index: usize,
}

impl Manifest {
    /// Usable WireGuard UDP modes (type `wireguard`, protocol `UDP`, non-zero port).
    pub fn wireguard_modes(&self) -> Vec<&Mode> {
        self.modes
            .iter()
            .filter(|mode| {
                mode.kind.eq_ignore_ascii_case("wireguard")
                    && mode.protocol.eq_ignore_ascii_case("UDP")
                    && mode.port != 0
            })
            .collect()
    }

    pub fn server(&self, name: &str) -> Option<&Server> {
        self.servers.iter().find(|server| server.name == name)
    }

    /// Refuses any RSA key rotation proposed by the remote manifest.
    /// A legitimate rotation is done manually in the configuration
    /// (`rsa_modulus`/`rsa_exponent`), never automatically.
    pub fn check_rsa_rotation(
        &self,
        expected_modulus_b64: &str,
        expected_exponent_b64: &str,
    ) -> Result<()> {
        let Some(modulus) = &self.auth_rsa_modulus else {
            return Ok(());
        };
        let exponent = self.auth_rsa_exponent.as_deref().unwrap_or("");
        if modulus == expected_modulus_b64 && exponent == expected_exponent_b64 {
            return Ok(());
        }
        Err(Error::AirVpn(
            tr!("the remote manifest proposes an RSA key different from the pinned one: possible bootstrap interception or unconfigured legitimate rotation. Request refused. If AirVPN has officially changed keys, update rsa_modulus/rsa_exponent in the configuration (manual rotation)")
                .into_owned(),
        ))
    }

    pub fn requires_reauth(&self, user_ts: i64) -> bool {
        self.force_reauth_ts > 0 && user_ts < self.force_reauth_ts
    }

    /// `next_update` is expressed in minutes, as in Eddie. The i128
    /// computation cannot overflow with i64 XML values.
    ///
    /// A missing, zero or negative `next_update` (an absent attribute parses
    /// to the -1 default) means the manifest carries **no valid freshness
    /// deadline**: it is treated as stale, so the default fail-closed
    /// connect mode refuses the cache. Only the explicit `skip_connect_check`
    /// configuration (the documented offline override) allows it through.
    pub fn is_stale(&self, now_unix: i64) -> bool {
        if self.next_update <= 0 {
            return true;
        }
        let age = i128::from(now_unix) - i128::from(self.time);
        let limit = i128::from(self.next_update) * 60;
        age > limit
    }
}

#[derive(Clone)]
pub struct UserData {
    pub login: String,
    pub ts: i64,
    /// Subscription expiration date, as reported by AirVPN (display only).
    pub expirationdate: Option<String>,
    pub wg_public_key: String,
    pub keys: Vec<UserKey>,
}

#[derive(Clone)]
pub struct UserKey {
    pub name: String,
    pub private_key: Zeroizing<String>,
    pub preshared_key: Option<Zeroizing<String>>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub dns_ipv4: Option<String>,
    pub dns_ipv6: Option<String>,
}

impl fmt::Debug for UserKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserKey")
            .field("name", &self.name)
            .field("private_key", &tr!("<masked>"))
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| tr!("<masked>")),
            )
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("dns_ipv4", &self.dns_ipv4)
            .field("dns_ipv6", &self.dns_ipv6)
            .finish()
    }
}

impl fmt::Debug for UserData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserData")
            .field("login", &self.login)
            .field("ts", &self.ts)
            .field("wg_public_key", &self.wg_public_key)
            .field("keys", &self.keys)
            .finish()
    }
}

impl UserData {
    /// Explicitly requested key, otherwise "Default", otherwise the only
    /// available key. Without "Default" and with multiple keys, the user must
    /// choose with `--key`: no silent fallback to the first key.
    pub fn select_key(&self, name: Option<&str>) -> Result<&UserKey> {
        if self.keys.is_empty() {
            return Err(Error::AirVpn(
                tr!("no WireGuard key in the user node; run 'eddie-rs login' again").into_owned(),
            ));
        }
        if let Some(name) = name {
            return self
                .keys
                .iter()
                .find(|key| key.name == name)
                .ok_or_else(|| Error::AirVpn(trf!("key '{0}' absent from the user node", name)));
        }
        if let Some(default) = self.keys.iter().find(|key| key.name == "Default") {
            return Ok(default);
        }
        if self.keys.len() == 1 {
            return Ok(&self.keys[0]);
        }
        Err(Error::AirVpn(trf!(
            "multiple keys without 'Default': specify --key ({0})",
            self.keys
                .iter()
                .map(|key| key.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }
}

pub fn parse_manifest(xml: &str) -> Result<Manifest> {
    let document = parse_xml(xml)?;
    let root = document.root_element();
    if root.tag_name().name() != "manifest" {
        return Err(Error::AirVpn(trf!(
            "unexpected XML root for a manifest: <{0}>",
            root.tag_name().name()
        )));
    }
    check_error_attribute(root)?;

    let groups: Vec<Node> = child(root, "servers_groups")
        .map(|node| children_named(node, "servers_group").collect())
        .unwrap_or_default();

    let mut servers = Vec::new();
    if let Some(servers_node) = child(root, "servers") {
        for node in children_named(servers_node, "server") {
            let name = required_attr(node, "name")?;
            let group_name = node.attribute("group").unwrap_or("");
            let group = groups
                .iter()
                .find(|group| group.attribute("group").unwrap_or("") == group_name)
                .copied();
            let raw_ips = effective_attr(node, group, "ips_entry").unwrap_or("");
            let (ips_entry, entry_error) = match parse_ip_list(raw_ips) {
                Ok(ips) => (ips, None),
                Err(error) => (Vec::new(), Some(error.to_string())),
            };
            servers.push(Server {
                name: name.to_string(),
                country_code: effective_attr(node, group, "country_code")
                    .unwrap_or("")
                    .to_string(),
                location: effective_attr(node, group, "location")
                    .unwrap_or("")
                    .to_string(),
                ips_entry,
                entry_error,
                support_ipv4: effective_attr(node, group, "support_ipv4").map(parse_bool),
                support_ipv6: effective_attr(node, group, "support_ipv6").map(parse_bool),
                warning_closed: effective_attr(node, group, "warning_closed")
                    .unwrap_or("")
                    .to_string(),
                // Heuristic-only fields: an absent or invalid value must not
                // make the server unusable, hence the tolerant parsing.
                users: effective_attr(node, group, "users").and_then(|value| value.parse().ok()),
                scorebase: effective_attr(node, group, "scorebase")
                    .and_then(|value| value.parse().ok()),
            });
        }
    }

    let mut modes = Vec::new();
    if let Some(modes_node) = child(root, "modes") {
        for node in children_named(modes_node, "mode") {
            modes.push(Mode {
                kind: node.attribute("type").unwrap_or("").to_string(),
                protocol: node
                    .attribute("protocol")
                    .unwrap_or("")
                    .to_ascii_uppercase(),
                port: node
                    .attribute("port")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| Error::AirVpn(tr!("invalid mode port").into_owned()))?,
                entry_index: node
                    .attribute("entry_index")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| Error::AirVpn(tr!("invalid mode entry_index").into_owned()))?,
            });
        }
    }

    Ok(Manifest {
        time: parse_i64_attr(root, "time", 0)?,
        next_update: parse_i64_attr(root, "next_update", -1)?,
        force_reauth_ts: parse_i64_attr(root, "force_reauth_ts", 0)?,
        auth_rsa_modulus: root.attribute("auth_rsa_modulus").map(str::to_string),
        auth_rsa_exponent: root.attribute("auth_rsa_exponent").map(str::to_string),
        servers,
        modes,
    })
}

pub fn parse_user(xml: &str) -> Result<UserData> {
    let document = parse_xml(xml)?;
    let root = document.root_element();
    if root.tag_name().name() != "user" {
        return Err(Error::AirVpn(trf!(
            "unexpected XML root for a user: <{0}>",
            root.tag_name().name()
        )));
    }
    check_error_attribute(root)?;
    if let Some(message) = root.attribute("message") {
        if !message.is_empty() {
            return Err(Error::AirVpn(trf!(
                "authentication refused by AirVPN: {0}",
                message
            )));
        }
    }
    let login = required_attr(root, "login")?.to_string();
    let wg_public_key = root.attribute("wg_public_key").unwrap_or("").to_string();

    let mut keys: Vec<UserKey> = Vec::new();
    if let Some(keys_node) = child(root, "keys") {
        for node in children_named(keys_node, "key") {
            let name = required_attr(node, "name")?.to_string();
            if keys.iter().any(|key| key.name == name) {
                return Err(Error::AirVpn(trf!("duplicate key '{0}'", name)));
            }
            let private_key = node.attribute("wg_private_key").unwrap_or("");
            if private_key.is_empty() {
                return Err(Error::AirVpn(trf!(
                    "key '{0}' without wg_private_key in the AirVPN response",
                    name
                )));
            }
            keys.push(UserKey {
                name,
                private_key: Zeroizing::new(private_key.to_string()),
                preshared_key: non_empty_attr(node, "wg_preshared")
                    .map(|value| Zeroizing::new(value.to_string())),
                ipv4: non_empty_attr(node, "wg_ipv4").map(str::to_string),
                ipv6: non_empty_attr(node, "wg_ipv6").map(str::to_string),
                dns_ipv4: non_empty_attr(node, "wg_dns_ipv4").map(str::to_string),
                dns_ipv6: non_empty_attr(node, "wg_dns_ipv6").map(str::to_string),
            });
        }
    }
    if keys.is_empty() {
        return Err(Error::AirVpn(
            tr!("no key in the AirVPN response (act=user)").into_owned(),
        ));
    }

    Ok(UserData {
        login,
        ts: parse_i64_attr(root, "ts", 0)?,
        expirationdate: non_empty_attr(root, "expirationdate").map(str::to_string),
        wg_public_key,
        keys,
    })
}

/// Checks that a decrypted response is well-formed XML without a root
/// `error` attribute (used before accepting a response from a bootstrap).
pub fn check_envelope(xml: &str) -> Result<()> {
    let document = parse_xml(xml)?;
    check_error_attribute(document.root_element())
}

/// Common XML parsing for all AirVPN responses (same limits everywhere).
pub(crate) fn parse_xml(xml: &str) -> Result<Document<'_>> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let document = Document::parse_with_options(xml, options)
        .map_err(|error| Error::AirVpn(trf!("invalid XML: {0}", error)))?;
    check_depth(document.root_element())?;
    Ok(document)
}

/// Iterative depth check (no recursion, no stack overflow
/// on a deeply nested document).
fn check_depth(root: Node<'_, '_>) -> Result<()> {
    let mut stack = vec![(root, 1_usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return Err(Error::AirVpn(trf!(
                "XML too deeply nested (maximum depth {0})",
                MAX_XML_DEPTH
            )));
        }
        for child in node.children().filter(|node| node.is_element()) {
            stack.push((child, depth + 1));
        }
    }
    Ok(())
}

fn check_error_attribute(root: Node<'_, '_>) -> Result<()> {
    if let Some(error) = root.attribute("error") {
        if !error.is_empty() {
            return Err(Error::AirVpn(trf!(
                "error returned by the AirVPN server: {0}",
                error
            )));
        }
    }
    Ok(())
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn children_named<'a, 'input>(
    node: Node<'a, 'input>,
    name: &'a str,
) -> impl Iterator<Item = Node<'a, 'input>> + 'a {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == name)
}

fn required_attr<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::AirVpn(trf!("attribute '{0}' missing or empty", name)))
}

fn non_empty_attr<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute(name).filter(|value| !value.is_empty())
}

/// Server attribute, with fallback to its group (like `XmlGetServerAttribute`).
fn effective_attr<'a>(
    server: Node<'a, '_>,
    group: Option<Node<'a, '_>>,
    name: &str,
) -> Option<&'a str> {
    server
        .attribute(name)
        .or_else(|| group.and_then(|group| group.attribute(name)))
}

fn parse_i64_attr(node: Node<'_, '_>, name: &str, default: i64) -> Result<i64> {
    match node.attribute(name) {
        Some(value) => value
            .parse()
            .map_err(|_| Error::AirVpn(trf!("attribute '{0}' is not numeric", name))),
        None => Ok(default),
    }
}

fn parse_bool(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// List of IPs separated by commas or newlines. Any
/// non-empty and non-numeric entry is an error (no DNS resolution,
/// no silent filtering that would shift indexes).
fn parse_ip_list(value: &str) -> Result<Vec<IpAddr>> {
    let mut output = Vec::new();
    for item in value.split([',', '\n']).map(str::trim) {
        if item.is_empty() {
            continue;
        }
        let ip = item.parse::<IpAddr>().map_err(|_| {
            Error::AirVpn(trf!(
                "non-numeric ips_entry entry '{0}' (only IPs are accepted)",
                item
            ))
        })?;
        output.push(ip);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airvpn::fixtures;

    #[test]
    fn parses_manifest_with_group_inheritance() {
        let xml = fixtures::manifest_xml();
        let manifest = parse_manifest(&xml).expect("manifest");
        assert_eq!(manifest.time, 1_700_000_000);
        assert_eq!(manifest.servers.len(), 4);

        let aldebaran = manifest.server("Aldebaran").expect("server");
        // Attributes inherited from the "eu" group.
        assert_eq!(aldebaran.country_code, "fr");
        assert_eq!(aldebaran.location, "Paris");
        assert_eq!(aldebaran.ips_entry.len(), 3);
        assert_eq!(aldebaran.support_ipv4, Some(true));
        assert_eq!(aldebaran.support_ipv6, Some(true));
        assert_eq!(aldebaran.ips_entry_v4().len(), 2);
        assert_eq!(aldebaran.ips_entry_v6().len(), 1);
        assert!(aldebaran.entry_error.is_none());

        // Server attribute takes priority over the group.
        let direct = manifest.server("Direct").expect("server");
        assert_eq!(direct.country_code, "nl");
        assert_eq!(direct.ips_entry.len(), 1);
        assert_eq!(direct.support_ipv6, Some(false));

        // Empty ips_entry at server level: no fallback to the group.
        let sans_ip = manifest.server("SansIP").expect("server");
        assert!(sans_ip.ips_entry.is_empty());
        assert!(sans_ip.entry_error.is_none());

        let modes = manifest.wireguard_modes();
        assert_eq!(modes.len(), 2, "the OpenVPN mode is excluded");
        assert_eq!(modes[0].port, 1637);
        assert_eq!(modes[1].entry_index, 1);
    }

    #[test]
    fn rejects_malformed_manifest_and_error_attribute() {
        assert!(parse_manifest("<manifest>").is_err());
        assert!(parse_manifest("<user/>").is_err());
        let error = parse_manifest("<manifest error=\"denied\"/>").expect_err("server error");
        assert!(error.to_string().contains("denied"));
        let missing_name = fixtures::manifest_xml().replace(" name=\"Aldebaran\"", "");
        assert!(parse_manifest(&missing_name).is_err());
        // DTD refused.
        let dtd = "<!DOCTYPE manifest [<!ENTITY x \"y\">]><manifest/>";
        assert!(parse_manifest(dtd).is_err());
    }

    #[test]
    fn invalid_entry_ip_marks_server_unusable_without_shifting_others() {
        let xml = fixtures::manifest_xml().replace(
            "ips_entry=\"192.0.2.10,192.0.2.11,2001:db8::10\"",
            "ips_entry=\"192.0.2.10,serveur.example.com,2001:db8::10\"",
        );
        let manifest = parse_manifest(&xml).expect("parsed manifest");
        let aldebaran = manifest.server("Aldebaran").expect("server");
        assert!(aldebaran.ips_entry.is_empty());
        let error = aldebaran.entry_error.as_ref().expect("entry error");
        assert!(error.contains("serveur.example.com"));
        // The other servers are not affected.
        assert_eq!(
            manifest.server("Direct").expect("server").ips_entry.len(),
            1
        );
    }

    #[test]
    fn detects_rsa_rotation() {
        let xml = fixtures::manifest_xml();
        let manifest = parse_manifest(&xml).expect("manifest");
        manifest
            .check_rsa_rotation(
                crate::airvpn::crypto::AIRVPN_RSA_MODULUS_B64,
                crate::airvpn::crypto::AIRVPN_RSA_EXPONENT_B64,
            )
            .expect("same key");
        let error = manifest
            .check_rsa_rotation("AUTRE_CLE", "AQAB")
            .expect_err("rotation refused");
        assert!(error.to_string().contains("RSA key"));
    }

    #[test]
    fn parses_user_and_selects_keys() {
        let xml = fixtures::user_xml();
        let user = parse_user(&xml).expect("user");
        assert_eq!(user.login, "utilisateur-test");
        assert_eq!(user.keys.len(), 2);
        assert_eq!(user.select_key(None).expect("default").name, "Default");
        assert_eq!(
            user.select_key(Some("Secondaire")).expect("named").name,
            "Secondaire"
        );
        assert!(user.select_key(Some("Absente")).is_err());
        assert!(!user.wg_public_key.is_empty());

        // Masked debug: no private or preshared key must appear.
        let debug = format!("{user:?}");
        assert!(!debug.contains(&fixtures::private_key_b64()));
        assert!(!debug.contains(&fixtures::preshared_key_b64()));
    }

    #[test]
    fn key_selection_without_default_requires_explicit_choice() {
        let single = format!(
            "<user login=\"x\" wg_public_key=\"{}\"><keys>{}</keys></user>",
            fixtures::public_key_b64(),
            fixtures::key_xml("Unique")
        );
        let user = parse_user(&single).expect("user");
        assert_eq!(user.select_key(None).expect("unique key").name, "Unique");

        let multiple = fixtures::user_xml().replace("name=\"Default\"", "name=\"Autre\"");
        let user = parse_user(&multiple).expect("user");
        let error = user.select_key(None).expect_err("choice required");
        assert!(error.to_string().contains("--key"));
        assert_eq!(
            user.select_key(Some("Autre"))
                .expect("explicit choice")
                .name,
            "Autre"
        );
    }

    #[test]
    fn rejects_user_without_keys_with_message_or_duplicate_keys() {
        assert!(parse_user("<user login=\"x\"/>").is_err());
        let message = format!(
            "<user login=\"x\" message=\"identifiants invalides\"><keys>{}</keys></user>",
            fixtures::key_xml("Default")
        );
        let error = parse_user(&message).expect_err("fatal message");
        assert!(error.to_string().contains("identifiants invalides"));
        let no_private = "<user login=\"x\"><keys><key name=\"Default\"/></keys></user>";
        assert!(parse_user(no_private).is_err());
        let duplicate = format!(
            "<user login=\"x\"><keys>{}{}</keys></user>",
            fixtures::key_xml("Default"),
            fixtures::key_xml("Default")
        );
        let error = parse_user(&duplicate).expect_err("duplicate refused");
        assert!(error.to_string().contains("duplicate key"));
    }

    #[test]
    fn missing_next_update_deadline_is_stale() {
        // Issue #14: an absent next_update attribute parses to the -1 default
        // and must be treated as stale (fail-closed), never as "never expires".
        let xml = "<manifest time=\"1700000000\" force_reauth_ts=\"0\"></manifest>";
        let manifest = parse_manifest(xml).expect("manifest");
        assert_eq!(manifest.next_update, -1, "absent attribute default");
        assert!(manifest.is_stale(1_700_000_000));
        assert!(manifest.is_stale(i64::MAX));
    }

    #[test]
    fn reauth_and_staleness_detection() {
        let mut manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");
        manifest.force_reauth_ts = 1_800_000_000;
        assert!(manifest.requires_reauth(1_700_000_000));
        assert!(!manifest.requires_reauth(1_900_000_000));
        manifest.force_reauth_ts = 0;
        assert!(!manifest.requires_reauth(0));

        // next_update = 60 minutes, time = 1700000000.
        assert!(!manifest.is_stale(1_700_000_000 + 3599));
        assert!(manifest.is_stale(1_700_000_000 + 3601));
        // Missing/invalid freshness deadline (issue #14): an absent attribute
        // parses to the -1 default, and zero or negative values carry no valid
        // deadline — always stale, so the fail-closed connect mode refuses
        // the cache unless skip_connect_check is explicitly set.
        manifest.next_update = -1;
        assert!(manifest.is_stale(i64::MAX));
        manifest.next_update = 0;
        assert!(manifest.is_stale(i64::MAX));
        manifest.next_update = -3600;
        assert!(manifest.is_stale(0));

        // Extreme values: no panic and no wrapping.
        manifest.next_update = i64::MAX;
        manifest.time = i64::MIN;
        assert!(!manifest.is_stale(0), "immense delay: not stale");
        manifest.next_update = 60;
        assert!(manifest.is_stale(0), "very old timestamp: stale");
        manifest.time = i64::MAX;
        assert!(!manifest.is_stale(i64::MIN));
    }

    #[test]
    fn rejects_excessive_xml_depth() {
        let depth = MAX_XML_DEPTH + 10;
        let mut xml = String::from("<manifest>");
        for _ in 0..depth {
            xml.push_str("<x>");
        }
        for _ in 0..depth {
            xml.push_str("</x>");
        }
        xml.push_str("</manifest>");
        let error = parse_manifest(&xml).expect_err("depth refused");
        assert!(error.to_string().contains("nested"));
    }
}
