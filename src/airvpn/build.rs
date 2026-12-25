//! Generation of a validated `WireGuardProfile` from the manifest and the
//! AirVPN user node, reproducing Eddie's mapping without weakening the
//! helper's validations (numeric IP endpoint, mandatory and covered DNS,
//! 32-byte Base64 keys, a single peer).

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use ipnet::IpNet;

use crate::airvpn::manifest::{Manifest, Mode, Server, UserData};
use crate::error::{Error, Result};
use crate::profile::{self, PeerConfig, WireGuardProfile};

/// Default keepalive from Eddie.
pub const DEFAULT_PERSISTENT_KEEPALIVE: u16 = 15;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IpLayer {
    /// Eddie default: IPv4 then IPv6 fallback.
    #[default]
    Ipv4Ipv6,
    Ipv6Ipv4,
    Ipv4Only,
    Ipv6Only,
}

impl FromStr for IpLayer {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "ipv4-ipv6" => Ok(Self::Ipv4Ipv6),
            "ipv6-ipv4" => Ok(Self::Ipv6Ipv4),
            "ipv4-only" => Ok(Self::Ipv4Only),
            "ipv6-only" => Ok(Self::Ipv6Only),
            _ => Err(format!(
                "entry_ip_layer invalide « {value} » (ipv4-ipv6, ipv6-ipv4, ipv4-only, ipv6-only)"
            )),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ConnectOptions<'a> {
    pub key_name: Option<&'a str>,
    pub port: Option<u16>,
    pub ip_layer: IpLayer,
    pub mtu: Option<u16>,
}

pub fn build_profile(
    manifest: &Manifest,
    user: &UserData,
    server_name: &str,
    options: &ConnectOptions<'_>,
) -> Result<WireGuardProfile> {
    if manifest.requires_reauth(user.ts) {
        return Err(Error::AirVpn(
            "la session utilisateur a expiré côté serveur (force_reauth_ts) ; \
             relancez « eddie-rs airvpn login »"
                .into(),
        ));
    }
    let server = manifest.server(server_name).ok_or_else(|| {
        Error::AirVpn(format!(
            "serveur « {server_name} » absent du manifest ; listez les serveurs avec « airvpn servers »"
        ))
    })?;
    if let Some(error) = &server.entry_error {
        return Err(Error::AirVpn(format!(
            "le serveur « {server_name} » a des entrées ips_entry invalides : {error}"
        )));
    }
    if !server.warning_closed.is_empty() {
        return Err(Error::AirVpn(format!(
            "le serveur « {server_name} » est marqué indisponible par AirVPN : {}",
            server.warning_closed
        )));
    }
    let modes = manifest.wireguard_modes();
    if modes.is_empty() {
        return Err(Error::AirVpn(
            "aucun mode WireGuard UDP dans le manifest".into(),
        ));
    }
    let mode = select_mode(&modes, options.port)?;
    let ip = select_entry_ip(server, mode, options.ip_layer)?;
    validate_airvpn_endpoint(ip)?;
    match ip {
        IpAddr::V4(_) if server.support_ipv4 == Some(false) => {
            return Err(Error::AirVpn(format!(
                "le serveur « {} » déclare ne pas supporter IPv4 (support_ipv4=false)",
                server.name
            )))
        }
        IpAddr::V6(_) if server.support_ipv6 == Some(false) => {
            return Err(Error::AirVpn(format!(
                "le serveur « {} » déclare ne pas supporter IPv6 (support_ipv6=false)",
                server.name
            )))
        }
        _ => {}
    }
    let endpoint = SocketAddr::new(ip, mode.port);

    let key = user.select_key(options.key_name)?;
    if user.wg_public_key.is_empty() {
        return Err(Error::AirVpn(
            "wg_public_key absent du nœud utilisateur ; relancez « eddie-rs airvpn login »".into(),
        ));
    }

    let mut addresses = Vec::new();
    for raw in [&key.ipv4, &key.ipv6].into_iter().flatten() {
        let network = profile::parse_network(raw).map_err(|error| {
            Error::AirVpn(format!(
                "adresse d’interface AirVPN invalide « {raw} » : {error}"
            ))
        })?;
        // AirVPN provides host IPs: we enforce /32 or /128, not an
        // arbitrary CIDR that would configure a subnet on the interface.
        let expected_prefix = if network.addr().is_ipv4() { 32 } else { 128 };
        if network.prefix_len() != expected_prefix {
            return Err(Error::AirVpn(format!(
                "adresse d’interface AirVPN « {raw} » : préfixe /{expected_prefix} requis"
            )));
        }
        validate_interface_address(network.addr())?;
        addresses.push(network);
    }
    if addresses.is_empty() {
        return Err(Error::AirVpn(format!(
            "la clé « {} » ne fournit aucune adresse wg_ipv4/wg_ipv6",
            key.name
        )));
    }

    let mut dns = Vec::new();
    for raw in [&key.dns_ipv4, &key.dns_ipv6].into_iter().flatten() {
        let ip = raw.parse::<IpAddr>().map_err(|_| {
            Error::AirVpn(format!(
                "DNS AirVPN invalide « {raw} » (IP numérique requise)"
            ))
        })?;
        dns.push(ip);
    }
    if dns.is_empty() {
        return Err(Error::AirVpn(format!(
            "la clé « {} » ne fournit aucun DNS WireGuard : refus de risquer une fuite DNS",
            key.name
        )));
    }

    let peer = PeerConfig::new(
        user.wg_public_key.clone(),
        key.preshared_key
            .as_ref()
            .map(|key| key.as_str().to_owned()),
        endpoint,
        vec![
            IpNet::from_str("0.0.0.0/0").expect("réseau valide"),
            IpNet::from_str("::/0").expect("réseau valide"),
        ],
        Some(DEFAULT_PERSISTENT_KEEPALIVE),
    );

    WireGuardProfile::new(
        addresses,
        dns,
        options.mtu,
        None,
        key.private_key.as_str().to_owned(),
        peer,
    )
    .map_err(|error| {
        Error::AirVpn(format!(
            "profil généré refusé par les validations : {error}"
        ))
    })
}

/// Validation of interface addresses provided by AirVPN: these are tunnel
/// host IPs, often private (which is normal), but never loopback,
/// unspecified, multicast, broadcast or link-local.
fn validate_interface_address(ip: IpAddr) -> Result<()> {
    let invalid = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
        }
    };
    if invalid {
        return Err(Error::AirVpn(format!(
            "adresse d’interface AirVPN refusée : {ip}"
        )));
    }
    Ok(())
}

/// Validation of endpoints provided by AirVPN. Explicitly dangerous categories
/// are refused: loopback, unspecified, multicast, broadcast,
/// link-local, private/ULA addresses and IPv4-mapped IPv6, in addition to the
/// generic checks of `WireGuardProfile::validate()`. Documentation ranges
/// (TEST-NET) and shared ranges (CGNAT) are not filtered: they are not local
/// dangers, and test fixtures use them.
fn validate_airvpn_endpoint(ip: IpAddr) -> Result<()> {
    let invalid = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_private()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some()
        }
    };
    if invalid {
        return Err(Error::AirVpn(format!(
            "endpoint AirVPN refusé (IP non globale unicast) : {ip}"
        )));
    }
    Ok(())
}

fn select_mode<'a>(modes: &[&'a Mode], port: Option<u16>) -> Result<&'a Mode> {
    match port {
        Some(port) => modes
            .iter()
            .find(|mode| mode.port == port)
            .copied()
            .ok_or_else(|| Error::AirVpn(format!("aucun mode WireGuard UDP sur le port {port}"))),
        None => Ok(modes[0]),
    }
}

/// `entry_index` is a **per-family** address index, like
/// `IpAddresses.GetV4ByIndex`/`GetV6ByIndex` in Eddie, with fallback to the other
/// family according to `entry_ip_layer`.
fn select_entry_ip(server: &Server, mode: &Mode, layer: IpLayer) -> Result<IpAddr> {
    let v4 = server.ips_entry_v4();
    let v6 = server.ips_entry_v6();
    let index = mode.entry_index;
    let selected = match layer {
        IpLayer::Ipv4Ipv6 => v4.get(index).or_else(|| v6.get(index)),
        IpLayer::Ipv6Ipv4 => v6.get(index).or_else(|| v4.get(index)),
        IpLayer::Ipv4Only => v4.get(index),
        IpLayer::Ipv6Only => v6.get(index),
    };
    selected.copied().ok_or_else(|| {
        Error::AirVpn(format!(
            "aucune IP d’entrée pour le serveur « {} » à l’index {index} ({layer:?})",
            server.name
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airvpn::fixtures;
    use crate::airvpn::manifest::{parse_manifest, parse_user};
    use base64::Engine as _;

    fn profile_for(server: &str, options: ConnectOptions<'_>) -> Result<WireGuardProfile> {
        let manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");
        let user = parse_user(&fixtures::user_xml()).expect("utilisateur");
        build_profile(&manifest, &user, server, &options)
    }

    #[test]
    fn builds_valid_profile_like_eddie() {
        let profile = profile_for("Aldebaran", ConnectOptions::default()).expect("profil");
        profile.validate().expect("validation helper");
        assert_eq!(profile.peer.endpoint, "192.0.2.10:1637".parse().unwrap());
        assert_eq!(profile.addresses.len(), 2);
        assert_eq!(profile.addresses[0].to_string(), "10.66.66.2/32");
        assert_eq!(profile.addresses[1].to_string(), "fd00::2/128");
        assert_eq!(profile.dns.len(), 2);
        assert_eq!(profile.peer.allowed_ips.len(), 2);
        assert_eq!(
            profile.peer.persistent_keepalive,
            Some(DEFAULT_PERSISTENT_KEEPALIVE)
        );
        assert!(profile.peer.preshared_key().is_some());
        let config = profile.to_wg_config();
        assert!(config.contains("FwMark = 51820"));
        assert!(config.contains("Endpoint = 192.0.2.10:1637"));
    }

    #[test]
    fn selects_port_key_and_ip_family() {
        let options = ConnectOptions {
            port: Some(443),
            ..ConnectOptions::default()
        };
        let profile = profile_for("Aldebaran", options).expect("port 443");
        // entry_index=1 in the IPv4 family.
        assert_eq!(profile.peer.endpoint, "192.0.2.11:443".parse().unwrap());

        let options = ConnectOptions {
            key_name: Some("Secondaire"),
            ..ConnectOptions::default()
        };
        let profile = profile_for("Aldebaran", options).expect("clé Secondaire");
        assert_eq!(profile.addresses.len(), 1);
        assert_eq!(profile.addresses[0].to_string(), "10.67.67.2/32");
        assert!(profile.peer.preshared_key().is_none());

        let options = ConnectOptions {
            ip_layer: IpLayer::Ipv6Only,
            ..ConnectOptions::default()
        };
        let profile = profile_for("Aldebaran", options).expect("IPv6");
        assert_eq!(
            profile.peer.endpoint,
            "[2001:db8::10]:1637".parse().unwrap()
        );

        let options = ConnectOptions {
            ip_layer: IpLayer::Ipv6Only,
            port: Some(443),
            ..ConnectOptions::default()
        };
        // No IPv6 at index 1: refused in ipv6-only mode.
        assert!(profile_for("Aldebaran", options).is_err());
        // But IPv4 fallback allowed in ipv6-ipv4 mode.
        let options = ConnectOptions {
            ip_layer: IpLayer::Ipv6Ipv4,
            port: Some(443),
            ..ConnectOptions::default()
        };
        let profile = profile_for("Aldebaran", options).expect("repli IPv4");
        assert_eq!(profile.peer.endpoint, "192.0.2.11:443".parse().unwrap());
    }

    #[test]
    fn rejects_unusable_servers_and_bad_data() {
        assert!(profile_for("Inconnu", ConnectOptions::default()).is_err());
        assert!(profile_for("SansIP", ConnectOptions::default()).is_err());
        let error = profile_for("Bloque", ConnectOptions::default()).expect_err("avertissement");
        assert!(error.to_string().contains("maintenance"));

        let options = ConnectOptions {
            port: Some(9999),
            ..ConnectOptions::default()
        };
        assert!(profile_for("Aldebaran", options).is_err());
        let options = ConnectOptions {
            key_name: Some("Absente"),
            ..ConnectOptions::default()
        };
        assert!(profile_for("Aldebaran", options).is_err());
    }

    #[test]
    fn rejects_invalid_keys_endpoints_and_dns() {
        let manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");

        // Invalid private key.
        let bad_key = fixtures::user_xml().replace(
            &fixtures::private_key_b64(),
            &base64::engine::general_purpose::STANDARD.encode(b"court"),
        );
        let user = parse_user(&bad_key).expect("utilisateur");
        assert!(build_profile(&manifest, &user, "Aldebaran", &ConnectOptions::default()).is_err());

        // Loopback endpoint: refused by profile validations.
        let loopback_manifest = fixtures::manifest_xml().replace("192.0.2.10", "127.0.0.1");
        let manifest = parse_manifest(&loopback_manifest).expect("manifest");
        let user = parse_user(&fixtures::user_xml()).expect("utilisateur");
        assert!(build_profile(&manifest, &user, "Aldebaran", &ConnectOptions::default()).is_err());

        // Missing DNS.
        let no_dns = fixtures::user_xml()
            .replace(" wg_dns_ipv4=\"10.66.66.1\"", "")
            .replace(" wg_dns_ipv6=\"fd00::1\"", "");
        let user = parse_user(&no_dns).expect("utilisateur");
        let manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");
        let error = build_profile(&manifest, &user, "Aldebaran", &ConnectOptions::default())
            .expect_err("DNS requis");
        assert!(error.to_string().contains("DNS"));

        // Reauthentication required by the manifest.
        let mut manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");
        manifest.force_reauth_ts = 1_800_000_000;
        let user = parse_user(&fixtures::user_xml()).expect("utilisateur");
        let error = build_profile(&manifest, &user, "Aldebaran", &ConnectOptions::default())
            .expect_err("réauth requise");
        assert!(error.to_string().contains("airvpn login"));
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::airvpn::fixtures;
    use crate::airvpn::manifest::{parse_manifest, parse_user};

    fn build_with(manifest_xml: &str, user_xml: &str, server: &str) -> Result<WireGuardProfile> {
        let manifest = parse_manifest(manifest_xml).expect("manifest");
        let user = parse_user(user_xml).expect("utilisateur");
        build_profile(&manifest, &user, server, &ConnectOptions::default())
    }

    #[test]
    fn rejects_non_global_endpoints() {
        for (description, ip) in [
            ("privé", "10.0.0.1"),
            ("link-local", "169.254.1.1"),
            ("broadcast", "255.255.255.255"),
            ("ULA", "fd12::1"),
            ("link-local v6", "fe80::1"),
            ("mappé", "::ffff:192.0.2.1"),
        ] {
            // A single entry IP so that it is the one selected.
            let xml = fixtures::manifest_xml().replace(
                "ips_entry=\"192.0.2.10,192.0.2.11,2001:db8::10\"",
                &format!("ips_entry=\"{ip}\""),
            );
            let error =
                build_with(&xml, &fixtures::user_xml(), "Aldebaran").expect_err(description);
            assert!(
                error.to_string().contains("endpoint") || error.to_string().contains("profil"),
                "{description} : {error}"
            );
        }
    }

    #[test]
    fn rejects_non_host_interface_prefix() {
        let user =
            fixtures::user_xml().replace("wg_ipv4=\"10.66.66.2\"", "wg_ipv4=\"10.66.66.0/24\"");
        let error = build_with(&fixtures::manifest_xml(), &user, "Aldebaran")
            .expect_err("CIDR interface refusé");
        assert!(error.to_string().contains("préfixe"));
    }

    #[test]
    fn rejects_family_declared_unsupported() {
        // "Direct" declares support_ipv6=0: an IPv6 selection is refused
        // even if an IPv6 is present in ips_entry.
        let xml = fixtures::manifest_xml().replace(
            "ips_entry=\"198.51.100.20\"",
            "ips_entry=\"198.51.100.20,2001:db8::20\"",
        );
        let manifest = parse_manifest(&xml).expect("manifest");
        let user = parse_user(&fixtures::user_xml()).expect("utilisateur");
        let options = ConnectOptions {
            ip_layer: IpLayer::Ipv6Only,
            ..ConnectOptions::default()
        };
        let error =
            build_profile(&manifest, &user, "Direct", &options).expect_err("famille non supportée");
        assert!(error.to_string().contains("support_ipv6"));
    }

    #[test]
    fn rejects_server_with_invalid_entry() {
        let xml = fixtures::manifest_xml().replace(
            "ips_entry=\"192.0.2.10,192.0.2.11,2001:db8::10\"",
            "ips_entry=\"192.0.2.10,hostname.example,2001:db8::10\"",
        );
        let error =
            build_with(&xml, &fixtures::user_xml(), "Aldebaran").expect_err("entrée invalide");
        assert!(error.to_string().contains("ips_entry"));
    }
}

#[cfg(test)]
mod interface_validation_tests {
    use super::*;
    use crate::airvpn::fixtures;
    use crate::airvpn::manifest::{parse_manifest, parse_user};

    #[test]
    fn rejects_invalid_interface_addresses() {
        for (attribute, value) in [
            ("wg_ipv4=\"10.66.66.2\"", "wg_ipv4=\"127.0.0.1\""),
            ("wg_ipv4=\"10.66.66.2\"", "wg_ipv4=\"0.0.0.0\""),
            ("wg_ipv4=\"10.66.66.2\"", "wg_ipv4=\"169.254.1.1\""),
            ("wg_ipv6=\"fd00::2\"", "wg_ipv6=\"::1\""),
            ("wg_ipv6=\"fd00::2\"", "wg_ipv6=\"fe80::1\""),
        ] {
            let user_xml = fixtures::user_xml().replace(attribute, value);
            let manifest = parse_manifest(&fixtures::manifest_xml()).expect("manifest");
            let user = parse_user(&user_xml).expect("utilisateur");
            let error = build_profile(&manifest, &user, "Aldebaran", &ConnectOptions::default())
                .expect_err(value);
            assert!(error.to_string().contains("interface"), "{value} : {error}");
        }
    }
}
