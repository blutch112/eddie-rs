//! XML fixtures shared by the AirVPN module tests (no real data).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

use crate::airvpn::crypto::{AIRVPN_RSA_EXPONENT_B64, AIRVPN_RSA_MODULUS_B64};

pub fn private_key_b64() -> String {
    BASE64.encode([1_u8; 32])
}

pub fn private_key_2_b64() -> String {
    BASE64.encode([4_u8; 32])
}

pub fn public_key_b64() -> String {
    BASE64.encode([2_u8; 32])
}

pub fn preshared_key_b64() -> String {
    BASE64.encode([3_u8; 32])
}

pub fn key_xml(name: &str) -> String {
    format!(
        "<key name=\"{name}\" wg_private_key=\"{}\" wg_ipv4=\"10.66.66.2\" wg_ipv6=\"fd00::2\" wg_dns_ipv4=\"10.66.66.1\" wg_dns_ipv6=\"fd00::1\" wg_preshared=\"{}\"/>",
        private_key_b64(),
        preshared_key_b64()
    )
}

pub fn user_xml() -> String {
    format!(
        "<user login=\"utilisateur-test\" ts=\"1700000000\" wg_public_key=\"{}\" ca=\"certificat\">\n  <keys>\n    {}\n    <key name=\"Secondaire\" wg_private_key=\"{}\" wg_ipv4=\"10.67.67.2\" wg_dns_ipv4=\"10.67.67.1\"/>\n  </keys>\n</user>",
        public_key_b64(),
        key_xml("Default"),
        private_key_2_b64()
    )
}

pub fn manifest_xml() -> String {
    format!(
        "<manifest time=\"1700000000\" next_update=\"60\" force_reauth_ts=\"0\" auth_rsa_modulus=\"{AIRVPN_RSA_MODULUS_B64}\" auth_rsa_exponent=\"{AIRVPN_RSA_EXPONENT_B64}\">\n  <urls><url address=\"http://127.0.0.1:9\"/></urls>\n  <servers_groups>\n    <servers_group group=\"eu\" country_code=\"fr\" location=\"Paris\" ips_entry=\"192.0.2.10,192.0.2.11,2001:db8::10\" support_ipv4=\"1\" support_ipv6=\"1\"/>\n  </servers_groups>\n  <servers>\n    <server name=\"Aldebaran\" group=\"eu\"/>\n    <server name=\"Direct\" group=\"\" country_code=\"nl\" location=\"Amsterdam\" ips_entry=\"198.51.100.20\" support_ipv4=\"true\" support_ipv6=\"0\"/>\n    <server name=\"SansIP\" group=\"eu\" ips_entry=\"\"/>\n    <server name=\"Bloque\" group=\"eu\" warning_closed=\"maintenance\"/>\n  </servers>\n  <modes>\n    <mode title=\"WireGuard UDP 1637\" type=\"wireguard\" protocol=\"UDP\" port=\"1637\" entry_index=\"0\"/>\n    <mode title=\"WireGuard UDP 443\" type=\"wireguard\" protocol=\"UDP\" port=\"443\" entry_index=\"1\"/>\n    <mode title=\"OpenVPN UDP\" type=\"openvpn\" protocol=\"UDP\" port=\"1194\" entry_index=\"0\"/>\n  </modes>\n</manifest>"
    )
}
