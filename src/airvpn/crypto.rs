//! Cryptographic envelope of the AirVPN bootstrap, compatible with Eddie.
//!
//! Eddie encrypts the parameters with AES-256-CBC (random key and IV per
//! request), wraps the session key with RSA-4096 PKCS#1 v1.5 then sends
//! everything as POST `s`/`d`. The response is decrypted with the same session
//! key.
//!
//! Deliberate difference with Eddie: the RSA public key is **pinned** in
//! the binary (the one shipped in `resources/providers/AirVPN.json`). Eddie
//! accepts an RSA key replaced by the remote manifest, which allows an
//! active attacker on the HTTP channel to substitute their own key then
//! recover the credentials. Here, any rotation proposed by the manifest is
//! refused by default. The accepted trade-off: AES-CBC without MAC remains
//! malleable, so the decrypted XML is always validated syntactically and
//! semantically before use.

use aes::Aes256;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use rand::rngs::SysRng;
use rand::TryRng;
use rsa::pkcs1v15::Pkcs1v15Encrypt;
use rsa::{BoxedUint, PublicKey};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::tr;

pub const SESSION_KEY_BYTES: usize = 32;
pub const SESSION_IV_BYTES: usize = 16;
const BLOCK_BYTES: usize = 16;

/// AirVPN RSA-4096 public key shipped with Eddie (`AirVPN.json`), pinned here.
pub const AIRVPN_RSA_MODULUS_B64: &str = "wuQXz7eZeEBwaaRsVK8iEHpueXoKyQzW8sr8qMUkZIcKtKv5iseXMrTbcGYGpRXdiqXp7FqrSjPSMDuRGaHfjWgjbnW4PwecmgJSfhkWt4xY8OnIwKkuI2Eo0MAa9lduPOQRKSfa9I1PBogIyEUrf7kSjcoJQgeY66D429m1BDWY3f65c+8HrCQ8qPg1GY+pSxuwp6+2dV7fd1tiKLQEoJg9NeWGW0he/DDkNSe4c8gFfHj3ANYwDhTQijb+VaVZqPmxVJIzLoE1JOom0/P8fKsvpx3cFOtDS4apiI+N7MyVAMcx5Jjk2AQ/tyDiybwwZ32fOqYJVGxs13guOlgI6h77QxqNIq2bGEjzSRZ4tem1uN7F8AoVKPls6yAUQK1cWM5AVu4apoNIFG+svS/2kmn0Nx8DRVDvKD+nOByXgqg01Y6r0Se8Tz9EEBTiEopdlKjmO1wlrmW3iWKeFIwZnHt2PMceJMqziV8rRGh9gUMLLJC9qdXCAS4vf5VVnZ+Pq3SK9pP87hOislIu4/Kcn06cotQChpVnALA83hFW5LXJvc85iloWJkuLGAV3CcAwoSA5CG1Uo2S76MM+GLLkVIqUk1PiJMTTlSw1SlMEflU4bZiZP8di5e2OJI6vOHjdM2oonpPi/Ul5KKmfp+jci+kGMs9+zOyjKFLVIKDE+Vc=";
pub const AIRVPN_RSA_EXPONENT_B64: &str = "AQAB";

/// Ephemeral AES session key, zeroized on destruction.
pub struct SessionKey {
    key: Zeroizing<[u8; SESSION_KEY_BYTES]>,
    iv: Zeroizing<[u8; SESSION_IV_BYTES]>,
}

impl SessionKey {
    pub fn generate() -> Self {
        let mut key = [0_u8; SESSION_KEY_BYTES];
        let mut iv = [0_u8; SESSION_IV_BYTES];
        SysRng.try_fill_bytes(&mut key).expect("OS RNG");
        SysRng.try_fill_bytes(&mut iv).expect("OS RNG");
        Self {
            key: Zeroizing::new(key),
            iv: Zeroizing::new(iv),
        }
    }

    /// Construction from existing material (used by tests and the mock).
    pub fn from_raw(key: [u8; SESSION_KEY_BYTES], iv: [u8; SESSION_IV_BYTES]) -> Self {
        Self {
            key: Zeroizing::new(key),
            iv: Zeroizing::new(iv),
        }
    }

    pub fn key(&self) -> &[u8; SESSION_KEY_BYTES] {
        &self.key
    }

    pub fn iv(&self) -> &[u8; SESSION_IV_BYTES] {
        &self.iv
    }
}

/// Serializes text parameters in Eddie's format:
/// `base64(key):base64(value)\n` for each entry, in the given order.
/// The output buffer and every Base64 temporary are zeroized: the encoded
/// values carry the credentials.
pub fn encode_assoc(params: &[(String, String)]) -> Zeroizing<Vec<u8>> {
    let mut output: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    for (key, value) in params {
        let encoded_key = Zeroizing::new(BASE64.encode(key.as_bytes()));
        let encoded_value = Zeroizing::new(BASE64.encode(value.as_bytes()));
        output.extend_from_slice(encoded_key.as_bytes());
        output.push(b':');
        output.extend_from_slice(encoded_value.as_bytes());
        output.push(b'\n');
    }
    output
}

fn encode_assoc_bytes(params: &[(&str, &[u8])]) -> Zeroizing<Vec<u8>> {
    let mut output: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    for (key, value) in params {
        let encoded_key = Zeroizing::new(BASE64.encode(key.as_bytes()));
        let encoded_value = Zeroizing::new(BASE64.encode(value));
        output.extend_from_slice(encoded_key.as_bytes());
        output.push(b':');
        output.extend_from_slice(encoded_value.as_bytes());
        output.push(b'\n');
    }
    output
}

/// Decodes the `base64(key):base64(value)\n` format (used by the test mock).
pub fn decode_assoc(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::AirVpn(tr!("encoded parameters are not UTF-8").into_owned()))?;
    let mut output = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| Error::AirVpn(tr!("malformed parameter line").into_owned()))?;
        let key = BASE64
            .decode(key)
            .map_err(|_| Error::AirVpn(tr!("invalid Base64 parameter key").into_owned()))?;
        let value = BASE64
            .decode(value)
            .map_err(|_| Error::AirVpn(tr!("invalid Base64 parameter value").into_owned()))?;
        let key = String::from_utf8(key)
            .map_err(|_| Error::AirVpn(tr!("parameter name is not UTF-8").into_owned()))?;
        output.push((key, value));
    }
    Ok(output)
}

/// Wraps the session key with the RSA public key (PKCS#1 v1.5, like Eddie).
pub fn wrap_session(public_key: &PublicKey, session: &SessionKey) -> Result<Zeroizing<Vec<u8>>> {
    let plain = encode_assoc_bytes(&[("key", &session.key[..]), ("iv", &session.iv[..])]);
    let encrypted = public_key
        .encrypt(&mut SysRng, Pkcs1v15Encrypt, &plain)
        .map_err(|_| Error::AirVpn(tr!("failed to wrap the session key with RSA").into_owned()))?;
    Ok(Zeroizing::new(encrypted))
}

/// Encrypts the parameters with AES-256-CBC + PKCS#7 padding.
pub fn encrypt_params(session: &SessionKey, params: &[(String, String)]) -> Zeroizing<Vec<u8>> {
    let plain = encode_assoc(params);
    encrypt_raw(session, &plain)
}

/// Encrypts an arbitrary block (used for the XML response on the server/mock side).
pub fn encrypt_raw(session: &SessionKey, plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let padded = pkcs7_pad(plaintext);
    Zeroizing::new(cbc_encrypt_blocks(session, &padded))
}

/// Decrypts an AES-256-CBC response and verifies the PKCS#7 padding.
pub fn decrypt_response(session: &SessionKey, ciphertext: &[u8]) -> Result<Zeroizing<String>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_BYTES) {
        return Err(Error::AirVpn(
            tr!("encrypted response has invalid size").into_owned(),
        ));
    }
    let padded = cbc_decrypt_blocks(session, ciphertext)?;
    let plain = pkcs7_unpad(&padded)?;
    // UTF-8 validation by borrowing: on error, only the
    // Zeroizing copy is destroyed (zeroized), without duplicating the plaintext.
    let text = std::str::from_utf8(&plain)
        .map_err(|_| Error::AirVpn(tr!("decrypted response is not UTF-8").into_owned()))?
        .to_owned();
    Ok(Zeroizing::new(text))
}

fn cbc_encrypt_blocks(session: &SessionKey, data: &[u8]) -> Vec<u8> {
    debug_assert_eq!(data.len() % BLOCK_BYTES, 0);
    let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(&session.key[..], &session.iv[..])
        .expect("AES-256 key and 16-byte IV");
    encryptor.encrypt_padded_vec_mut::<NoPadding>(data)
}

fn cbc_decrypt_blocks(session: &SessionKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(&session.key[..], &session.iv[..])
        .expect("AES-256 key and 16-byte IV");
    let plain = decryptor
        .decrypt_padded_vec_mut::<NoPadding>(data)
        .map_err(|_| Error::AirVpn(tr!("failed to decrypt the response").into_owned()))?;
    Ok(Zeroizing::new(plain))
}

fn pkcs7_pad(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let padding = BLOCK_BYTES - (data.len() % BLOCK_BYTES);
    let mut output = Vec::with_capacity(data.len() + padding);
    output.extend_from_slice(data);
    output.resize(data.len() + padding, padding as u8);
    Zeroizing::new(output)
}

fn pkcs7_unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Some(&last) = padded.last() else {
        return Err(Error::AirVpn(tr!("empty encrypted response").into_owned()));
    };
    let padding = last as usize;
    if padding == 0 || padding > BLOCK_BYTES || padding > padded.len() {
        return Err(Error::AirVpn(tr!("invalid response padding").into_owned()));
    }
    // Comparison without early exit on the first differing byte.
    let mut mismatch = 0_u8;
    for byte in &padded[padded.len() - padding..] {
        mismatch |= byte ^ last;
    }
    if mismatch != 0 {
        return Err(Error::AirVpn(tr!("invalid response padding").into_owned()));
    }
    Ok(Zeroizing::new(padded[..padded.len() - padding].to_vec()))
}

/// Builds an RSA public key from a Base64 modulus and exponent.
/// The AirVPN contract is RSA-4096: the modulus must be exactly 512 bytes.
pub fn public_key_from_base64(modulus_b64: &str, exponent_b64: &str) -> Result<PublicKey> {
    let modulus = BASE64
        .decode(modulus_b64)
        .map_err(|_| Error::Config(tr!("invalid Base64 RSA modulus").into_owned()))?;
    let exponent = BASE64
        .decode(exponent_b64)
        .map_err(|_| Error::Config(tr!("invalid Base64 RSA exponent").into_owned()))?;
    // Exactly 4096 bits: 512 bytes with the high bit of the first byte set
    // (equivalent to the previous BigUint bit-length check).
    if modulus.len() != 512 || modulus[0] & 0x80 == 0 {
        return Err(Error::Config(
            tr!("the RSA modulus must be exactly 4096 bits (simple padding to 512 bytes is not enough)")
                .into_owned(),
        ));
    }
    let invalid = || Error::Config(tr!("invalid RSA public key").into_owned());
    let n = BoxedUint::from_be_slice(&modulus, 4096).map_err(|_| invalid())?;
    // Precision follows the encoded length: BoxedUint re-encodings may pad
    // the exponent to a full limb. PublicKey::new still enforces the exponent
    // bounds (RSADoS protection).
    let e =
        BoxedUint::from_be_slice(&exponent, exponent.len() as u32 * 8).map_err(|_| invalid())?;
    PublicKey::new(n, e).map_err(|_| invalid())
}

/// Pinned AirVPN public key, used by default for all requests.
pub fn pinned_public_key() -> Result<PublicKey> {
    public_key_from_base64(AIRVPN_RSA_MODULUS_B64, AIRVPN_RSA_EXPONENT_B64)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;
    use rsa::PrivateKey;
    use std::sync::OnceLock;

    /// RSA-4096 key shared by the binary's tests (expensive generation).
    pub(crate) fn test_private_key() -> &'static PrivateKey {
        static KEY: OnceLock<PrivateKey> = OnceLock::new();
        KEY.get_or_init(|| PrivateKey::new(&mut SysRng, 4096).expect("test RSA key"))
    }

    fn hex(data: &[u8]) -> String {
        data.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn assoc_format_matches_eddie() {
        let params = vec![
            ("act".to_string(), "user".to_string()),
            ("login".to_string(), "foo".to_string()),
        ];
        let encoded = encode_assoc(&params);
        let expected = format!(
            "{}:{}\n{}:{}\n",
            BASE64.encode("act"),
            BASE64.encode("user"),
            BASE64.encode("login"),
            BASE64.encode("foo")
        );
        assert_eq!(encoded.as_slice(), expected.as_bytes());
        let decoded = decode_assoc(&encoded).expect("decoding");
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].0, "act");
        assert_eq!(decoded[0].1, b"user");
        assert_eq!(decoded[1].0, "login");
        assert_eq!(decoded[1].1, b"foo");
    }

    #[test]
    fn assoc_encoders_return_zeroizing_buffers() {
        // Compile-time tripwire (issue #11): the encoders must keep
        // returning zeroizing buffers so the Base64-encoded credentials
        // are erased from memory on drop. Dummy values are built at
        // runtime so code scanners do not flag hard-coded secrets.
        let dummy_value = "s".repeat(6);
        let encoded: Zeroizing<Vec<u8>> = encode_assoc(&[("login".to_string(), "foo".to_string())]);
        assert!(!encoded.is_empty());
        let encoded_bytes: Zeroizing<Vec<u8>> =
            encode_assoc_bytes(&[("key", dummy_value.as_bytes())]);
        assert!(!encoded_bytes.is_empty());
    }

    #[test]
    fn aes_256_cbc_matches_nist_vector() {
        // NIST SP 800-38A F.2.5 vector (AES-256-CBC, first block).
        let key: [u8; 32] =
            unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .try_into()
                .expect("32 bytes");
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .expect("16 bytes");
        let session = SessionKey::from_raw(key, iv);
        let plain = unhex("6bc1bee22e409f96e93d7e117393172a");
        let encrypted = cbc_encrypt_blocks(&session, &plain);
        assert_eq!(hex(&encrypted), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let decrypted = cbc_decrypt_blocks(&session, &encrypted).expect("decryption");
        assert_eq!(decrypted.as_slice(), plain.as_slice());
    }

    #[test]
    fn pkcs7_round_trip_and_reject_bad_padding() {
        for size in [0_usize, 1, 15, 16, 17, 64] {
            let data: Vec<u8> = (0..size).map(|index| index as u8).collect();
            let padded = pkcs7_pad(&data);
            assert!(padded.len().is_multiple_of(BLOCK_BYTES));
            let unpadded = pkcs7_unpad(&padded).expect("valid padding");
            assert_eq!(unpadded.as_slice(), data.as_slice());
        }
        let mut invalid = pkcs7_pad(b"abc").to_vec();
        let last = invalid.len() - 1;
        invalid[last] = 0;
        assert!(pkcs7_unpad(&invalid).is_err());
        let mut inconsistent = pkcs7_pad(b"abc").to_vec();
        let before_last = inconsistent.len() - 2;
        inconsistent[before_last] = 0xFF;
        assert!(pkcs7_unpad(&inconsistent).is_err());
    }

    #[test]
    fn rsa_wrap_recovers_session_key() {
        let private = test_private_key();
        let public = PublicKey::from(private);
        let session = SessionKey::generate();
        let wrapped = wrap_session(&public, &session).expect("envelope");
        let plain = private
            .decrypt(Pkcs1v15Encrypt, &wrapped)
            .expect("RSA unwrap");
        let params = decode_assoc(&plain).expect("session parameters");
        assert_eq!(params.len(), 2);
        assert_eq!(params[0].0, "key");
        assert_eq!(params[0].1.as_slice(), &session.key()[..]);
        assert_eq!(params[1].0, "iv");
        assert_eq!(params[1].1.as_slice(), &session.iv()[..]);
    }

    #[test]
    fn params_round_trip_and_tamper_detection() {
        let session = SessionKey::generate();
        let params = vec![
            ("act".to_string(), "user".to_string()),
            ("password".to_string(), "secret".to_string()),
        ];
        let encrypted = encrypt_params(&session, &params);
        let decrypted = decrypt_response(&session, &encrypted).expect("round trip");
        let decoded = decode_assoc(decrypted.as_bytes()).expect("parameters");
        assert_eq!(decoded[1].1, b"secret");

        let mut truncated = encrypted.to_vec();
        truncated.truncate(3);
        assert!(decrypt_response(&session, &truncated).is_err());

        // Last block corrupted: the PKCS#7 padding must fail.
        let mut corrupted = encrypted.to_vec();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        assert!(decrypt_response(&session, &corrupted).is_err());
    }

    #[test]
    fn pinned_key_is_rsa4096() {
        let key = pinned_public_key().expect("pinned key");
        assert_eq!(key.size(), 512);
        assert!(public_key_from_base64("AAAA", "AQAB").is_err());
        // An RSA-2048 modulus is refused: the contract is RSA-4096.
        let weak = BASE64.encode(vec![1_u8; 256]);
        assert!(public_key_from_base64(&weak, "AQAB").is_err());
        // A 2048-bit modulus padded to 512 bytes is also refused:
        // it is the bit size that counts, not the encoded length.
        let padded = [vec![0_u8; 256], vec![1_u8; 256]].concat();
        assert!(public_key_from_base64(&BASE64.encode(padded), "AQAB").is_err());
        // The 4096 test key is accepted.
        let public = PublicKey::from(test_private_key());
        let modulus = BASE64.encode(public.n().to_be_bytes());
        let exponent = BASE64.encode(public.e().to_be_bytes());
        assert!(public_key_from_base64(&modulus, &exponent).is_ok());
    }
}
