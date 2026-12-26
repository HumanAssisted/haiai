// Native JACS canonicalizes composite public keys as RFC 10073 SPKI.
#[cfg(feature = "jacs-crate")]
pub use jacs::crypt::normalize_public_key_pem;

#[cfg(not(feature = "jacs-crate"))]
use base64::{engine::general_purpose::STANDARD, Engine as _};

#[cfg(not(feature = "jacs-crate"))]
fn armor_key_data(raw: &[u8], block_type: &str) -> String {
    let encoded = STANDARD.encode(raw);
    let mut pem = String::with_capacity(encoded.len() + block_type.len() * 2 + 64);
    pem.push_str("-----BEGIN ");
    pem.push_str(block_type);
    pem.push_str("-----\n");

    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 output is valid ascii"));
        pem.push('\n');
    }

    pem.push_str("-----END ");
    pem.push_str(block_type);
    pem.push_str("-----\n");
    pem
}

/// With no local JACS runtime, preserve already formatted keys or wrap opaque
/// bytes. Supply composite keys as SPKI from the signing provider.
#[cfg(not(feature = "jacs-crate"))]
#[must_use]
pub fn normalize_public_key_pem(raw: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.contains("BEGIN PUBLIC KEY") {
            let mut normalized = trimmed.replace("\r\n", "\n").replace('\r', "\n");
            if !normalized.ends_with('\n') {
                normalized.push('\n');
            }
            return normalized;
        }
    }

    armor_key_data(raw, "PUBLIC KEY")
}

/// Normalize exactly one trusted PUBLIC KEY block. An OID occurring inside
/// arbitrary key material is not evidence of an Ed25519 SPKI.
#[cfg(feature = "jacs-crate")]
pub(crate) fn extract_public_key_bytes(pem: &str) -> crate::error::Result<Vec<u8>> {
    // JACS ignores a byte order mark before the text too.
    let body = pem
        .trim_start_matches('\u{feff}')
        .trim()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|s| s.strip_suffix("-----END PUBLIC KEY-----"))
        .ok_or_else(|| crate::error::HaiError::Provider("expected one PUBLIC KEY block".into()))?;
    let der = jacs::crypt::base64_decode(&body.lines().collect::<String>())
        .map_err(|_| crate::error::HaiError::Provider("invalid public key encoding".into()))?;
    canonical_public_key(&der)
}

/// The raw key that JACS verifies with, from a raw key or its
/// SubjectPublicKeyInfo (SPKI, RFC 5280), the form of OpenSSL and most tools.
#[cfg(feature = "jacs-crate")]
pub(crate) fn canonical_public_key(bytes: &[u8]) -> crate::error::Result<Vec<u8>> {
    const ED25519_SPKI: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    const PQ2025_SPKI: &[u8] = &[
        0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
    ];
    match bytes.len() {
        32 => ed25519_public_key(bytes),
        2592 => Ok(bytes.to_vec()),
        44 if bytes.starts_with(ED25519_SPKI) => ed25519_public_key(&bytes[ED25519_SPKI.len()..]),
        2614 if bytes.starts_with(PQ2025_SPKI) => Ok(bytes[PQ2025_SPKI.len()..].to_vec()),
        59 | 65 | 91 => es256_public_key(bytes),
        2689 | 2710 => jacs::crypt::decode_composite_public_key_bytes(bytes)
            .map_err(|_| crate::error::HaiError::Provider("invalid composite public key".into())),
        _ => Err(crate::error::HaiError::Provider(
            "unsupported registry public key".into(),
        )),
    }
}

/// Validate a 32-byte Ed25519 public key via JACS's canonical point + weak-key checks.
#[cfg(feature = "jacs-crate")]
fn ed25519_public_key(bytes: &[u8]) -> crate::error::Result<Vec<u8>> {
    // JACS validates `canonical_verifying_key` (`MalformedKey`) before checking
    // signature length (`SignatureInvalid`). Passing an empty signature validates
    // the point without performing a signature match.
    match jacs::crypt::ringwrapper::verify_string(bytes.to_vec(), "", "") {
        Ok(()) => Ok(bytes.to_vec()),
        Err(error) if error.to_string().contains("SignatureInvalid") => Ok(bytes.to_vec()),
        Err(_) => Err(crate::error::HaiError::Provider(
            "invalid Ed25519 public key".into(),
        )),
    }
}

/// The uncompressed point of an ES256 key. JACS reads the key and checks that
/// the point is on the curve; its public reader takes only SPKI.
#[cfg(feature = "jacs-crate")]
fn es256_public_key(bytes: &[u8]) -> crate::error::Result<Vec<u8>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    const UNCOMPRESSED_SPKI: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let invalid = || crate::error::HaiError::Provider("invalid ES256 public key".into());
    let spki = match bytes {
        [0x04, ..] => [UNCOMPRESSED_SPKI, bytes].concat(),
        _ => bytes.to_vec(),
    };
    let (x, y) = jacs::crypt::es256::jwk_xy_from_spki_pem(&normalize_public_key_pem(&spki))
        .map_err(|_| invalid())?;
    let mut point = vec![0x04];
    for coordinate in [x, y] {
        point.extend(URL_SAFE_NO_PAD.decode(coordinate).map_err(|_| invalid())?);
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::normalize_public_key_pem;

    /// JACS and haiai read the same keys from the shared vectors.
    #[cfg(feature = "jacs-crate")]
    #[test]
    fn every_form_of_a_key_gives_the_same_raw_key() {
        use super::{canonical_public_key, extract_public_key_bytes};
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/dns_record_vectors.json"))
                .unwrap();
        let list = |name: &str| vectors[name].as_array().unwrap().clone();
        let decoded = |value: &serde_json::Value| {
            jacs::crypt::base64_decode(value.as_str().unwrap()).unwrap()
        };
        for agent in [list("valid"), list("valid_spki")].concat() {
            let algorithm = &agent["algorithm"];
            let raw = decoded(&agent["public_key_raw_base64"]);
            let pem = agent["public_key_pem"].as_str().unwrap();
            assert_eq!(extract_public_key_bytes(pem).unwrap(), raw, "{algorithm}");
            assert_eq!(canonical_public_key(&raw).unwrap(), raw, "{algorithm}");
            if let Some(der) = agent.get("public_key_spki_der_base64") {
                let der = decoded(der);
                assert_eq!(canonical_public_key(&der).unwrap(), raw, "{algorithm}");
            }
            if algorithm == "es256" {
                // JACS also reads the SPKI of a compressed point.
                let mut compressed = decoded(&agent["public_key_spki_der_base64"])[..26].to_vec();
                (compressed[1], compressed[24]) = (0x39, 0x22);
                compressed.push(2 + (raw[64] & 1));
                compressed.extend(&raw[1..33]);
                assert_eq!(canonical_public_key(&compressed).unwrap(), raw);
                let mut not_on_the_curve = raw.clone();
                not_on_the_curve[64] ^= 1;
                assert!(canonical_public_key(&not_on_the_curve).is_err());
            }
        }
        for key in list("refused_keys") {
            let pem = key["public_key_pem"].as_str().unwrap();
            assert!(extract_public_key_bytes(pem).is_err(), "{}", key["name"]);
        }
        // Reject weak small-order and invalid 32-byte Ed25519 keys.
        assert!(canonical_public_key(&[0u8; 32]).is_err());
        assert!(canonical_public_key(&[0xffu8; 32]).is_err());
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(canonical_public_key(&identity).is_err());
    }

    #[test]
    fn normalizes_raw_bytes_into_pem() {
        let pem = normalize_public_key_pem(&[0x34, 0x9e, 0x74, 0xd9, 0xd1, 0x60]);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));
        assert!(pem.contains("NJ502dFg"));
    }

    #[test]
    fn preserves_existing_pem_text() {
        let raw = b"-----BEGIN PUBLIC KEY-----\r\nQUJD\n-----END PUBLIC KEY-----\r\n";
        let pem = normalize_public_key_pem(raw);
        assert_eq!(
            pem,
            "-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY-----\n"
        );
    }
}
