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
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|s| s.strip_suffix("-----END PUBLIC KEY-----"))
        .ok_or_else(|| crate::error::HaiError::Provider("expected one PUBLIC KEY block".into()))?;
    let der = jacs::crypt::base64_decode(&body.lines().collect::<String>())
        .map_err(|_| crate::error::HaiError::Provider("invalid public key encoding".into()))?;
    canonical_public_key(&der)
}

#[cfg(feature = "jacs-crate")]
pub(crate) fn canonical_public_key(bytes: &[u8]) -> crate::error::Result<Vec<u8>> {
    const ED25519_SPKI: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    match bytes.len() {
        32 | 2592 => Ok(bytes.to_vec()),
        44 if bytes.starts_with(ED25519_SPKI) => Ok(bytes[ED25519_SPKI.len()..].to_vec()),
        2689 | 2710 => jacs::crypt::decode_composite_public_key_bytes(bytes)
            .map_err(|_| crate::error::HaiError::Provider("invalid composite public key".into())),
        _ => Err(crate::error::HaiError::Provider(
            "unsupported registry public key".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_public_key_pem;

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
