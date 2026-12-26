//! Regression test for Issue 012: `verify_dns_public_key` must hash public-key
//! PEM via JACS's canonical helper, not by recomputing SHA-256 locally.
//!
//! The previous local implementation used `base64(sha256(pem.as_bytes()))`,
//! which does not match the JACS helper — JACS does
//! `lowercase_hex(sha256(BOM-detect-utf8(pem).trim().replace("\r","")))`.
//! Every `jacs_public_key_hash=` DNS TXT record in the older haiai form was
//! being silently rejected. This test asserts the algorithm we now use is the
//! one in JACS, and that it is robust to CRLF vs LF line endings.
//!
//! The record that JACS writes holds another digest, over the raw key bytes.
//! The tests with the shared vectors below cover it.

#![cfg(feature = "jacs-crate")]

use jacs::crypt::hash::hash_public_key;
use jacs::dns::bootstrap::{
    build_dns_record, emit_plain_bind, match_agent_txt_record, parse_agent_txt, pubkey_digest_b64,
    record_owner, DigestEncoding,
};
use jacs::error::JacsError;
use serde_json::Value;

const SAMPLE_PEM_LF: &str =
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEABBccddee0011223344556677889900AABBCCDDEEFF==\n-----END PUBLIC KEY-----\n";

const SAMPLE_PEM_CRLF: &str =
    "-----BEGIN PUBLIC KEY-----\r\nMCowBQYDK2VwAyEABBccddee0011223344556677889900AABBCCDDEEFF==\r\n-----END PUBLIC KEY-----\r\n";

#[test]
fn jacs_hash_public_key_is_lowercase_hex_sha256() {
    // JACS hashes return lowercase hex SHA-256 (64 chars, [0-9a-f]).
    let hash = hash_public_key(SAMPLE_PEM_LF);
    assert_eq!(hash.len(), 64, "expected 64-char hex digest, got {hash:?}");
    assert!(
        hash.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "expected lowercase hex digest, got {hash:?}"
    );
}

#[test]
fn jacs_hash_public_key_is_invariant_to_line_endings() {
    // CRLF-vs-LF normalization is the whole reason we delegate to JACS:
    // a key emitted by an agent on Windows must hash the same as the same
    // key on macOS / Linux, otherwise DNS verification fails inconsistently.
    let lf_hash = hash_public_key(SAMPLE_PEM_LF);
    let crlf_hash = hash_public_key(SAMPLE_PEM_CRLF);
    assert_eq!(
        lf_hash, crlf_hash,
        "CRLF and LF PEMs must hash to the same value (Issue 012 regression)"
    );
}

#[test]
fn jacs_hash_public_key_differs_from_legacy_base64_sha256() {
    // Legacy haiai (pre-Issue-012) computed base64(sha256(pem.as_bytes()))
    // with no normalization. That value will never match a JACS-published
    // hash. This test pins that the two algorithms differ — i.e. verifies
    // the migration is real and we are not silently shipping the same value
    // under a new name.
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let legacy = {
        let mut h = Sha256::new();
        h.update(SAMPLE_PEM_LF.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    };
    let canonical = hash_public_key(SAMPLE_PEM_LF);
    assert_ne!(
        legacy, canonical,
        "legacy base64 form and canonical hex form must differ (else the bug is unfixed)"
    );
}

// -- The DNS record that JACS and haiai share --

const DOMAIN: &str = "agent.example.com";

/// JACS tests the same file. A failure here means that the two have drifted.
fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../fixtures/dns_record_vectors.json")).unwrap()
}

fn text<'a>(entry: &'a Value, field: &str) -> &'a str {
    entry[field].as_str().unwrap_or_else(|| panic!("{field}"))
}

/// The agents of the file. `valid_spki` holds the same fields, with the key in
/// the form that other tools write.
fn agents(vectors: &Value) -> Vec<&Value> {
    let lists = ["valid", "valid_spki"].map(|list| vectors[list].as_array().unwrap());
    lists.into_iter().flatten().collect()
}

/// The raw key bytes of the agent with this algorithm.
fn raw_key(vectors: &Value, algorithm: &str) -> Vec<u8> {
    use base64::Engine;
    let agents = agents(vectors);
    let agent = agents.iter().find(|a| a["algorithm"] == algorithm).unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(text(agent, "public_key_raw_base64"))
        .unwrap()
}

/// Whether JACS accepts these TXT values for the agent and key.
fn jacs_accepts(values: &[&str], agent_id: &str, key: &[u8]) -> Result<(), JacsError> {
    let values: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    match_agent_txt_record(&values, DOMAIN, agent_id, key).map(|_| ())
}

#[test]
fn shared_vectors_hold_the_record_that_jacs_writes() {
    let vectors = vectors();
    assert_eq!(vectors["domain"], DOMAIN);
    assert_eq!(
        record_owner(DOMAIN),
        format!("{}.", text(&vectors, "record_name"))
    );
    for agent in agents(&vectors) {
        let id = text(agent, "agent_id");
        let key = raw_key(&vectors, text(agent, "algorithm"));
        let digest = pubkey_digest_b64(&key);
        let record = build_dns_record(DOMAIN, 3600, id, &digest, DigestEncoding::Base64);
        assert_eq!(record.txt, text(agent, "txt_value"));
        assert_eq!(emit_plain_bind(&record), text(agent, "zone_line"));
        assert_eq!(
            hash_public_key(&key),
            text(agent, "signature_public_key_hash")
        );
        for form in ["txt_value", "txt_value_hex", "txt_value_with_uri"] {
            jacs_accepts(&[text(agent, form)], id, &key).unwrap();
        }
    }
}

#[test]
fn shared_vectors_hold_what_jacs_refuses() {
    let vectors = vectors();
    let key = raw_key(&vectors, "pq2025");
    for record in vectors["invalid"].as_array().unwrap() {
        let accepted = jacs_accepts(&[text(record, "txt_value")], text(record, "agent_id"), &key);
        assert!(accepted.is_err(), "{}", record["name"]);
    }
    for record in vectors["valid_form_but_wrong_key"].as_array().unwrap() {
        let key = raw_key(&vectors, text(record, "key_from"));
        let value = text(record, "txt_value");
        parse_agent_txt(value).unwrap();
        assert!(jacs_accepts(&[value], text(record, "agent_id"), &key).is_err());
    }
    for set in vectors["record_sets"].as_array().unwrap() {
        let key = raw_key(&vectors, text(set, "key_from"));
        let records = set["records"].as_array().unwrap();
        let records: Vec<&str> = records.iter().map(|r| r.as_str().unwrap()).collect();
        let accepted = jacs_accepts(&records, text(set, "agent_id"), &key);
        assert_eq!(accepted.is_ok(), set["matches"], "{}", set["name"]);
    }
}
