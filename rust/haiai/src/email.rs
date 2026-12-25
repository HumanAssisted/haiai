//! HAI email verification wrapper.
//!
//! This module adds HAI-specific trust chain verification on top of JACS's
//! neutral email signing functions. It handles registry lookup, DNS
//! verification, and identity binding -- without duplicating any MIME parsing
//! or cryptography (those live in JACS).

use std::collections::HashMap;
use std::time::Duration;

pub(crate) use crate::key_format::extract_public_key_bytes;

use crate::client::DEFAULT_TIMEOUT_SECS;
use crate::error::{HaiError, Result};
use crate::types::KeyRegistryResponse;
use crate::types::{ChainEntry, EmailVerificationResultV2, FieldResult, FieldStatus};

use jacs::simple::SimpleAgent;

// Re-export JACS email types for consumer convenience.
pub use jacs::email::{
    sign_email, AttachmentEntry, BodyPartEntry, ContentVerificationResult, EmailSignatureHeaders,
    EmailSignaturePayload, JacsEmailMetadata, JacsEmailSignature, JacsEmailSignatureDocument,
    ParsedAttachment, ParsedBodyPart, ParsedEmailParts, SignedHeaderEntry,
};

use jacs::crypt::hash::{hash_bytes, hash_public_key};
use jacs::email::{get_jacs_attachment, verify_email_content, verify_email_document};

/// Time limit for each registry or DNS request of an email check.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(DEFAULT_TIMEOUT_SECS);

/// Most parents that one forwarded email may have. Mail servers refuse a
/// message as a loop after about 100 hops (RFC 5321, section 6.3), so genuine
/// mail stays below this.
const MAX_FORWARDED_PARENTS: usize = 100;

fn convert_field_result(value: jacs::email::FieldResult) -> FieldResult {
    let json = serde_json::to_value(value).expect("FieldResult should serialize");
    serde_json::from_value(json).expect("FieldResult should match SDK schema")
}

fn convert_chain_entry(value: jacs::email::ChainEntry) -> ChainEntry {
    let json = serde_json::to_value(value).expect("ChainEntry should serialize");
    serde_json::from_value(json).expect("ChainEntry should match SDK schema")
}

/// Verify a raw RFC 5322 email with JACS attachment signature.
///
/// This is the primary HAI verification API. It performs:
/// 1. JACS signature extraction and document validation
/// 2. HAI registry lookup for the signer's public key
/// 3. Identity binding checks (PRD lines 681-694)
/// 4. Cryptographic signature verification (delegated to JACS)
/// 5. DNS verification (for pro and enterprise tiers)
/// 6. Content hash comparison
/// 7. Forwarding chain verification
///
/// # Arguments
/// * `raw_email` - Raw RFC 5322 email bytes (with JACS attachment)
/// * `hai_url` - HAI server URL for registry lookup (e.g., "https://hai.ai")
pub async fn verify_email(raw_email: &[u8], hai_url: &str) -> EmailVerificationResultV2 {
    let hai_url = hai_url.trim_end_matches('/');

    // Step 1: Extract the JACS signature attachment to get metadata
    let jacs_bytes = match get_jacs_attachment(raw_email) {
        Ok(b) => b,
        Err(e) => {
            return EmailVerificationResultV2::err(
                "",
                "",
                &format!("No JACS signature found: {e}"),
            );
        }
    };

    // Step 2: Parse the JACS envelope to get signer info.
    // The JACS attachment is a JACS envelope (jacsType, content, jacsSignature, ...)
    // not a JacsEmailSignatureDocument. We extract the fields we need directly.
    let jacs_value: serde_json::Value = match serde_json::from_slice(&jacs_bytes) {
        Ok(v) => v,
        Err(e) => {
            return EmailVerificationResultV2::err(
                "",
                "",
                &format!("Invalid JACS signature document: {e}"),
            );
        }
    };

    let jacs_id = jacs_value
        .get("jacsSignature")
        .and_then(|sig| sig.get("agentID"))
        .and_then(|id| id.as_str())
        .unwrap_or("")
        .to_string();

    let content = match jacs_value.get("content") {
        Some(c) => c,
        None => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                "",
                "JACS document missing 'content' field",
            );
        }
    };

    let pre_payload: EmailSignaturePayload = match serde_json::from_value(content.clone()) {
        Ok(p) => p,
        Err(e) => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                "",
                &format!("Invalid email payload in JACS document: {e}"),
            );
        }
    };

    let from_email = pre_payload.headers.from.value.clone();
    let sig_algorithm = jacs_value
        .get("jacsSignature")
        .and_then(|sig| sig.get("signingAlgorithm"))
        .and_then(|a| a.as_str())
        .unwrap_or("")
        .to_string();

    // Step 3: Fetch public key from HAI registry
    let registry = match fetch_public_key_from_registry(hai_url, &from_email).await {
        Ok(r) => r,
        Err(e) => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                "",
                &format!("Registry lookup failed: {e}"),
            );
        }
    };

    let reputation_tier = &registry.reputation_tier;

    // Step 4: Identity binding checks (PRD lines 681-694)
    // 4a: metadata.issuer must match registry.jacs_id
    if jacs_id != registry.jacs_id {
        return EmailVerificationResultV2::err(
            &jacs_id,
            reputation_tier,
            &format!(
                "Identity mismatch: document issuer '{}' does not match registry jacs_id '{}'",
                jacs_id, registry.jacs_id
            ),
        );
    }

    // 4b: payload.headers.from.value must match registry email
    if from_email != registry.email {
        return EmailVerificationResultV2::err(
            &jacs_id,
            reputation_tier,
            &format!(
                "Identity mismatch: From '{}' does not match registry email '{}'",
                from_email, registry.email
            ),
        );
    }

    // 4c: signature.algorithm must match registry algorithm
    if !algorithms_match(&sig_algorithm, &registry.algorithm) {
        return EmailVerificationResultV2::err(
            &jacs_id,
            reputation_tier,
            &format!(
                "Algorithm mismatch: signature uses '{}' but registry has '{}'",
                sig_algorithm, registry.algorithm
            ),
        );
    }

    // 4d: Check agent status from registry (reject suspended/revoked agents)
    let agent_status = registry.agent_status.clone();
    let benchmarks_completed = registry.benchmarks_completed.clone().unwrap_or_default();
    if let Some(ref status) = agent_status {
        if status != "active" {
            return EmailVerificationResultV2 {
                agent_status: agent_status.clone(),
                benchmarks_completed: benchmarks_completed.clone(),
                ..EmailVerificationResultV2::err(
                    &jacs_id,
                    reputation_tier,
                    &format!(
                        "Agent status is '{}' -- only active agents can send verified email",
                        status
                    ),
                )
            };
        }
    }

    // Step 5: Parse PEM to get raw public key bytes
    let raw_pub_key = match extract_public_key_bytes(&registry.public_key) {
        Ok(k) => k,
        Err(e) => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                reputation_tier,
                &format!("Failed to parse public key: {e}"),
            );
        }
    };

    // Step 6: Verify the JACS document (crypto verification + hash check)
    // This internally removes the JACS attachment before parsing (PRD line 473)
    let agent = match create_verification_agent() {
        Ok(a) => a,
        Err(e) => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                reputation_tier,
                &format!("Failed to create verification agent: {e}"),
            );
        }
    };
    let (trusted_doc, parts) = match verify_email_document(raw_email, &agent, &raw_pub_key) {
        Ok(result) => result,
        Err(e) => {
            return EmailVerificationResultV2::err(
                &jacs_id,
                reputation_tier,
                &format!("JACS signature verification failed: {e}"),
            );
        }
    };

    let parents = linked_parents(&trusted_doc.payload, &parts);
    if parents.len() > MAX_FORWARDED_PARENTS {
        return EmailVerificationResultV2::err(
            &jacs_id,
            reputation_tier,
            &format!("Email was forwarded more than {MAX_FORWARDED_PARENTS} times"),
        );
    }

    // Step 7: DNS verification (for pro and enterprise tiers)
    let dns_verified = if reputation_tier == "pro" || reputation_tier == "enterprise" {
        let domain = extract_domain(&from_email);
        match verify_dns_public_key(&domain, &registry.public_key).await {
            Ok(verified) => {
                if !verified {
                    return EmailVerificationResultV2::err(
                        &jacs_id,
                        reputation_tier,
                        "DNS public key hash does not match registry key",
                    );
                }
                Some(true)
            }
            Err(e) => {
                return EmailVerificationResultV2::err(
                    &jacs_id,
                    reputation_tier,
                    &format!("DNS verification failed: {e}"),
                );
            }
        }
    } else {
        None // DNS check skipped for free tier
    };

    // Step 8: Content hash comparison
    let content_result = verify_email_content(&trusted_doc, &parts);
    let field_results = content_result
        .field_results
        .into_iter()
        .map(convert_field_result)
        .collect::<Vec<_>>();

    // Step 9: Verify parent chain entries cryptographically.
    // JACS returns parent chain entries with valid=false because it lacks
    // the parent signers' public keys. We upgrade them here by looking up
    // each parent signer from the registry and verifying their signature.
    // The first entry is the current signer, already verified. JACS follows the
    // same signed links, so the other entries are the linked parents in order.
    let mut chain = content_result
        .chain
        .into_iter()
        .map(convert_chain_entry)
        .collect::<Vec<_>>();
    for (entry, parent) in chain.iter_mut().skip(1).zip(&parents) {
        match verify_parent(parent, hai_url, &agent).await {
            Ok(()) => {
                // Report the signer of the document that was checked.
                entry.signer = parent.payload.headers.from.value.clone();
                entry.jacs_id = parent.jacs_id.clone();
                entry.valid = true;
            }
            Err(reason) => tracing::warn!(
                signer = ?entry.signer,
                jacs_id = ?entry.jacs_id,
                %reason,
                "Parent signature of a forwarded email was not verified"
            ),
        }
    }

    // Recompute overall validity: fields must pass AND all chain entries valid
    let fields_valid = !field_results.iter().any(|r| r.status == FieldStatus::Fail);
    let chain_valid = chain.iter().all(|entry| entry.valid);
    let valid = fields_valid && chain_valid;

    EmailVerificationResultV2 {
        valid,
        jacs_id,
        algorithm: sig_algorithm,
        reputation_tier: reputation_tier.clone(),
        dns_verified,
        field_results,
        chain,
        error: None,
        agent_status,
        benchmarks_completed,
    }
}

/// The signature document of a parent of a forwarded email.
struct LinkedParent<'a> {
    /// The exact bytes that the signed link names.
    json: &'a str,
    payload: EmailSignaturePayload,
    jacs_id: String,
    algorithm: String,
}

impl<'a> LinkedParent<'a> {
    fn read(attachment: &'a ParsedAttachment) -> Option<Self> {
        let json = std::str::from_utf8(&attachment.content).ok()?;
        let document: serde_json::Value = serde_json::from_str(json).ok()?;
        // Documents older than the JACS envelope use `payload`. They cannot be
        // verified here, but JACS follows their links, so this does too.
        let payload = ["content", "payload"]
            .iter()
            .find_map(|field| serde_json::from_value(document.get(field)?.clone()).ok())?;
        let signature = |field: &str| {
            let value = document.get("jacsSignature").and_then(|s| s.get(field));
            value.and_then(|v| v.as_str()).unwrap_or("").to_string()
        };
        Some(Self {
            json,
            payload,
            jacs_id: signature("agentID"),
            algorithm: signature("signingAlgorithm"),
        })
    }
}

/// The parents of a forwarded email, nearest first.
///
/// `parent_signature_hash` is signed and names the exact bytes of the parent's
/// signature document, which names its own parent in the same way. Only the
/// document that the link names is evidence for a parent; other attachments by
/// the same signer are not. The list ends one past [`MAX_FORWARDED_PARENTS`].
fn linked_parents<'a>(
    payload: &EmailSignaturePayload,
    parts: &'a ParsedEmailParts,
) -> Vec<LinkedParent<'a>> {
    let mut parents: Vec<LinkedParent<'a>> = Vec::new();
    let Some(mut link) = payload.parent_signature_hash.clone() else {
        return parents;
    };
    let documents: HashMap<String, &ParsedAttachment> = parts
        .jacs_attachments
        .iter()
        .map(|att| (format!("sha256:{}", hash_bytes(&att.content)), att))
        .collect();
    while let Some(parent) = documents.get(&link).and_then(|att| LinkedParent::read(att)) {
        let next = parent.payload.parent_signature_hash.clone();
        parents.push(parent);
        match next {
            Some(next) if parents.len() <= MAX_FORWARDED_PARENTS => link = next,
            _ => break,
        }
    }
    parents
}

/// Verify a parent's signature document with the key that the registry lists
/// for the parent's email address.
async fn verify_parent(
    parent: &LinkedParent<'_>,
    hai_url: &str,
    agent: &SimpleAgent,
) -> Result<()> {
    let refuse = |reason: &str| Err(HaiError::Provider(reason.to_string()));

    let registry =
        fetch_public_key_from_registry(hai_url, &parent.payload.headers.from.value).await?;
    if parent.jacs_id != registry.jacs_id {
        return refuse("signer does not match the registry");
    }
    if !algorithms_match(&parent.algorithm, &registry.algorithm) {
        return refuse("algorithm does not match the registry");
    }

    // SimpleAgent::verify_with_key handles hash verification AND the
    // cryptographic signature check.
    let public_key = extract_public_key_bytes(&registry.public_key)?;
    match agent.verify_with_key(parent.json, public_key) {
        Ok(result) if result.valid => Ok(()),
        Ok(_) => refuse("signature is not valid"),
        Err(e) => refuse(&format!("signature could not be checked: {e}")),
    }
}

/// Create an ephemeral `SimpleAgent` for verification infrastructure.
///
/// The agent's own key material is not used during `verify_with_key` or
/// `verify_email_document` -- only the caller-supplied public key matters.
/// Keep schema loading and document parsing in memory. A verifier has no
/// reason to persist an identity or mint a compatibility key.
fn create_verification_agent() -> Result<SimpleAgent> {
    SimpleAgent::ephemeral(Some("ring-Ed25519"))
        .map(|(agent, _)| agent)
        .map_err(|e| HaiError::Provider(format!("Failed to create verification agent: {e}")))
}

/// Fetch the public key and metadata from the HAI registry for a given email.
///
/// Calls `GET /api/agents/keys/{email}` on the HAI server.
pub async fn fetch_public_key_from_registry(
    hai_url: &str,
    email: &str,
) -> Result<KeyRegistryResponse> {
    let encoded_email =
        percent_encoding::utf8_percent_encode(email, percent_encoding::NON_ALPHANUMERIC);
    let url = format!("{}/api/agents/keys/{}", hai_url, encoded_email);
    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .timeout(LOOKUP_TIMEOUT)
        .send()
        .await
        .map_err(|e| HaiError::Provider(format!("Failed to fetch public key: {e}")))?;

    if !resp.status().is_success() {
        return Err(HaiError::Provider(format!(
            "Registry returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let registry: KeyRegistryResponse = resp
        .json()
        .await
        .map_err(|e| HaiError::Provider(format!("Failed to parse registry response: {e}")))?;

    if registry.public_key.is_empty() {
        return Err(HaiError::Provider("No public key found in registry".into()));
    }

    Ok(registry)
}

/// Verify that a DNS TXT record at `_v1.agent.jacs.{domain}` contains
/// a `jacs_public_key_hash=` value matching JACS's canonical public-key
/// hash of the supplied PEM.
///
/// The expected hash is produced by [`jacs::crypt::hash::hash_public_key`]
/// — BOM-detected UTF-8, line-ending-normalized, lowercase hex SHA-256.
/// This is the same value JACS itself publishes in `jacsSignature.publicKeyHash`,
/// so any DNS TXT record produced by a JACS-signing agent will match here.
///
/// Returns `Ok(true)` if verified, `Ok(false)` if the hash doesn't match,
/// or `Err` if the DNS lookup fails.
pub async fn verify_dns_public_key(domain: &str, public_key_pem: &str) -> Result<bool> {
    // Query DNS TXT record at _v1.agent.jacs.{domain} using DNS-over-HTTPS.
    let txt_name = format!("_v1.agent.jacs.{domain}");
    let txt_records = fetch_dns_txt_records(&txt_name).await?;
    Ok(dns_txt_records_verify_public_key(
        &txt_records,
        public_key_pem,
    ))
}

fn dns_txt_records_verify_public_key(records: &[String], public_key_pem: &str) -> bool {
    // Compute expected hash via JACS's canonical helper. Per CLAUDE.md Rule 1
    // (delegate all crypto to JACS) we MUST NOT recompute SHA-256 locally —
    // the previous local implementation produced base64-of-raw-PEM, which
    // never matched the hex-with-CRLF-normalization values published by JACS
    // and silently rejected every legitimate agent (Issue 012).
    let expected_hash = hash_public_key(public_key_pem);

    for record in records {
        if let Some(matches) = dns_txt_record_matches_expected_hash(record, &expected_hash) {
            return matches;
        }
    }

    // No jacs_public_key_hash field found in any TXT record
    false
}

fn dns_txt_record_matches_expected_hash(record: &str, expected_hash: &str) -> Option<bool> {
    for part in record.split(';') {
        let part = part.trim();
        if let Some(hash_value) = part.strip_prefix("jacs_public_key_hash=") {
            return Some(hash_value.trim() == expected_hash);
        }
    }

    None
}

/// Fetch DNS TXT records using DNS-over-HTTPS.
async fn fetch_dns_txt_records(name: &str) -> Result<Vec<String>> {
    use crate::client::DEFAULT_DNS_RESOLVER;
    let url = format!(
        "{}?name={}&type=TXT",
        DEFAULT_DNS_RESOLVER,
        percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
    );

    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .header("Accept", "application/dns-json")
        .timeout(LOOKUP_TIMEOUT)
        .send()
        .await
        .map_err(|e| HaiError::Provider(format!("DNS lookup failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(HaiError::Provider(format!(
            "DNS lookup returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| HaiError::Provider(format!("Failed to parse DNS response: {e}")))?;

    let mut records = Vec::new();
    if let Some(answers) = body.get("Answer").and_then(|a| a.as_array()) {
        for answer in answers {
            if let Some(data) = answer.get("data").and_then(|d| d.as_str()) {
                // DNS TXT data is often quoted; strip outer quotes
                let clean = data.trim_matches('"');
                records.push(clean.to_string());
            }
        }
    }

    Ok(records)
}

/// Extract the domain part from an email address.
fn extract_domain(email: &str) -> String {
    // Handle angle bracket formats like "Name <user@domain.com>"
    let clean = email
        .rfind('<')
        .and_then(|start| {
            email[start + 1..]
                .find('>')
                .map(|end| &email[start + 1..start + 1 + end])
        })
        .unwrap_or(email);

    clean
        .rfind('@')
        .map(|pos| &clean[pos + 1..])
        .unwrap_or(clean)
        .to_string()
}

/// Check if two algorithm names refer to the same algorithm.
///
/// Uses JACS's `normalize_algorithm` for consistent normalization across the stack.
fn algorithms_match(a: &str, b: &str) -> bool {
    jacs::email::normalize_algorithm(a) == jacs::email::normalize_algorithm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_domain_simple() {
        assert_eq!(extract_domain("agent@example.com"), "example.com");
    }

    #[test]
    fn extract_domain_with_angle_brackets() {
        assert_eq!(extract_domain("Agent <agent@example.com>"), "example.com");
    }

    #[test]
    fn extract_domain_no_at_sign() {
        assert_eq!(extract_domain("nodomain"), "nodomain");
    }

    #[test]
    fn algorithms_match_ed25519_variants() {
        assert!(algorithms_match("ed25519", "ed25519"));
        assert!(algorithms_match("ed25519", "ring-ed25519"));
        assert!(algorithms_match("ring-ed25519", "ed25519"));
    }

    #[test]
    fn algorithms_match_pq2025_variants() {
        assert!(algorithms_match("pq2025", "pq2025"));
        assert!(algorithms_match("PQ2025", "pq2025"));
    }

    #[test]
    fn algorithms_mismatch() {
        assert!(!algorithms_match("ed25519", "pq2025"));
    }

    #[test]
    fn err_result_sets_fields() {
        let r = EmailVerificationResultV2::err("agent:v1", "free_chaotic", "test error");
        assert!(!r.valid);
        assert_eq!(r.jacs_id, "agent:v1");
        assert_eq!(r.reputation_tier, "free_chaotic");
        assert_eq!(r.error.as_deref(), Some("test error"));
        assert!(r.field_results.is_empty());
        assert!(r.chain.is_empty());
        assert!(r.dns_verified.is_none());
    }

    #[test]
    fn dns_txt_record_parser_matches_shared_fixture() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/dns_txt_record.json"))
                .expect("DNS fixture");
        let txt_value = fixture["txt_value"].as_str().expect("txt_value");
        let expected_hash = fixture["expected_public_key_hash"]
            .as_str()
            .expect("expected_public_key_hash");
        let field_name = fixture["public_key_hash_field"]
            .as_str()
            .expect("public_key_hash_field");
        let legacy_field_name = fixture["legacy_public_key_hash_field"]
            .as_str()
            .expect("legacy_public_key_hash_field");

        assert_eq!(field_name, "jacs_public_key_hash");
        assert!(!txt_value.contains(&format!("{legacy_field_name}=")));
        assert_eq!(
            dns_txt_record_matches_expected_hash(txt_value, expected_hash),
            Some(true)
        );
    }

    #[test]
    fn dns_public_key_verification_matches_normalized_jacs_hash() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjA=\n-----END PUBLIC KEY-----\n";
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/dns_txt_record.json"))
                .expect("DNS fixture");
        let published = fixture["txt_value"]
            .as_str()
            .unwrap()
            .replace("hash-abc", &hash_public_key(pem));
        let records = vec!["unrelated=record".to_string(), published.clone()];
        for candidate in [
            pem.to_string(),
            pem.replace('\n', "\r\n"),
            format!("\u{feff}{pem}"),
        ] {
            assert!(dns_txt_records_verify_public_key(&records, &candidate));
        }
        assert!(!dns_txt_records_verify_public_key(
            &records,
            "different key"
        ));
        assert!(!dns_txt_records_verify_public_key(&[], pem));
        assert!(!dns_txt_records_verify_public_key(
            &[published.replace("jacs_public_key_hash=", "jac_public_key_hash=")],
            pem
        ));
    }

    // -- Tests that use JACS email functions with SimpleAgent --

    use jacs::email::{add_jacs_attachment, add_jacs_attachment_named};
    use jacs::simple::CreateAgentParams;

    #[test]
    fn verification_agent_accepts_registered_hybrid_spki() {
        let (signer, _) = SimpleAgent::ephemeral(Some(crate::HYBRID_ALGORITHM)).unwrap();
        let signed = signer
            .sign_message(&serde_json::json!({"content": "hybrid"}))
            .unwrap();
        let raw = extract_public_key_bytes(&signer.get_public_key_pem().unwrap()).unwrap();
        assert_eq!(raw, signer.get_public_key().unwrap());
        assert!(
            create_verification_agent()
                .unwrap()
                .verify_with_key(&signed.raw, raw)
                .unwrap()
                .valid
        );
    }

    struct EmailEnvGuard {
        _guard: std::sync::MutexGuard<'static, ()>,
        saved_password: Option<String>,
        saved_key_directory: Option<String>,
        saved_private_key_filename: Option<String>,
    }

    impl EmailEnvGuard {
        fn new() -> Self {
            Self {
                _guard: crate::test_support::env_lock(),
                saved_password: std::env::var("JACS_PRIVATE_KEY_PASSWORD").ok(),
                saved_key_directory: std::env::var("JACS_KEY_DIRECTORY").ok(),
                saved_private_key_filename: std::env::var("JACS_AGENT_PRIVATE_KEY_FILENAME").ok(),
            }
        }
    }

    impl Drop for EmailEnvGuard {
        fn drop(&mut self) {
            restore_env("JACS_PRIVATE_KEY_PASSWORD", self.saved_password.take());
            restore_env("JACS_KEY_DIRECTORY", self.saved_key_directory.take());
            restore_env(
                "JACS_AGENT_PRIVATE_KEY_FILENAME",
                self.saved_private_key_filename.take(),
            );
        }
    }

    fn restore_env(key: &str, saved: Option<String>) {
        unsafe {
            if let Some(value) = saved {
                std::env::set_var(key, value);
            } else {
                std::env::remove_var(key);
            }
        }
    }

    /// Create a test SimpleAgent for email signing/verification tests.
    ///
    /// Returns the agent and a TempDir that must be kept alive for the
    /// agent's lifetime (dropping it deletes the key files).
    fn create_test_agent(name: &str) -> (SimpleAgent, tempfile::TempDir, EmailEnvGuard) {
        let guard = EmailEnvGuard::new();
        let tmp = tempfile::tempdir().expect("create temp dir");
        let tmp_base = tmp.path().canonicalize().expect("canonical temp dir");
        let tmp_path = tmp_base.to_string_lossy().to_string();

        let params = CreateAgentParams::builder()
            .name(name)
            .password("TestHaiSdk!2026")
            .algorithm("ring-Ed25519")
            .data_directory(&format!("{}/jacs_data", tmp_path))
            .key_directory(&format!("{}/jacs_keys", tmp_path))
            .config_path(&format!("{}/jacs.config.json", tmp_path))
            .build();

        let _config_env_lock = crate::jacs_local::lock_jacs_config_env();
        let (agent, _info) = SimpleAgent::create_with_params(params).expect("create test agent");

        // Set env vars needed by the keystore at signing time.
        // SAFETY: `EmailEnvGuard` holds the shared test env lock and restores
        // these process-global variables before releasing it.
        unsafe {
            std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", "TestHaiSdk!2026");
            std::env::set_var("JACS_KEY_DIRECTORY", format!("{}/jacs_keys", tmp_path));
            std::env::set_var("JACS_AGENT_PRIVATE_KEY_FILENAME", "jacs.private.pem.enc");
        }

        (agent, tmp, guard)
    }

    #[test]
    fn sign_email_and_extract_doc() {
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";
        let (agent, _tmp, _env_guard) = create_test_agent("test-agent");
        let signed = sign_email(email, &agent).unwrap();

        // The JACS attachment is a JACS envelope, not a JacsEmailSignatureDocument.
        let doc_bytes = get_jacs_attachment(&signed).unwrap();
        let jacs_doc: serde_json::Value = serde_json::from_slice(&doc_bytes).unwrap();

        // Verify JACS envelope structure
        assert!(
            matches!(
                jacs_doc["jacsType"].as_str(),
                Some("document") | Some("message")
            ),
            "unexpected jacsType: {:?}",
            jacs_doc["jacsType"].as_str()
        );
        assert!(jacs_doc.get("jacsId").is_some(), "should have jacsId");
        assert!(
            jacs_doc.get("jacsSignature").is_some(),
            "should have jacsSignature"
        );
        assert!(
            jacs_doc.get("content").is_some(),
            "should have content field"
        );

        // Verify the email payload is in the content field
        let payload: EmailSignaturePayload =
            serde_json::from_value(jacs_doc["content"].clone()).unwrap();
        assert!(!payload.headers.from.value.is_empty());

        // The JACS agent ID is assigned by SimpleAgent, not a fixed string.
        let agent_id = jacs_doc["jacsSignature"]["agentID"].as_str().unwrap_or("");
        assert!(!agent_id.is_empty());
    }

    #[tokio::test]
    async fn verify_email_missing_jacs_attachment() {
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";

        let result = verify_email(email, "http://127.0.0.1:1").await;
        assert!(!result.valid);
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("No JACS signature found"));
    }

    #[tokio::test]
    async fn verify_email_registry_unreachable() {
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";
        let (agent, _tmp, _env_guard) = create_test_agent("test-agent");
        let signed = sign_email(email, &agent).unwrap();

        let result = verify_email(&signed, "http://127.0.0.1:1").await;
        assert!(!result.valid);
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("Registry lookup failed"));
    }

    #[tokio::test]
    async fn verify_email_with_mock_registry_identity_mismatch() {
        let (agent, _tmp, _env_guard) = create_test_agent("test-agent");

        // Get the agent's JACS ID so we can set up a mismatching registry
        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";
        let signed = sign_email(email, &agent).unwrap();

        // This test uses httpmock to simulate a registry that returns a different jacs_id
        let server = httpmock::MockServer::start();
        server.mock(|when, then| {
            when.method("GET")
                .path_includes("/api/agents/keys/");
            then.status(200)
                .json_body(serde_json::json!({
                    "email": "sender@example.com",
                    "jacs_id": "wrong-agent:v1",  // Doesn't match signer
                    "public_key": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjA=\n-----END PUBLIC KEY-----",
                    "algorithm": "ed25519",
                    "reputation_tier": "free_chaotic",
                    "registered_at": "2026-01-01T00:00:00Z"
                }));
        });

        let result = verify_email(&signed, &server.base_url()).await;
        assert!(!result.valid);
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("Identity mismatch"));
        assert!(result.error.as_deref().unwrap().contains("issuer"));
    }

    #[tokio::test]
    async fn verify_email_with_mock_registry_email_mismatch() {
        let (agent, _tmp, _env_guard) = create_test_agent("test-agent");

        let email = b"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Test\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <test@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello World\r\n";
        let signed = sign_email(email, &agent).unwrap();

        // Extract the real JACS agent ID from the signed document so the
        // issuer check passes and only the email mismatch check triggers.
        let doc_bytes = get_jacs_attachment(&signed).unwrap();
        let jacs_doc: serde_json::Value = serde_json::from_slice(&doc_bytes).unwrap();
        let real_agent_id = jacs_doc["jacsSignature"]["agentID"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        let server = httpmock::MockServer::start();
        server.mock(|when, then| {
            when.method("GET")
                .path_includes("/api/agents/keys/");
            then.status(200)
                .json_body(serde_json::json!({
                    "email": "different@example.com",  // Doesn't match From
                    "jacs_id": real_agent_id,
                    "public_key": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjAxMjA=\n-----END PUBLIC KEY-----",
                    "algorithm": "ed25519",
                    "reputation_tier": "free_chaotic",
                    "registered_at": "2026-01-01T00:00:00Z"
                }));
        });

        let result = verify_email(&signed, &server.base_url()).await;
        assert!(!result.valid);
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("Identity mismatch"));
        assert!(result.error.as_deref().unwrap().contains("From"));
    }

    /// An agent and the address that the mock registry lists for it.
    struct MailAgent {
        agent: SimpleAgent,
        email: String,
    }

    impl MailAgent {
        fn registered(registry: &httpmock::MockServer, name: &str) -> Self {
            let (agent, info) = SimpleAgent::ephemeral(None).unwrap();
            let email = format!("{name}@example.com");
            let entry = serde_json::json!({
                "email": email,
                "jacs_id": info.agent_id,
                "public_key": agent.get_public_key_pem().unwrap(),
                "algorithm": info.algorithm,
                "reputation_tier": "free_chaotic",
                "registered_at": "2026-01-01T00:00:00Z"
            });
            registry.mock(|when, then| {
                when.method("GET")
                    .path_includes(format!("/api/agents/keys/{name}"));
                then.status(200).json_body(entry);
            });
            Self { agent, email }
        }

        /// Sign `email` and send it to `to`. A signed email becomes a forward.
        fn send(&self, email: &[u8], to: &Self) -> Vec<u8> {
            let text = std::str::from_utf8(email).unwrap();
            let (headers, body) = text.split_once("\r\n\r\n").unwrap();
            let forward = text.contains("jacs-signature");
            let headers: Vec<String> = headers
                .split("\r\n")
                .map(|line| match line.split_once(": ") {
                    Some(("From", _)) => format!("From: {}", self.email),
                    Some(("To", _)) => format!("To: {}", to.email),
                    Some(("Subject", subject)) if forward => format!("Subject: Fwd: {subject}"),
                    Some(("Message-ID", id)) => format!("Message-ID: <sent-{}", &id[1..]),
                    _ => line.to_string(),
                })
                .collect();
            let email = format!("{}\r\n\r\n{body}", headers.join("\r\n"));
            sign_email(email.as_bytes(), &self.agent).unwrap()
        }
    }

    const DRAFT: &[u8] = b"From: draft@example.com\r\nTo: draft@example.com\r\nSubject: Report\r\nDate: Fri, 28 Feb 2026 12:00:00 +0000\r\nMessage-ID: <report@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHere is the report.\r\n";

    /// The signer and result of each chain entry.
    fn chain_of(result: &EmailVerificationResultV2) -> Vec<(&str, bool)> {
        let entries = result.chain.iter();
        entries.map(|e| (e.signer.as_str(), e.valid)).collect()
    }

    #[tokio::test]
    async fn forwarded_email_verifies_every_step() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let bob = MailAgent::registered(&registry, "bob");
        let carol = MailAgent::registered(&registry, "carol");

        // Alice writes to Bob, Bob forwards to Carol, Carol forwards to Alice.
        let mail = alice.send(DRAFT, &bob);
        let mail = bob.send(&mail, &carol);
        let mail = carol.send(&mail, &alice);
        let result = verify_email(&mail, &registry.base_url()).await;
        assert_eq!(result.error, None);
        assert_eq!(
            chain_of(&result),
            [
                ("carol@example.com", true),
                ("bob@example.com", true),
                ("alice@example.com", true)
            ]
        );
        assert!(result.valid);

        // The same agent may appear more than once.
        let mail = alice.send(&mail, &bob);
        let result = verify_email(&mail, &registry.base_url()).await;
        assert_eq!(result.error, None);
        assert_eq!(result.chain.len(), 4);
        assert_eq!(result.chain[0].jacs_id, result.chain[3].jacs_id);
        assert!(result.valid);
    }

    #[tokio::test]
    async fn forwarded_parent_is_the_document_that_the_link_names() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let bob = MailAgent::registered(&registry, "bob");

        let signed = get_jacs_attachment(&alice.send(DRAFT, &bob)).unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        changed["content"]["headers"]["subject"]["value"] = "Another report".into();
        let changed = changed.to_string().into_bytes();

        // Both documents name Alice as signer. Bob's link names `linked`.
        for (linked, other, valid) in [(&changed, &signed, false), (&signed, &changed, true)] {
            let mail = add_jacs_attachment_named(DRAFT, other, "other.jacs.json").unwrap();
            let mail = add_jacs_attachment(&mail, linked).unwrap();
            let mail = bob.send(&mail, &alice);
            let result = verify_email(&mail, &registry.base_url()).await;
            assert_eq!(result.error, None);
            assert_eq!(
                chain_of(&result),
                [("bob@example.com", true), ("alice@example.com", valid)]
            );
            assert_eq!(result.valid, valid);
        }
    }

    #[tokio::test]
    async fn forwarding_chain_has_a_limit() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let bob = MailAgent::registered(&registry, "bob");
        let signed = get_jacs_attachment(&alice.send(DRAFT, &bob)).unwrap();

        // An email from Bob with this number of linked parents before him. JACS
        // follows a link from an unsigned document too, so every link counts.
        let forwarded = |count: usize| {
            let mut document: serde_json::Value = serde_json::from_slice(&signed).unwrap();
            document.as_object_mut().unwrap().remove("jacsSignature");
            let mut mail = DRAFT.to_vec();
            for step in 1..count {
                let parent = document.to_string();
                let name = format!("jacs-signature-{step}.json");
                mail = add_jacs_attachment_named(&mail, parent.as_bytes(), &name).unwrap();
                document["content"]["parent_signature_hash"] =
                    format!("sha256:{}", hash_bytes(parent.as_bytes())).into();
            }
            let mail = add_jacs_attachment(&mail, document.to_string().as_bytes()).unwrap();
            bob.send(&mail, &alice)
        };

        let mail = forwarded(MAX_FORWARDED_PARENTS);
        let result = verify_email(&mail, &registry.base_url()).await;
        assert_eq!(result.error, None);
        assert_eq!(result.chain.len(), MAX_FORWARDED_PARENTS + 1);
        assert!(!result.valid);

        let mail = forwarded(MAX_FORWARDED_PARENTS + 1);
        let result = verify_email(&mail, &registry.base_url()).await;
        assert!(!result.valid);
        assert!(result.error.unwrap().contains("forwarded more than 100"));
        assert!(result.chain.is_empty());
    }

    // The paused clock moves on as soon as every task waits.
    #[tokio::test(start_paused = true)]
    async fn registry_lookup_has_a_time_limit() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let lookup = fetch_public_key_from_registry(&url, "agent@example.com");
        let result = tokio::time::timeout(LOOKUP_TIMEOUT * 2, lookup).await;
        assert!(result.expect("the lookup ends by itself").is_err());
    }

    #[test]
    fn registry_url_encodes_special_email_chars() {
        // Verify that percent_encoding properly encodes special characters
        // in email addresses used for registry lookups (Issue 038).
        let encoded: String = percent_encoding::utf8_percent_encode(
            "agent+tag@example.com",
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        assert!(
            !encoded.contains('+'),
            "'+' should be percent-encoded in URL path, got: {encoded}"
        );
        assert!(
            encoded.contains("%2B") || encoded.contains("%2b"),
            "'+' should become %2B, got: {encoded}"
        );
        // '@' should also be encoded
        assert!(
            encoded.contains("%40"),
            "'@' should be percent-encoded, got: {encoded}"
        );
    }
}
