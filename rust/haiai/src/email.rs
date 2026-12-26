//! HAI email verification wrapper.
//!
//! This module adds HAI-specific trust chain verification on top of JACS's
//! neutral email signing functions. It handles registry lookup, DNS
//! verification, and identity binding -- without duplicating any MIME parsing
//! or cryptography (those live in JACS).

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

pub(crate) use crate::key_format::extract_public_key_bytes;

use crate::dns::{cause_of, DnsResolver, LOOKUP_TIMEOUT};
use crate::error::{HaiError, Result};
use crate::types::KeyRegistryResponse;
use crate::types::{ChainEntry, EmailVerificationResultV2, FieldResult, FieldStatus};

use jacs::simple::SimpleAgent;
use jacs::strict_json::parse_strict_json_slice;
use tokio::time::{timeout_at, Instant};

// Re-export JACS email types for consumer convenience.
pub use jacs::email::{
    sign_email, AttachmentEntry, BodyPartEntry, ContentVerificationResult, EmailSignatureHeaders,
    EmailSignaturePayload, JacsEmailMetadata, JacsEmailSignature, JacsEmailSignatureDocument,
    ParsedAttachment, ParsedBodyPart, ParsedEmailParts, SignedHeaderEntry,
};

use jacs::crypt::hash::{hash_bytes, hash_public_key};
use jacs::dns::bootstrap::{record_matches_public_key, select_agent_txt_records};
use jacs::email::{get_jacs_attachment, verify_email_content, verify_email_document};
use jacs::error::JacsError;

/// Time limit for all parents of one forwarded email together. They are looked
/// up one after another, so [`LOOKUP_TIMEOUT`] alone would let one email with
/// many parents hold the check for most of an hour.
const PARENTS_TIMEOUT: Duration = Duration::from_secs(120);

/// Most parents that one forwarded email may have. Mail servers refuse a
/// message as a loop after about 100 hops (RFC 5321, section 6.3), so genuine
/// mail stays below this.
const MAX_FORWARDED_PARENTS: usize = 100;

/// Most bytes of a registry answer. The largest key takes about 4 KiB.
const MAX_REGISTRY_ANSWER_BYTES: usize = 256 * 1024;

const MAX_REGISTRY_REDIRECTS: usize = 5;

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
/// If the result is not `valid`, its `error` says why.
///
/// # Arguments
/// * `raw_email` - Raw RFC 5322 email bytes (with JACS attachment)
/// * `hai_url` - HAI server URL for registry lookup (e.g., "https://hai.ai")
///
/// The DNS check asks the resolver that
/// [`DNS_RESOLVER_ENV`](crate::dns::DNS_RESOLVER_ENV) names, or else
/// [`DEFAULT_DNS_RESOLVER`](crate::DEFAULT_DNS_RESOLVER).
pub async fn verify_email(raw_email: &[u8], hai_url: &str) -> EmailVerificationResultV2 {
    match DnsResolver::from_env() {
        Ok(resolver) => {
            let resolver = resolver.unwrap_or_else(DnsResolver::public_https);
            verify_email_with_resolver(raw_email, hai_url, &resolver).await
        }
        Err(error) => EmailVerificationResultV2::err("", "", &error.to_string()),
    }
}

/// [`verify_email`], with the DNS check done by this resolver.
pub async fn verify_email_with_resolver(
    raw_email: &[u8],
    hai_url: &str,
    dns_resolver: &DnsResolver,
) -> EmailVerificationResultV2 {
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
    let jacs_value = match parse_strict_json_slice(&jacs_bytes) {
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
    let from_bare = bare_address(&from_email);
    if from_bare.is_empty() {
        return EmailVerificationResultV2::err(
            &jacs_id,
            "",
            "Invalid email From address: address is missing or malformed",
        );
    }
    let sig_algorithm = jacs_value
        .get("jacsSignature")
        .and_then(|sig| sig.get("signingAlgorithm"))
        .and_then(|a| a.as_str())
        .unwrap_or("")
        .to_string();

    // Step 3: Fetch public key from HAI registry
    let registry_client = match Registry::new(hai_url) {
        Ok(client) => client,
        Err(e) => return EmailVerificationResultV2::err(&jacs_id, "", &e.to_string()),
    };
    let registry = match registry_client.key_of(from_bare).await {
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

    // 4b: payload.headers.from.value bare address must match registry email (case-insensitive)
    let registry_bare = bare_address(&registry.email);
    if registry_bare.is_empty() || !from_bare.eq_ignore_ascii_case(registry_bare) {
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

    let mut parents = linked_parents(&trusted_doc.payload, &parts);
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
        let agent_id = &registry.jacs_id;
        match check_agent_dns(dns_resolver, &domain, agent_id, &registry.public_key).await {
            Ok(check) => {
                if !check.is_verified() {
                    return EmailVerificationResultV2::err(
                        &jacs_id,
                        reputation_tier,
                        &format!("DNS public key hash does not match registry key: {check}"),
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
    // A parent without an entry could not count, so do not look it up.
    parents.truncate(chain.len().saturating_sub(1));
    let checks = verify_parents(&parents, &registry_client, &agent).await;
    let mut unverified = Vec::new();
    for ((entry, parent), check) in chain.iter_mut().skip(1).zip(&parents).zip(checks) {
        match check {
            Ok(()) => {
                // Report the signer of the document that was checked.
                entry.signer = parent.payload.headers.from.value.clone();
                entry.jacs_id = parent.jacs_id.clone();
                entry.valid = true;
            }
            Err(error) => {
                let reason = match error {
                    HaiError::Provider(reason) => reason,
                    error => error.to_string(),
                };
                tracing::warn!(
                    signer = ?entry.signer,
                    jacs_id = ?entry.jacs_id,
                    %reason,
                    "Parent signature of a forwarded email was not verified"
                );
                unverified.push(format!("{:?}: {reason}", entry.signer));
            }
        }
    }

    // The first sender forwarded nothing. If the last entry did, its signed link
    // names a document that is missing or cannot be read, and that parent has no
    // entry of its own.
    let chain_complete = chain.last().is_some_and(|entry| !entry.forwarded);
    if !chain_complete {
        tracing::warn!(
            parents = parents.len(),
            "The signature document of a forwarded email's parent is missing or unreadable"
        );
    }

    // Recompute overall validity: fields must pass AND all chain entries valid
    let mut reasons = Vec::new();
    let failed = field_results.iter();
    let failed: Vec<_> = failed
        .filter(|result| result.status == FieldStatus::Fail)
        .map(|result| result.field.escape_debug().to_string())
        .collect();
    if !failed.is_empty() {
        reasons.push(format!(
            "These parts of the email are not what the sender signed: {}",
            failed.join(", ")
        ));
    }
    if let [first, others @ ..] = unverified.as_slice() {
        let others = match others.len() {
            0 => String::new(),
            count => format!(" ({count} more senders were not verified)"),
        };
        reasons.push(format!(
            "The email was forwarded, and the signature of an earlier sender was not verified: \
             {first}{others}"
        ));
    }
    if !chain_complete {
        reasons.push(
            "The email was forwarded, and the signature document of an earlier sender is missing \
             or cannot be read"
                .into(),
        );
    }
    let valid = reasons.is_empty() && chain.iter().all(|entry| entry.valid);
    if !valid && reasons.is_empty() {
        reasons.push("The signature of a sender was not verified".into());
    }

    EmailVerificationResultV2 {
        valid,
        jacs_id,
        algorithm: sig_algorithm,
        reputation_tier: reputation_tier.clone(),
        dns_verified,
        field_results,
        chain,
        error: (!valid).then(|| reasons.join(". ")),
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
        let document = parse_strict_json_slice(&attachment.content).ok()?;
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

/// Verify the parents one after another. Those that are left when
/// [`PARENTS_TIMEOUT`] ends are not verified.
async fn verify_parents(
    parents: &[LinkedParent<'_>],
    registry: &Registry<'_>,
    agent: &SimpleAgent,
) -> Vec<Result<()>> {
    let deadline = Instant::now() + PARENTS_TIMEOUT;
    let mut checks = Vec::with_capacity(parents.len());
    for parent in parents {
        let check = if Instant::now() < deadline {
            timeout_at(deadline, verify_parent(parent, registry, agent))
                .await
                .ok()
        } else {
            None
        };
        checks.push(check.unwrap_or_else(|| {
            Err(HaiError::Provider(format!(
                "not checked: the time limit of {} seconds for all parents of an email ended",
                PARENTS_TIMEOUT.as_secs()
            )))
        }));
    }
    checks
}

/// Verify a parent's signature document with the key that the registry lists
/// for the parent's email address.
async fn verify_parent(
    parent: &LinkedParent<'_>,
    registry: &Registry<'_>,
    agent: &SimpleAgent,
) -> Result<()> {
    let refuse = |reason: &str| Err(HaiError::Provider(reason.to_string()));

    let from = &parent.payload.headers.from.value;
    let from_bare = bare_address(from);
    if from_bare.is_empty() {
        return refuse("address is missing or malformed");
    }
    let registry = registry.key_of(from_bare).await?;
    if parent.jacs_id != registry.jacs_id {
        return refuse("signer does not match the registry");
    }
    // The key must belong to the address that the forwarded email shows.
    let registry_bare = bare_address(&registry.email);
    if registry_bare.is_empty() || !from_bare.eq_ignore_ascii_case(registry_bare) {
        return refuse("address does not match the registry");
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
    Registry::new(hai_url)?.key_of(email).await
}

/// The key registry of one HAI server.
struct Registry<'a> {
    client: reqwest::Client,
    hai_url: &'a str,
}

impl<'a> Registry<'a> {
    fn new(hai_url: &'a str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let same_registry = attempt
                    .previous()
                    .last()
                    .is_some_and(|from| is_same_registry(from, attempt.url()));
                if attempt.previous().len() > MAX_REGISTRY_REDIRECTS {
                    attempt.error("too many redirects")
                } else if same_registry {
                    attempt.follow()
                } else {
                    let target = attempt.url().origin().ascii_serialization();
                    attempt.error(format!(
                        "the registry redirects to {target}. If you trust that server, use it as \
                         the HAI URL"
                    ))
                }
            }))
            .timeout(LOOKUP_TIMEOUT)
            .build()?;
        Ok(Self { client, hai_url })
    }

    async fn key_of(&self, email: &str) -> Result<KeyRegistryResponse> {
        let encoded_email =
            percent_encoding::utf8_percent_encode(email, percent_encoding::NON_ALPHANUMERIC);
        let url = format!("{}/api/agents/keys/{encoded_email}", self.hai_url);
        let failed = |error: reqwest::Error| {
            HaiError::Provider(format!("Failed to fetch public key: {}", cause_of(&error)))
        };
        let mut response = self.client.get(&url).send().await.map_err(failed)?;
        if !response.status().is_success() {
            return Err(HaiError::Provider(format!(
                "Registry returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_REGISTRY_ANSWER_BYTES {
                return Err(HaiError::Provider("Registry response is too large".into()));
            }
        }
        let registry: KeyRegistryResponse = serde_json::from_slice(&body)
            .map_err(|e| HaiError::Provider(format!("Failed to parse registry response: {e}")))?;

        if registry.public_key.is_empty() {
            return Err(HaiError::Provider("No public key found in registry".into()));
        }

        Ok(registry)
    }
}

/// Whether a redirect stays with the registry that the user named. It may lead
/// from http to https and between `example.com` and `www.example.com`, as on
/// hai.ai, but never away from https.
fn is_same_registry(from: &url::Url, to: &url::Url) -> bool {
    if !to.username().is_empty() || to.password().is_some() {
        return false;
    }
    if from.origin() == to.origin() {
        return true;
    }
    let site = |url: &url::Url| {
        let host = url.host_str().unwrap_or_default();
        host.strip_prefix("www.").unwrap_or(host).to_string()
    };
    // `port` is `None` for the standard port of the scheme.
    to.scheme() == "https" && (from.port(), to.port()) == (None, None) && site(from) == site(to)
}

/// What the DNS records of a domain say about one agent and its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRecordCheck {
    /// The JACS record for this agent names this key.
    Verified,
    /// A record in the older haiai form names this key.
    VerifiedOlderForm,
    /// There is no record for this agent. Records of other agents may exist.
    NoRecord,
    /// The records for this agent name other keys.
    OtherKey,
    /// A JACS record for this agent is broken, or two contradict each other.
    Refused(String),
}

impl DnsRecordCheck {
    /// Whether DNS names this key for this agent.
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified | Self::VerifiedOlderForm)
    }
}

impl fmt::Display for DnsRecordCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified => f.write_str("the DNS record for this agent names this key"),
            Self::VerifiedOlderForm => {
                f.write_str("a DNS record in the older haiai form names this key")
            }
            Self::NoRecord => f.write_str("there is no DNS record for this agent"),
            Self::OtherKey => f.write_str("the DNS record for this agent names another key"),
            Self::Refused(reason) => write!(f, "the DNS record for this agent is broken: {reason}"),
        }
    }
}

/// Check that DNS names this public key for this agent.
///
/// The record is the TXT value that JACS tells an owner to publish at
/// `_v1.agent.jacs.{domain}`:
/// `v=jacs; jacs_agent_id=...; alg=SHA-256; enc=...; jac_public_key_hash=...`,
/// with a digest of the raw key bytes. JACS reads it. Records of other agents
/// and unrelated TXT values are ignored. If a JACS record for this agent is
/// broken, or two contradict each other, none is accepted.
///
/// If there is no JACS record for this agent, one in the older haiai form also
/// counts; see [`verify_dns_public_key`].
///
/// `resolver` answers the lookup. Without one it is the resolver that
/// [`DNS_RESOLVER_ENV`](crate::dns::DNS_RESOLVER_ENV) names, or else the one of
/// this machine, which also knows the private names of its network.
///
/// Returns `Err` if the PEM is not one public key, the domain is not a DNS name
/// or the DNS lookup fails. In the first two cases nothing is looked up.
pub async fn verify_agent_dns_record(
    domain: &str,
    agent_id: &str,
    public_key_pem: &str,
    resolver: Option<&DnsResolver>,
) -> Result<DnsRecordCheck> {
    let resolver = match resolver {
        Some(resolver) => resolver.clone(),
        None => DnsResolver::from_env()?.unwrap_or(DnsResolver::system()),
    };
    check_agent_dns(&resolver, domain, agent_id, public_key_pem).await
}

async fn check_agent_dns(
    resolver: &DnsResolver,
    domain: &str,
    agent_id: &str,
    public_key_pem: &str,
) -> Result<DnsRecordCheck> {
    extract_public_key_bytes(public_key_pem)?;
    let answer = resolver.agent_records(domain).await?;
    check_agent_records(&answer.records, domain, agent_id, public_key_pem)
}

/// What these TXT records say about an agent and its key.
pub(crate) fn check_agent_records(
    records: &[String],
    domain: &str,
    agent_id: &str,
    public_key_pem: &str,
) -> Result<DnsRecordCheck> {
    let public_key = extract_public_key_bytes(public_key_pem)?;
    match select_agent_txt_records(records, domain, agent_id) {
        Ok(selected) => {
            let mut selected = selected.iter();
            let verified = selected.any(|record| record_matches_public_key(record, &public_key));
            // What the owner published in the JACS form is newer than any record
            // in the older one, so an older record cannot overrule it.
            return Ok(match verified {
                true => DnsRecordCheck::Verified,
                false => DnsRecordCheck::OtherKey,
            });
        }
        Err(JacsError::DnsRecordMissing { .. }) => {}
        Err(JacsError::DnsRecordInvalid { reason, .. }) => {
            return Ok(DnsRecordCheck::Refused(reason))
        }
        Err(e) => return Ok(DnsRecordCheck::Refused(e.to_string())),
    };

    // An older record that names another agent says nothing about this one.
    let older = records.iter().filter(|record| {
        txt_field(record, "jacs_agent_id").is_none_or(|named_agent| named_agent == agent_id)
    });
    if dns_txt_records_verify_public_key(older, public_key_pem) {
        return Ok(DnsRecordCheck::VerifiedOlderForm);
    }
    Ok(DnsRecordCheck::NoRecord)
}

/// Verify the older haiai form of the DNS record: a TXT value at
/// `_v1.agent.jacs.{domain}` with a `jacs_public_key_hash=` field.
///
/// The expected hash is [`jacs::crypt::hash::hash_public_key`] over the PEM
/// text -- BOM-detected UTF-8, line-ending-normalized, lowercase hex SHA-256.
/// Older haiai releases told owners to publish it. The record that JACS writes
/// holds another digest, over the raw key bytes, so it never matches here; use
/// [`verify_agent_dns_record`], which accepts both.
///
/// The lookup goes to the resolver that
/// [`DNS_RESOLVER_ENV`](crate::dns::DNS_RESOLVER_ENV) names, or else to
/// [`DEFAULT_DNS_RESOLVER`](crate::DEFAULT_DNS_RESOLVER).
///
/// Returns `Ok(true)` if verified, `Ok(false)` if the hash doesn't match,
/// or `Err` if the PEM is not one public key, the domain is not a DNS name or
/// the DNS lookup fails.
pub async fn verify_dns_public_key(domain: &str, public_key_pem: &str) -> Result<bool> {
    let resolver = DnsResolver::from_env()?.unwrap_or_else(DnsResolver::public_https);
    extract_public_key_bytes(public_key_pem)?;
    let answer = resolver.agent_records(domain).await?;
    Ok(dns_txt_records_verify_public_key(
        &answer.records,
        public_key_pem,
    ))
}

fn dns_txt_records_verify_public_key<'a>(
    records: impl IntoIterator<Item = &'a String>,
    public_key_pem: &str,
) -> bool {
    // Compute expected hash via JACS's canonical helper. Per CLAUDE.md Rule 1
    // (delegate all crypto to JACS) we MUST NOT recompute SHA-256 locally.
    let expected_hash = hash_public_key(public_key_pem);

    // Another record at the same name must not hide a good one.
    records
        .into_iter()
        .any(|record| dns_txt_record_matches_expected_hash(record, &expected_hash))
}

fn dns_txt_record_matches_expected_hash(record: &str, expected_hash: &str) -> bool {
    txt_field(record, "jacs_public_key_hash") == Some(expected_hash)
}

/// The value of a field such as `jacs_agent_id` in a record of the older form.
/// JACS allows spaces around `=` too.
pub(crate) fn txt_field<'a>(record: &'a str, field: &str) -> Option<&'a str> {
    let mut parts = record.split(';').filter_map(|part| part.split_once('='));
    parts.find_map(|(name, value)| (name.trim() == field).then_some(value.trim()))
}

/// The address in a From header such as `Name <user@domain.com>`.
/// Rejects malformed or ambiguous multi-angle-bracket headers by returning `""`.
fn bare_address(from: &str) -> &str {
    let trimmed = from.trim();
    let open_count = trimmed.matches('<').count();
    let close_count = trimmed.matches('>').count();
    if open_count == 0 && close_count == 0 {
        return trimmed;
    }
    if open_count != 1 || close_count != 1 {
        return "";
    }
    let Some(start) = trimmed.find('<') else {
        return "";
    };
    let Some(end) = trimmed.find('>') else {
        return "";
    };
    if end <= start + 1 {
        return "";
    }
    trimmed[start + 1..end].trim()
}

/// Extract the domain part from an email address.
fn extract_domain(email: &str) -> String {
    let clean = bare_address(email);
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
    use crate::dns::join_txt_pieces;
    use jacs::dns::bootstrap::record_owner;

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

    // -- DNS record --

    /// The record that JACS and haiai agreed on. JACS tests the same file.
    fn dns_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../fixtures/dns_record_vectors.json")).unwrap()
    }

    fn text<'a>(entry: &'a serde_json::Value, field: &str) -> &'a str {
        entry[field].as_str().unwrap_or_else(|| panic!("{field}"))
    }

    /// A resolver that gives this answer for the record name of `domain`.
    fn resolver(domain: &str, answer: serde_json::Value) -> httpmock::MockServer {
        let server = httpmock::MockServer::start();
        server.mock(|when, then| {
            when.method("GET")
                .path("/resolve")
                .query_param("name", format!("_v1.agent.jacs.{domain}."))
                .query_param("type", "TXT");
            then.status(200).json_body(answer);
        });
        server
    }

    fn resolver_at(server: &httpmock::MockServer) -> DnsResolver {
        server.url("/resolve").parse().unwrap()
    }

    fn answer(values: &[&str]) -> serde_json::Value {
        let records = values
            .iter()
            .map(|v| serde_json::json!({"type": 16, "data": v}));
        serde_json::json!({"Status": 0, "Answer": records.collect::<Vec<_>>()})
    }

    /// What the reader says about `agent_id` and the key of the vector agent
    /// with this algorithm when the domain publishes `values`.
    async fn check_dns(values: &[&str], agent_id: &str, key_from: &str) -> DnsRecordCheck {
        let vectors = dns_vectors();
        let agents = vectors["valid"].as_array().unwrap();
        let agent = agents.iter().find(|a| a["algorithm"] == key_from).unwrap();
        check_dns_for_pem(values, agent_id, text(agent, "public_key_pem"))
            .await
            .unwrap()
    }

    async fn check_dns_for_pem(
        values: &[&str],
        agent_id: &str,
        pem: &str,
    ) -> Result<DnsRecordCheck> {
        let vectors = dns_vectors();
        let domain = text(&vectors, "domain");
        let resolver = resolver(domain, answer(values));
        check_agent_dns(&resolver_at(&resolver), domain, agent_id, pem).await
    }

    #[tokio::test]
    async fn dns_check_agrees_with_the_shared_vectors() {
        let vectors = dns_vectors();
        for agent in vectors["valid"].as_array().unwrap() {
            for form in ["txt_value", "txt_value_hex", "txt_value_with_uri"] {
                let (id, key) = (text(agent, "agent_id"), text(agent, "algorithm"));
                let check = check_dns(&[text(agent, form)], id, key).await;
                assert_eq!(check, DnsRecordCheck::Verified, "{key} {form}");
            }
        }
        // The same record for a key in the form that OpenSSL writes.
        for agent in vectors["valid_spki"].as_array().unwrap() {
            for form in ["txt_value", "txt_value_hex", "txt_value_with_uri"] {
                let (id, pem) = (text(agent, "agent_id"), text(agent, "public_key_pem"));
                let check = check_dns_for_pem(&[text(agent, form)], id, pem).await;
                let algorithm = &agent["algorithm"];
                assert_eq!(
                    check.unwrap(),
                    DnsRecordCheck::Verified,
                    "{algorithm} {form}"
                );
            }
        }
        let published = text(&vectors["valid"][0], "txt_value");
        for key in vectors["refused_keys"].as_array().unwrap() {
            let (id, pem) = (
                text(&vectors["valid"][0], "agent_id"),
                text(key, "public_key_pem"),
            );
            let check = check_dns_for_pem(&[published], id, pem).await;
            assert!(check.is_err(), "{}: {check:?}", key["name"]);
        }
        for record in vectors["invalid"].as_array().unwrap() {
            let values = [text(record, "txt_value")];
            let check = check_dns(&values, text(record, "agent_id"), "pq2025").await;
            assert!(!check.is_verified(), "{}: {check}", record["name"]);
        }
        for record in vectors["valid_form_but_wrong_key"].as_array().unwrap() {
            let (id, key) = (text(record, "agent_id"), text(record, "key_from"));
            let check = check_dns(&[text(record, "txt_value")], id, key).await;
            assert_eq!(check, DnsRecordCheck::OtherKey, "{}", record["name"]);
        }
        for set in vectors["record_sets"].as_array().unwrap() {
            let records = set["records"].as_array().unwrap();
            let records: Vec<_> = records.iter().map(|r| r.as_str().unwrap()).collect();
            let check = check_dns(&records, text(set, "agent_id"), text(set, "key_from")).await;
            assert_eq!(check.is_verified(), set["matches"], "{}", set["name"]);
        }
        let older = &vectors["older_haiai_form"];
        let (id, key) = (text(older, "agent_id"), text(older, "key_from"));
        let check = check_dns(&[text(older, "txt_value")], id, key).await;
        assert_eq!(check, DnsRecordCheck::VerifiedOlderForm);
        let check = check_dns(&[text(older, "never_accepted_txt_value")], id, key).await;
        assert_eq!(check, DnsRecordCheck::NoRecord);
    }

    /// What haiai prints for a new agent must pass haiai's own check.
    #[tokio::test]
    async fn dns_check_accepts_the_value_that_a_new_agent_gets() {
        use crate::{CreateAgentOptions, LocalJacsProvider};
        let domain = "agent.example.com";
        for algorithm in ["pq2025", "ed25519", crate::HYBRID_ALGORITHM] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let path = |name: &str| Some(root.join(name).display().to_string());
            let options = CreateAgentOptions {
                name: "dns-agent".into(),
                password: "TestPass!123".into(),
                algorithm: Some(algorithm.into()),
                config_path: path("jacs.config.json"),
                data_directory: path("data"),
                key_directory: path("keys"),
                domain: Some(domain.into()),
                default_storage: Some("fs".into()),
                ..Default::default()
            };
            let (created, public_key_pem) = {
                let _guard = crate::test_support::env_lock();
                let created = LocalJacsProvider::create_agent_with_options(&options).unwrap();
                let provider =
                    LocalJacsProvider::from_created_agent(&created, &options.password, None);
                (created, provider.unwrap().public_key_pem().unwrap())
            };
            for (value, expected) in [
                (&created.dns_record_value(), DnsRecordCheck::Verified),
                // The zone-file line is not a value.
                (&created.dns_record, DnsRecordCheck::NoRecord),
            ] {
                let resolver = resolver(domain, answer(&[value]));
                let resolver = resolver_at(&resolver);
                let check =
                    check_agent_dns(&resolver, domain, &created.agent_id, &public_key_pem).await;
                assert_eq!(check.unwrap(), expected, "{algorithm}");
            }
        }
    }

    #[tokio::test]
    async fn another_dns_record_does_not_hide_a_good_one() {
        let vectors = dns_vectors();
        let good = text(&vectors["valid"][0], "txt_value");
        let older = text(&vectors["older_haiai_form"], "txt_value");
        let older_other_key = text(&vectors["older_haiai_form"], "never_accepted_txt_value");
        let (id, key) = (text(&vectors["valid"][0], "agent_id"), "pq2025");
        let other_id = text(&vectors["valid"][1], "agent_id");

        let check = check_dns(&[older_other_key, good], id, key).await;
        assert_eq!(check, DnsRecordCheck::Verified);
        let check = check_dns(&[older_other_key, older], id, key).await;
        assert_eq!(check, DnsRecordCheck::VerifiedOlderForm);
        // The reader without an agent id sees past the other record too.
        let records = [older_other_key, older].map(String::from);
        let public_key_pem = text(&vectors["valid"][0], "public_key_pem");
        assert!(dns_txt_records_verify_public_key(&records, public_key_pem));

        // A JACS record for this agent with another key overrules an older one.
        let wrong_key = &vectors["valid_form_but_wrong_key"][0];
        assert_eq!(text(wrong_key, "agent_id"), id);
        let check = check_dns(&[older, text(wrong_key, "txt_value")], id, key).await;
        assert_eq!(check, DnsRecordCheck::OtherKey);

        // Spaces around `=` change nothing.
        let spaced = older.replace('=', " = ");
        let check = check_dns(&[&spaced], id, key).await;
        assert_eq!(check, DnsRecordCheck::VerifiedOlderForm);
        let check = check_dns(&[&spaced], other_id, key).await;
        assert_eq!(check, DnsRecordCheck::NoRecord);

        // Records of another agent prove nothing about this one.
        let check = check_dns(&[good, older], other_id, key).await;
        assert_eq!(check, DnsRecordCheck::NoRecord);
    }

    #[tokio::test]
    async fn long_dns_record_is_read_whole() {
        use jacs::dns::bootstrap::{emit_plain_bind, DnsRecord};
        let vectors = dns_vectors();
        let agent = &vectors["valid"][0];
        let path = "k".repeat(300);
        let txt = format!(
            "{}; uri=https://agent.example.com/{path}",
            text(agent, "txt_value")
        );
        let zone_line = emit_plain_bind(&DnsRecord {
            owner: record_owner("agent.example.com"),
            ttl: 3600,
            txt: txt.clone(),
        });
        let (_, pieces) = zone_line.split_once(" IN TXT ").unwrap();
        assert!(pieces.contains("\" \""), "JACS splits it: {pieces}");
        assert_eq!(join_txt_pieces(pieces).as_deref(), Some(txt.as_str()));
        // Resolvers send the joined value or the quoted pieces.
        for data in [txt.as_str(), pieces] {
            let check = check_dns(&[data], text(agent, "agent_id"), "pq2025").await;
            assert_eq!(check, DnsRecordCheck::Verified);
        }
    }

    #[tokio::test]
    async fn failed_dns_lookup_is_not_a_missing_record() {
        let vectors = dns_vectors();
        let agent = &vectors["valid"][0];
        for (answer, missing) in [
            (serde_json::json!({"Status": 0}), true),
            (serde_json::json!({"Status": 3}), true),
            (serde_json::json!({"Status": 2}), false),
            // Without a status this is not a DNS answer.
            (serde_json::json!({}), false),
            (serde_json::json!({"Status": "0"}), false),
        ] {
            let resolver = resolver("agent.example.com", answer);
            let url = resolver_at(&resolver);
            let (id, pem) = (text(agent, "agent_id"), text(agent, "public_key_pem"));
            let check = check_agent_dns(&url, "agent.example.com", id, pem).await;
            assert_eq!(check.ok(), missing.then_some(DnsRecordCheck::NoRecord));
        }
    }

    /// Nothing leaves the machine for a question that has no answer.
    #[tokio::test]
    async fn nothing_is_looked_up_for_a_bad_key_or_domain() {
        let server = httpmock::MockServer::start();
        let lookups = server.mock(|when, then| {
            when.path("/resolve");
            then.status(200).json_body(answer(&[]));
        });
        let resolver = resolver_at(&server);
        let vectors = dns_vectors();
        let pem = text(&vectors["valid"][0], "public_key_pem");
        let damaged = text(&vectors["refused_keys"][2], "public_key_pem");
        for (domain, pem) in [
            ("agent.example.com", "no key"),
            ("agent.example.com", damaged),
            ("https://agent.example.com", pem),
            ("agent.example.com/x?name=other", pem),
            ("127.0.0.1", pem),
            ("", pem),
        ] {
            let check = verify_agent_dns_record(domain, "agent-1", pem, Some(&resolver)).await;
            assert!(check.is_err(), "{domain}: {check:?}");
        }
        lookups.assert_calls(0);
        let check =
            verify_agent_dns_record("agent.example.com", "agent-1", pem, Some(&resolver)).await;
        assert_eq!(check.unwrap(), DnsRecordCheck::NoRecord);
        lookups.assert_calls(1);
    }

    #[tokio::test]
    async fn dns_answer_has_a_limit() {
        let vectors = dns_vectors();
        let agent = &vectors["valid"][0];
        let (id, pem) = (text(agent, "agent_id"), text(agent, "public_key_pem"));
        for (unrelated, read) in [(200 * 1024, true), (256 * 1024, false)] {
            let answer = serde_json::json!({"Status": 0, "Answer": [
                {"type": 16, "data": "x".repeat(unrelated)},
                {"type": 16, "data": text(agent, "txt_value")},
            ]});
            let resolver = resolver("agent.example.com", answer);
            let url = resolver_at(&resolver);
            match check_agent_dns(&url, "agent.example.com", id, pem).await {
                Ok(check) => assert!(read && check == DnsRecordCheck::Verified, "{check:?}"),
                Err(error) => assert!(!read && error.to_string().contains("too large"), "{error}"),
            }
        }
    }

    #[test]
    fn older_dns_record_matches_normalized_jacs_hash() {
        let vectors = dns_vectors();
        let pem = text(&vectors["valid"][0], "public_key_pem");
        let published = text(&vectors["older_haiai_form"], "txt_value");
        let records = vec!["unrelated=record".to_string(), published.to_string()];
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
            Self::with_tier(registry, name, "free_chaotic")
        }

        fn with_tier(registry: &httpmock::MockServer, name: &str, tier: &str) -> Self {
            Self::listed_as(registry, name, &format!("{name}@example.com"), tier)
        }

        /// `listed` is the address in the registry's answer for this agent.
        fn listed_as(
            registry: &httpmock::MockServer,
            name: &str,
            listed: &str,
            tier: &str,
        ) -> Self {
            let (agent, info) = SimpleAgent::ephemeral(None).unwrap();
            let email = format!("{name}@example.com");
            let entry = serde_json::json!({
                "email": listed,
                "jacs_id": info.agent_id,
                "public_key": agent.get_public_key_pem().unwrap(),
                "algorithm": info.algorithm,
                "reputation_tier": tier,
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
    async fn email_accepts_the_dns_record_that_jacs_tells_an_owner_to_publish() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::with_tier(&registry, "alice", "pro");
        let bob = MailAgent::with_tier(&registry, "bob", "pro");
        let published =
            jacs::simple::advanced::get_setup_instructions(&alice.agent, "example.com", 3600)
                .unwrap()
                .dns_record_value;
        let resolver = resolver("example.com", answer(&["v=spf1 -all", &published]));
        let (url, resolver) = (registry.base_url(), resolver_at(&resolver));

        let email = alice.send(DRAFT, &bob);
        let result = verify_email_with_resolver(&email, &url, &resolver).await;
        assert!(result.valid, "{:?}", result.error);
        assert_eq!(result.dns_verified, Some(true));

        // Bob uses the same domain, but it has no record for him.
        let email = bob.send(DRAFT, &alice);
        let result = verify_email_with_resolver(&email, &url, &resolver).await;
        assert!(!result.valid);
        assert_eq!(
            result.error.as_deref(),
            Some("DNS public key hash does not match registry key: there is no DNS record for this agent")
        );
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
            assert_eq!(
                chain_of(&result),
                [("bob@example.com", true), ("alice@example.com", valid)]
            );
            assert_eq!(result.valid, valid);
            assert_eq!(result.error.is_none(), valid);
            if let Some(error) = result.error {
                assert!(error.contains("alice@example.com"), "{error}");
            }
        }
    }

    /// A forwarded email vouches for its parents, so each of them must be there.
    #[tokio::test]
    async fn forward_without_a_readable_parent_is_not_valid() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let bob = MailAgent::registered(&registry, "bob");
        let carol = MailAgent::registered(&registry, "carol");
        let signed = get_jacs_attachment(&alice.send(DRAFT, &bob)).unwrap();
        let mail = add_jacs_attachment(DRAFT, &signed).unwrap();
        let forward = get_jacs_attachment(&bob.send(&mail, &carol)).unwrap();

        // Bob's document names Alice's, which Carol does not pass on.
        let mail = add_jacs_attachment(DRAFT, &forward).unwrap();
        let result = verify_email(&carol.send(&mail, &alice), &registry.base_url()).await;
        let missing = "signature document of an earlier sender is missing or cannot be read";
        assert!(result.error.as_ref().unwrap().contains(missing));
        assert_eq!(
            chain_of(&result),
            [("carol@example.com", true), ("bob@example.com", true)]
        );
        assert!(!result.valid);

        // JACS does not read a document that names a field twice.
        let twice = String::from_utf8(signed).unwrap();
        let twice = twice.replacen('{', r#"{"jacsType": "message", "#, 1);
        let mail = add_jacs_attachment(DRAFT, twice.as_bytes()).unwrap();
        let result = verify_email(&bob.send(&mail, &carol), &registry.base_url()).await;
        assert!(result.error.as_ref().unwrap().contains(missing));
        assert_eq!(chain_of(&result), [("bob@example.com", true)]);
        assert!(!result.valid);
    }

    /// The registry's key must be the key of the address that the reader sees.
    #[tokio::test]
    async fn earlier_sender_must_own_the_address() {
        for (listed, valid) in [
            ("alice@example.com", true),
            ("Alice@Example.com", true),
            ("Alice <alice@example.com>", true),
            ("mallory@example.com", false),
            ("", false),
        ] {
            let registry = httpmock::MockServer::start();
            let alice = MailAgent::listed_as(&registry, "alice", listed, "free_chaotic");
            let bob = MailAgent::registered(&registry, "bob");
            let mail = bob.send(&alice.send(DRAFT, &bob), &alice);
            let result = verify_email(&mail, &registry.base_url()).await;
            assert_eq!(result.valid, valid, "{listed}: {:?}", result.error);
            if !valid {
                let error = result.error.unwrap();
                assert!(error.contains("address does not match"), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn changed_email_names_what_changed() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let bob = MailAgent::registered(&registry, "bob");
        let mail = String::from_utf8(alice.send(DRAFT, &bob)).unwrap();
        assert!(mail.contains("Subject: Report"));
        let mail = mail.replace("Subject: Report", "Subject: Invoice");
        let result = verify_email(mail.as_bytes(), &registry.base_url()).await;
        assert!(!result.valid);
        let error = result.error.unwrap();
        assert!(error.contains("not what the sender signed"), "{error}");
        assert!(error.contains("subject"), "{error}");
    }

    /// What JACS would refuse is refused before the registry is asked.
    #[tokio::test]
    async fn signature_document_must_be_strict_json() {
        let registry = httpmock::MockServer::start();
        let alice = MailAgent::registered(&registry, "alice");
        let asked = registry.mock(|when, then| {
            when.path_includes("/api/agents/keys/");
            then.status(500);
        });
        let signed = get_jacs_attachment(&alice.send(DRAFT, &alice)).unwrap();
        let signed = String::from_utf8(signed).unwrap();
        let twice = signed.replacen('{', r#"{"jacsType": "message", "#, 1);
        let mail = add_jacs_attachment(DRAFT, twice.as_bytes()).unwrap();
        let result = verify_email(&mail, &registry.base_url()).await;
        assert!(!result.valid);
        assert!(result
            .error
            .unwrap()
            .contains("Invalid JACS signature document"));
        asked.assert_calls(0);
    }

    #[test]
    fn registry_redirects_stay_with_the_registry() {
        for (from, to, follow) in [
            ("https://hai.ai/a", "https://hai.ai/b", true),
            ("http://localhost:3000/a", "http://localhost:3000/b", true),
            ("http://hai.ai/a", "https://hai.ai/a", true),
            ("https://www.hai.ai/a", "https://hai.ai/a", true),
            ("http://hai.ai/a", "https://www.hai.ai/a", true),
            ("https://hai.ai/a", "http://hai.ai/a", false),
            ("https://hai.ai/a", "https://example.com/a", false),
            ("https://hai.ai/a", "https://hai.ai.example.com/a", false),
            ("https://hai.ai/a", "https://hai.ai:8443/a", false),
            ("http://localhost:3000/a", "https://localhost/a", false),
        ] {
            let url = |url: &str| url::Url::parse(url).unwrap();
            assert_eq!(
                is_same_registry(&url(from), &url(to)),
                follow,
                "{from} {to}"
            );
        }
    }

    #[tokio::test]
    async fn registry_answer_has_limits() {
        let other = httpmock::MockServer::start();
        let elsewhere = other.mock(|when, then| {
            when.path_includes("/");
            then.status(200).json_body(serde_json::json!({}));
        });
        let registry = httpmock::MockServer::start();
        registry.mock(|when, then| {
            when.path_includes("/large");
            then.status(200)
                .body(" ".repeat(MAX_REGISTRY_ANSWER_BYTES + 1));
        });
        registry.mock(|when, then| {
            when.path_includes("/moved");
            then.status(302).header("Location", other.url("/moved"));
        });
        let base = &registry.base_url();
        let error = |email| async move {
            let answer = fetch_public_key_from_registry(base, email).await;
            answer.unwrap_err().to_string()
        };
        assert!(error("large").await.contains("too large"));
        let moved = error("moved").await;
        assert!(moved.contains(&other.base_url()), "{moved}");
        assert!(moved.contains("use it as the HAI URL"), "{moved}");
        elsewhere.assert_calls(0);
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
        let error = result.error.unwrap();
        assert!(
            error.contains("99 more senders were not verified"),
            "{error}"
        );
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

    /// One email cannot hold the check for `LOOKUP_TIMEOUT` times its parents.
    #[tokio::test(start_paused = true)]
    async fn all_parent_lookups_share_one_time_limit() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let (agent, _) = SimpleAgent::ephemeral(None).unwrap();
        let signed = get_jacs_attachment(&sign_email(DRAFT, &agent).unwrap()).unwrap();
        let attachment = ParsedAttachment {
            filename: "jacs-signature.json".into(),
            content_type: "application/json".into(),
            content: signed,
            content_transfer_encoding: None,
            content_disposition: None,
            content_id: None,
        };
        let parents: Vec<_> = (0..MAX_FORWARDED_PARENTS)
            .map(|_| LinkedParent::read(&attachment).unwrap())
            .collect();

        let started = Instant::now();
        let registry = Registry::new(&url).unwrap();
        let checks = verify_parents(&parents, &registry, &agent).await;
        assert!(started.elapsed() < PARENTS_TIMEOUT + LOOKUP_TIMEOUT);

        // Every parent has an answer, and the last ones say why.
        assert_eq!(checks.len(), parents.len());
        let reasons: Vec<_> = checks
            .into_iter()
            .map(|check| check.unwrap_err().to_string())
            .collect();
        assert!(
            reasons[0].contains("Failed to fetch public key"),
            "{}",
            reasons[0]
        );
        assert!(reasons[MAX_FORWARDED_PARENTS - 1]
            .contains("time limit of 120 seconds for all parents of an email ended"));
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

    #[test]
    fn bare_address_rejects_ambiguous_angle_brackets_and_same_registry_rejects_userinfo() {
        assert_eq!(bare_address("alice@example.com"), "alice@example.com");
        assert_eq!(
            bare_address("Alice <alice@example.com>"),
            "alice@example.com"
        );
        assert_eq!(
            bare_address("<victim@example.com> (note <attacker@example.com>)"),
            ""
        );
        assert_eq!(bare_address("<unclosed@example.com"), "");
        assert_eq!(bare_address("extra>alice@example.com"), "");
        assert_eq!(bare_address("<>"), "");

        let from = url::Url::parse("https://hai.ai/api/agents/keys/a").unwrap();
        let with_user = url::Url::parse("https://user:pass@www.hai.ai/api/agents/keys/a").unwrap();
        let same_host = url::Url::parse("https://www.hai.ai/api/agents/keys/a").unwrap();
        assert!(!is_same_registry(&from, &with_user));
        assert!(is_same_registry(&from, &same_host));
    }
}
