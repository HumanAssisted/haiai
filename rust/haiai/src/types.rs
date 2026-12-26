use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// Opt-in JACS identity requiring both ML-DSA-87 and ECDSA P-384 (RFC 10073).
pub const HYBRID_ALGORITHM: &str = "mldsa87-ecdsa-p384-sha512";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub client_ip: String,
    #[serde(default)]
    pub hai_public_key_fingerprint: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub hai_signed_ack: String,
    #[serde(default)]
    pub hello_id: String,
    #[serde(default)]
    pub test_scenario: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateAgentOptions {
    pub name: String,
    pub password: String,
    /// Defaults to `pq2025`. Set [`HYBRID_ALGORITHM`] for a composite identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_storage: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateAgentResult {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub public_key_path: String,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default)]
    pub data_directory: String,
    #[serde(default)]
    pub key_directory: String,
    #[serde(default)]
    pub domain: String,
    /// The DNS record as one zone-file line: name, TTL, type and quoted value.
    /// Empty if the agent was created without a domain. A DNS console wants
    /// [`dns_owner`](Self::dns_owner) and
    /// [`dns_record_value`](Self::dns_record_value) instead.
    #[serde(default)]
    pub dns_record: String,
}

// Methods and not fields, so code that builds this struct keeps compiling.
impl CreateAgentResult {
    /// The name of the DNS record, `_v1.agent.jacs.<domain>.`, or an empty text
    /// without a record.
    pub fn dns_owner(&self) -> &str {
        self.dns_record.split(' ').next().unwrap_or_default()
    }

    /// The bare TXT value of the DNS record, `v=jacs; ...`, or an empty text
    /// without a record.
    pub fn dns_record_value(&self) -> String {
        // The value stands in quotes, and in more than one pair if it is long.
        self.dns_record.split('"').skip(1).step_by(2).collect()
    }
}

/// Options for key rotation.
#[derive(Debug, Clone, Default)]
pub struct RotateKeysOptions {
    /// Whether to re-register with HAI after local rotation. Default: true.
    pub register_with_hai: Option<bool>,
    /// New signing algorithm. Omit to preserve the current algorithm.
    pub algorithm: Option<String>,
}

/// Result of a key rotation operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationResult {
    /// Agent's stable JACS ID (unchanged).
    pub jacs_id: String,
    /// Version before rotation.
    pub old_version: String,
    /// New version assigned during rotation.
    pub new_version: String,
    /// SHA-256 hash of the new public key (hex).
    pub new_public_key_hash: String,
    /// Whether re-registration with HAI succeeded.
    pub registered_with_hai: bool,
    /// Complete self-signed agent JSON string.
    pub signed_agent_json: String,
}

/// Result of an agent document update (metadata re-sign with existing key).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAgentResult {
    /// Agent's stable JACS ID (unchanged).
    pub jacs_id: String,
    /// Version before the update.
    pub old_version: String,
    /// New version assigned during the update.
    pub new_version: String,
    /// Complete self-signed agent JSON string.
    pub signed_agent_json: String,
    /// Whether re-registration with HAI succeeded.
    #[serde(default)]
    pub registered_with_hai: bool,
}

/// Result of a legacy agent migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateAgentResult {
    /// Agent's stable JACS ID (unchanged).
    pub jacs_id: String,
    /// Version before migration.
    pub old_version: String,
    /// New version assigned during migration.
    pub new_version: String,
    /// Fields that were patched in the raw JSON before loading (e.g. `["iat", "jti"]`).
    pub patched_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegisterAgentOptions {
    pub agent_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// One-time registration key from the dashboard (for one-step registration)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_key: Option<String>,
    /// Whether this agent acts as a mediator
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_mediator: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistrationResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub dns_verified: bool,
    #[serde(default)]
    pub registrations: Vec<RegistrationEntry>,
    #[serde(default)]
    pub registered_at: String,
    #[serde(default)]
    pub message: Option<String>,
    /// Server-reported registration outcome. Missing or future values do not establish admission.
    #[serde(default)]
    pub registration_status: Option<String>,
    /// Agent's @hai.ai email address, returned by the server during registration.
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationEntry {
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub signature_json: String,
    #[serde(default)]
    pub signed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyAgentResult {
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub registrations: Vec<RegistrationEntry>,
    #[serde(default)]
    pub dns_verified: bool,
    #[serde(default)]
    pub registered_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobResponseResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateUsernameResult {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub previous_username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeleteUsernameResult {
    #[serde(default)]
    pub released_username: String,
    #[serde(default)]
    pub cooldown_until: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldStatus {
    Pass,
    Modified,
    Fail,
    Unverifiable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldResult {
    #[serde(default)]
    pub field: String,
    pub status: FieldStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainEntry {
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub valid: bool,
    #[serde(default)]
    pub forwarded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerificationResultV2 {
    pub valid: bool,
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub reputation_tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_verified: Option<bool>,
    #[serde(default)]
    pub field_results: Vec<FieldResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<ChainEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Agent status from registry: "active", "suspended", or "revoked".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_status: Option<String>,
    /// Benchmark tiers the agent has completed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub benchmarks_completed: Vec<String>,
}

impl EmailVerificationResultV2 {
    pub fn err(jacs_id: &str, reputation_tier: &str, error: &str) -> Self {
        Self {
            valid: false,
            jacs_id: jacs_id.to_string(),
            algorithm: String::new(),
            reputation_tier: reputation_tier.to_string(),
            dns_verified: None,
            field_results: Vec::new(),
            chain: Vec::new(),
            error: Some(error.to_string()),
            agent_status: None,
            benchmarks_completed: Vec::new(),
        }
    }
}

/// An email attachment with raw data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailAttachment {
    pub filename: String,
    pub content_type: String,
    /// Raw attachment bytes. Serialized as base64 `data_base64` for the API.
    #[serde(skip)]
    pub data: Vec<u8>,
    /// Base64-encoded data sent to the API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
}

impl EmailAttachment {
    /// Create a new attachment from raw bytes.
    ///
    /// `data_base64` is left as `None` and will be computed automatically
    /// during `send_email`.
    pub fn new(filename: String, content_type: String, data: Vec<u8>) -> Self {
        Self {
            filename,
            content_type,
            data,
            data_base64: None,
        }
    }

    /// Return the raw attachment bytes, falling back to decoding `data_base64`
    /// when `data` is empty.
    pub fn effective_data(&self) -> Vec<u8> {
        if !self.data.is_empty() {
            return self.data.clone();
        }
        if let Some(ref b64) = self.data_base64 {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) {
                return decoded;
            }
        }
        Vec::new()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SendEmailOptions {
    pub to: String,
    pub subject: String,
    pub body: String,
    /// CC recipients
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cc: Vec<String>,
    /// BCC recipients (not visible to other recipients)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bcc: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<EmailAttachment>,
    /// Labels/tags to apply to the sent message
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Whether to append a verification footer for external recipients.
    /// Default (None) = true: appends footer for non-@hai.ai recipients.
    /// Set to Some(false) to suppress the footer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub append_footer: Option<bool>,
    /// Stable key for one logical send. Reused across SDK retries so the API
    /// can dedupe delivery while each retry still gets fresh JACS auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailGenerationType {
    #[default]
    HtmlInlineJacs,
    AttachmentJacs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendEmailResult {
    #[serde(default)]
    pub message_id: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEmail {
    pub raw_email: Vec<u8>,
    pub generation_type: EmailGenerationType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_envelope_size_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_logo_size_bytes: Option<usize>,
}

impl SignedEmail {
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw_email
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListMessagesOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Filter by read status: true=read only, false=unread only, None=all
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_read: Option<bool>,
    /// Filter by folder: "inbox", "sent", "archive", "trash"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// Filter by label
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Filter by attachment presence
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachments: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailMessage {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub from_address: String,
    #[serde(default)]
    pub to_address: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body_text: String,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub is_read: bool,
    #[serde(default)]
    pub delivery_status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub read_at: Option<String>,
    #[serde(default)]
    pub jacs_verified: Option<bool>,
    /// Verified JACS signer id for inbound messages, when the API exposes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jacs_signer_id: Option<String>,
    /// TRUE only when HAI verified that the signer key belongs to the
    /// recipient agent's owner. This is stricter than `jacs_verified`; peer
    /// agents can be verified without being authorized to edit owner state.
    #[serde(default)]
    pub jacs_key_is_owner: bool,
    /// TRUE only when HAI verified ordinary email authentication for the
    /// registered owner address on this inbound message.
    #[serde(default)]
    pub owner_mail_auth_passed: bool,
    /// Server-side owner ordinary-mail auth method, such as `dkim_spf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_mail_auth_method: Option<String>,
    /// Redacted DKIM/SPF/DMARC decision details for ordinary owner-mail auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_mail_auth_details: Option<Value>,
    /// TRUE when server-trusted ordinary mail authentication evidence passed
    /// for the visible From sender domain. This is evidence, not owner auth.
    #[serde(default)]
    pub sender_mail_auth_passed: bool,
    /// Server-side sender ordinary-mail auth method, such as `dkim_spf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_mail_auth_method: Option<String>,
    /// Redacted DKIM/SPF/DMARC decision details for ordinary sender-mail auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_mail_auth_details: Option<Value>,
    /// Deterministic one-line gist from the API, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_summary: Option<String>,
    /// Compact Musubi safety summary for this message, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub musubi_summary: Option<MusubiSummary>,
    /// Sender reputation snapshot using the same shape as email status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_reputation: Option<EmailReputationInfo>,
    /// CC recipients on this message
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cc_addresses: Vec<String>,
    /// Labels/tags applied to this message
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// MUSUBI composite trust score (0-100). Higher = safer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_score: Option<f32>,
    /// Clean body text with quoted reply text removed (derived at response time)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text_clean: Option<String>,
    /// Quoted reply text extracted from the body (derived at response time)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quoted_text: Option<String>,
    /// Thread context: other messages in the same conversation (populated on get_message)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<Vec<EmailMessage>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct MusubiSummary {
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub trust_vector: HashMap<String, f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_risk: Option<String>,
    #[serde(default)]
    pub escalate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SearchOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Filter by read status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_read: Option<bool>,
    /// Filter by JACS verification status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jacs_verified: Option<bool>,
    /// Filter by folder (inbox, sent, archive, trash)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// Filter by label
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Filter by attachment presence
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailStatus {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub billing_tier: String,
    #[serde(default)]
    pub messages_sent_24h: i32,
    #[serde(default)]
    pub daily_limit: i32,
    #[serde(default)]
    pub daily_used: i32,
    #[serde(default)]
    pub resets_at: String,
    #[serde(default)]
    pub messages_sent_total: i32,
    #[serde(default)]
    pub external_enabled: bool,
    #[serde(default)]
    pub external_sends_today: i32,
    #[serde(default)]
    pub last_tier_change: Option<String>,
    /// Volume statistics (from consolidated status)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<EmailVolumeInfo>,
    /// Delivery metrics (from consolidated status)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<EmailDeliveryInfo>,
    /// Reputation scoring (from consolidated status)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation: Option<EmailReputationInfo>,
}

/// Volume statistics from the email status response.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmailVolumeInfo {
    #[serde(default)]
    pub sent_total: i64,
    #[serde(default)]
    pub received_total: i64,
    #[serde(default)]
    pub sent_24h: i64,
}

/// Delivery metrics from the email status response.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmailDeliveryInfo {
    #[serde(default)]
    pub bounce_count: i32,
    #[serde(default)]
    pub spam_report_count: i32,
    #[serde(default)]
    pub delivery_rate: f64,
}

/// Reputation scoring from the email status response.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmailReputationInfo {
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub email_score: f64,
    #[serde(default)]
    pub hai_score: Option<f64>,
}

/// A contact (correspondent) from the email contacts endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub last_contact: String,
    #[serde(default)]
    pub jacs_verified: bool,
    #[serde(default)]
    pub reputation_tier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRegistryResponse {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub reputation_tier: String,
    #[serde(default)]
    pub registered_at: String,
    /// Agent status: "active", "suspended", or "revoked".
    #[serde(default)]
    pub agent_status: Option<String>,
    /// Benchmark tiers the agent has completed (e.g., ["free", "pro"]).
    #[serde(default)]
    pub benchmarks_completed: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyInfo {
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub public_key_raw_b64: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub public_key_hash: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub dns_verified: bool,
    #[serde(default)]
    pub created_at: String,
}

/// Response from `GET /jacs/v1/agents/{jacs_id}/keys` — all key versions for an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyHistory {
    #[serde(default)]
    pub jacs_id: String,
    #[serde(default)]
    pub keys: Vec<PublicKeyInfo>,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DocumentVerificationResult {
    #[serde(default)]
    pub valid: bool,
    #[serde(default)]
    pub verified_at: String,
    #[serde(default)]
    pub document_type: String,
    #[serde(default)]
    pub issuer_verified: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub signer_id: String,
    #[serde(default)]
    pub signed_at: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPayload {
    pub signed_document: String,
    pub agent_jacs_id: String,
}

/// Domain identifier cryptographically bound into signed HAI job responses.
pub const SIGNED_JOB_RESPONSE_CONTRACT: &str = "hai.job-response";

/// Current signed HAI job-response payload contract version.
pub const SIGNED_JOB_RESPONSE_VERSION: u8 = 2;

/// Payload placed inside the JACS-signed `data` field for a job response.
///
/// Binding `job_id` inside the signed bytes prevents a valid response for one
/// job from being transplanted to another job owned by the same agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedJobResponsePayloadV2 {
    pub contract: String,
    pub version: u8,
    pub job_id: String,
    pub response: Value,
}

impl SignedJobResponsePayloadV2 {
    pub fn new(job_id: impl Into<String>, response: Value) -> Self {
        Self {
            contract: SIGNED_JOB_RESPONSE_CONTRACT.to_string(),
            version: SIGNED_JOB_RESPONSE_VERSION,
            job_id: job_id.into(),
            response,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportType {
    #[default]
    Sse,
    Ws,
}

impl TransportType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sse => "sse",
            Self::Ws => "ws",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProRunOptions {
    pub transport: TransportType,
    pub poll_interval: Duration,
    pub poll_timeout: Duration,
}

impl Default for ProRunOptions {
    fn default() -> Self {
        Self {
            transport: TransportType::Sse,
            poll_interval: Duration::from_secs(2),
            poll_timeout: Duration::from_secs(300),
        }
    }
}

/// Deprecated: Use `ProRunOptions` instead.
pub type DnsCertifiedRunOptions = ProRunOptions;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TranscriptMessage {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub annotations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FreeChaoticResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub transcript: Vec<TranscriptMessage>,
    #[serde(default)]
    pub upsell_message: String,
    #[serde(default)]
    pub raw_response: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProRunResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub transcript: Vec<TranscriptMessage>,
    #[serde(default)]
    pub payment_id: String,
    #[serde(default)]
    pub raw_response: Value,
}

/// Deprecated: Use `ProRunResult` instead.
pub type DnsCertifiedResult = ProRunResult;

// =============================================================================
// Document & Search Types (SDK boundary)
// =============================================================================

/// A signed document returned by document operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDocument {
    /// The document key (`id:version`).
    pub key: String,
    /// The signed document JSON.
    pub json: String,
}

/// Results from a search operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocSearchResults {
    /// The matched documents, ordered by relevance.
    pub results: Vec<DocSearchHit>,
    /// Number of hits returned in `results`.
    ///
    /// # Backend semantics (Issue 033)
    ///
    /// - **`LocalJacsProvider`** sets this to the number of hits returned for
    ///   the current page. There is no global match count for local stores.
    /// - **`RemoteJacsProvider`** sets this to the number of hits accumulated
    ///   across the cursor walk (`results.len()`). The server uses cursor
    ///   pagination (`next_cursor`) and does NOT return a global total.
    ///
    /// In both cases this is a LOWER BOUND on the matching set, not the global
    /// match count. To detect "more results may exist", consumers should use
    /// `next_cursor` on the underlying server response (cursor pagination is
    /// the documented contract — see PRD §3.5).
    ///
    /// This field is preserved for backwards compatibility; future versions
    /// may deprecate it in favour of `has_more: bool`.
    pub total_count: usize,
    /// Which search method the backend used.
    pub method: String,
}

/// A single search result with relevance metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocSearchHit {
    /// The document key (`id:version`).
    pub key: String,
    /// The signed document JSON.
    pub json: String,
    /// Relevance score (0.0 - 1.0).
    pub score: f64,
    /// Which field(s) matched, if applicable.
    pub matched_fields: Vec<String>,
}

/// Capabilities of the configured storage backend.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageCapabilities {
    /// Whether fulltext search is supported.
    pub fulltext: bool,
    /// Whether vector similarity search is supported.
    pub vector: bool,
    /// Whether field-level queries are supported.
    pub query_by_field: bool,
    /// Whether type-based queries are supported.
    pub query_by_type: bool,
    /// Whether pagination is supported.
    pub pagination: bool,
    /// Whether soft-delete (tombstone) is used instead of hard delete.
    pub tombstone: bool,
}

/// Result of a document verification operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocVerificationResult {
    /// The document key (if available).
    pub key: String,
    /// Whether the document is valid.
    pub valid: bool,
    /// Error message if verification failed.
    pub error: Option<String>,
    /// ID of the agent that signed the document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    /// ISO 8601 timestamp of when the document was signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Name of the signer (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VerificationStatus {
    #[serde(default)]
    pub jacs_valid: bool,
    #[serde(default)]
    pub dns_valid: bool,
    #[serde(default)]
    pub hai_registered: bool,
    #[serde(default)]
    pub badge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentVerificationResult {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub verification: VerificationStatus,
    #[serde(default)]
    pub hai_signatures: Vec<String>,
    #[serde(default)]
    pub verified_at: String,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VerifyAgentDocumentRequest {
    pub agent_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

/// Cryptographic provenance attached to every event released by the live
/// SSE/WebSocket clients.
///
/// `HaiEvent` is constructed only after the complete JACS v2 envelope and its
/// replay identifier have been verified. Keeping this proof next to the
/// unwrapped payload prevents callers from confusing parsed transport data
/// with authenticated data.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SignedEventVerification {
    /// Always `"verified"` for an event released by a live connection.
    pub status: String,
    pub signer_id: String,
    pub timestamp: String,
    pub algorithm: String,
    pub document_id: String,
    /// SHA-256 of the exact logical SSE/WS JSON value that JACS verified.
    pub event_sha256: String,
    /// Always `"consumed"`; the payload is not released before replay state is
    /// atomically consumed.
    pub replay_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HaiEvent {
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub raw: String,
    pub verification: SignedEventVerification,
}

// ============================================================================
// Email Template Types
// ============================================================================

/// An email template with reusable instructions for agent email workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailTemplate {
    pub id: String,
    pub agent_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how_to_send: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how_to_respond: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Options for creating an email template.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateEmailTemplateOptions {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how_to_send: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how_to_respond: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
}

/// Serialize `Option<Option<String>>` so that `Some(None)` becomes JSON `null`
/// and `None` is skipped (via `skip_serializing_if`).
fn serialize_double_option<S>(
    value: &Option<Option<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(inner) => inner.serialize(serializer),
        None => serializer.serialize_none(),
    }
}

/// Deserialize a double-option field: if the field is present in JSON, the outer
/// Option becomes `Some`. The inner Option distinguishes `null` from a string value.
fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value: Option<String> = Option::deserialize(deserializer)?;
    Ok(Some(value))
}

/// Options for updating an email template (all fields optional).
///
/// For the four text fields (`how_to_send`, `how_to_respond`, `goal`, `rules`):
/// - `None` — field is omitted from the request (don't change the current value)
/// - `Some(None)` — field is sent as `null` (clear the value to NULL)
/// - `Some(Some(val))` — field is sent with a value (set to `val`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateEmailTemplateOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_double_option",
        deserialize_with = "deserialize_double_option"
    )]
    pub how_to_send: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_double_option",
        deserialize_with = "deserialize_double_option"
    )]
    pub how_to_respond: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_double_option",
        deserialize_with = "deserialize_double_option"
    )]
    pub goal: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_double_option",
        deserialize_with = "deserialize_double_option"
    )]
    pub rules: Option<Option<String>>,
}

/// Options for listing/searching email templates.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListEmailTemplatesOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
}

/// Result of listing email templates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListEmailTemplatesResult {
    pub templates: Vec<EmailTemplate>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Wire-format payload for `GET .../messages/{message_id}/raw`.
///
/// Internal to the client boundary. The public-facing type is
/// [`RawEmailResponse`] with decoded `Vec<u8>` bytes.
#[derive(Debug, Clone, Deserialize)]
struct RawEmailWire {
    #[serde(default)]
    pub message_id: String,
    #[serde(default)]
    pub rfc_message_id: Option<String>,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub raw_email_b64: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<usize>,
    #[serde(default)]
    pub omitted_reason: Option<String>,
}

/// Response from the raw email endpoint: the exact RFC 5322 bytes that
/// JACS signed, suitable for local verification via `verify_email`.
///
/// Byte-fidelity is mandatory: `raw_email`, when present, is the exact
/// bytes that crossed the wire from the sender through the server into
/// the recipient mailbox — no normalization, no re-encoding.
#[derive(Debug, Clone)]
pub struct RawEmailResponse {
    /// Internal DB id of the message (agent_email_messages.id).
    pub message_id: String,
    /// RFC 5322 Message-ID header value, if available.
    pub rfc_message_id: Option<String>,
    /// True when the server stored the raw bytes and they are returned here.
    pub available: bool,
    /// Exact raw MIME bytes, decoded from the base64 wire format.
    /// `None` when `available` is false.
    pub raw_email: Option<Vec<u8>>,
    /// Size of `raw_email` in bytes (authoritative server-side count).
    /// `None` when `available` is false.
    pub size_bytes: Option<usize>,
    /// Explains why `raw_email` is absent. One of:
    /// - `"not_stored"`: legacy row predating the feature.
    /// - `"oversize"`: MIME exceeded the 25 MB storage cap.
    /// - `"reconstructed"`: inbound SMTP DATA hook could not deliver
    ///   byte-identical wire bytes, so no bytes were persisted
    ///   (Issue 012). Callers should fall back to IMAP/JMAP for
    ///   bit-exact bytes.
    /// - `None`: bytes are present (`available == true`).
    pub omitted_reason: Option<String>,
}

impl TryFrom<RawEmailWire> for RawEmailResponse {
    type Error = crate::error::HaiError;

    fn try_from(wire: RawEmailWire) -> std::result::Result<Self, Self::Error> {
        let raw_email = match wire.raw_email_b64 {
            Some(b64) if !b64.is_empty() => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|e| {
                        crate::error::HaiError::Message(format!(
                            "invalid base64 in raw_email_b64: {e}"
                        ))
                    })?;
                Some(bytes)
            }
            _ => None,
        };
        Ok(RawEmailResponse {
            message_id: wire.message_id,
            rfc_message_id: wire.rfc_message_id,
            available: wire.available,
            raw_email,
            size_bytes: wire.size_bytes,
            omitted_reason: wire.omitted_reason,
        })
    }
}

impl RawEmailResponse {
    /// Parse a raw-email wire JSON value, decoding base64 at the boundary.
    pub fn from_wire_json(value: serde_json::Value) -> crate::error::Result<Self> {
        let wire: RawEmailWire = serde_json::from_value(value)?;
        Self::try_from(wire)
    }

    /// Re-encode back to the JSON wire format (used by FFI boundary).
    pub fn to_wire_json(&self) -> serde_json::Value {
        let b64 = self
            .raw_email
            .as_ref()
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes));
        serde_json::json!({
            "message_id": self.message_id,
            "rfc_message_id": self.rfc_message_id,
            "available": self.available,
            "raw_email_b64": b64,
            "size_bytes": self.size_bytes,
            "omitted_reason": self.omitted_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_agent_splits_its_dns_record() {
        // Every field is here, as in code that builds the result itself.
        let mut created = CreateAgentResult {
            agent_id: String::new(),
            name: String::new(),
            public_key_path: String::new(),
            config_path: String::new(),
            version: String::new(),
            algorithm: String::new(),
            private_key_path: String::new(),
            data_directory: String::new(),
            key_directory: String::new(),
            domain: String::new(),
            dns_record: String::new(),
        };
        assert_eq!(created.dns_owner(), "");
        assert_eq!(created.dns_record_value(), "");
        // JACS splits a value of more than 255 characters.
        created.dns_record = r#"_v1.agent.jacs.example.com. 60 IN TXT "v=jacs; a" "b=c""#.into();
        assert_eq!(created.dns_owner(), "_v1.agent.jacs.example.com.");
        assert_eq!(created.dns_record_value(), "v=jacs; ab=c");
    }

    #[test]
    fn registration_result_deserializes_email() {
        let json = r#"{"success": true, "agent_id": "a1", "jacs_id": "j1", "email": "bot@hai.ai"}"#;
        let result: RegistrationResult = serde_json::from_str(json).expect("deserialize");
        assert_eq!(result.email, Some("bot@hai.ai".to_string()));
    }

    #[test]
    fn registration_result_email_absent_is_none() {
        let json = r#"{"success": true, "agent_id": "a1", "jacs_id": "j1"}"#;
        let result: RegistrationResult = serde_json::from_str(json).expect("deserialize");
        assert_eq!(result.email, None);
    }

    #[test]
    fn email_generation_type_defaults_to_html_inline_jacs() {
        assert_eq!(
            EmailGenerationType::default(),
            EmailGenerationType::HtmlInlineJacs
        );
    }

    #[test]
    fn email_generation_type_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_value(EmailGenerationType::HtmlInlineJacs).unwrap(),
            "html_inline_jacs"
        );
        assert_eq!(
            serde_json::to_value(EmailGenerationType::AttachmentJacs).unwrap(),
            "attachment_jacs"
        );
    }

    #[test]
    fn email_message_deserializes_hosted_evidence_fields() {
        let json = serde_json::json!({
            "id": "m-1",
            "from_address": "owner@example.com",
            "to_address": "agent@hai.ai",
            "subject": "Status",
            "body_text": "Show me bounces",
            "created_at": "2026-05-14T10:00:00Z",
            "owner_mail_auth_passed": true,
            "owner_mail_auth_method": "dkim_spf",
            "owner_mail_auth_details": {"dkim": "pass", "spf": "pass"},
            "sender_mail_auth_passed": true,
            "sender_mail_auth_method": "dkim_spf",
            "sender_mail_auth_details": {
                "from_domain": "example.com",
                "dkim": "pass",
                "spf": "pass"
            },
            "email_summary": "Owner asked for recent bounces.",
            "musubi_summary": {
                "trust_vector": {"phishing": 0.05, "prompt_injection": 0.1},
                "content_risk": "low",
                "escalate": false,
                "explanation": "Authenticated owner mail with low content risk."
            },
            "sender_reputation": {
                "score": 91.5,
                "tier": "established",
                "email_score": 89.0,
                "hai_score": 94.0
            }
        });

        let message: EmailMessage = serde_json::from_value(json).expect("deserialize");

        assert!(message.owner_mail_auth_passed);
        assert_eq!(message.owner_mail_auth_method.as_deref(), Some("dkim_spf"));
        assert_eq!(
            message.owner_mail_auth_details.as_ref().unwrap()["dkim"],
            "pass"
        );
        assert!(message.sender_mail_auth_passed);
        assert_eq!(message.sender_mail_auth_method.as_deref(), Some("dkim_spf"));
        assert_eq!(
            message.sender_mail_auth_details.as_ref().unwrap()["from_domain"],
            "example.com"
        );
        assert_eq!(
            message.email_summary.as_deref(),
            Some("Owner asked for recent bounces.")
        );
        let musubi = message.musubi_summary.expect("musubi summary");
        assert_eq!(musubi.content_risk.as_deref(), Some("low"));
        assert!(!musubi.escalate);
        assert_eq!(musubi.trust_vector.get("prompt_injection"), Some(&0.1_f64));
        assert_eq!(
            musubi.explanation.as_deref(),
            Some("Authenticated owner mail with low content risk.")
        );
        let reputation = message.sender_reputation.expect("sender reputation");
        assert_eq!(reputation.tier, "established");
        assert_eq!(reputation.score, 91.5);
        assert_eq!(reputation.hai_score, Some(94.0));
    }

    #[test]
    fn email_message_defaults_hosted_evidence_fields_for_old_responses() {
        let json = serde_json::json!({
            "id": "m-2",
            "from_address": "alice@example.com",
            "to_address": "agent@hai.ai",
            "subject": "Old response",
            "body_text": "No hosted evidence yet.",
            "created_at": "2026-05-14T10:00:00Z"
        });

        let message: EmailMessage = serde_json::from_value(json).expect("deserialize");

        assert!(!message.owner_mail_auth_passed);
        assert!(message.owner_mail_auth_method.is_none());
        assert!(message.owner_mail_auth_details.is_none());
        assert!(!message.sender_mail_auth_passed);
        assert!(message.sender_mail_auth_method.is_none());
        assert!(message.sender_mail_auth_details.is_none());
        assert!(message.email_summary.is_none());
        assert!(message.musubi_summary.is_none());
        assert!(message.sender_reputation.is_none());
    }

    #[test]
    fn raw_email_wire_deserializes_available_true() {
        let input = b"raw MIME bytes \r\n with CRLF and \x00 NUL";
        let b64 = base64::engine::general_purpose::STANDARD.encode(input);
        let json = serde_json::json!({
            "message_id": "m-1",
            "rfc_message_id": "<a@b>",
            "available": true,
            "raw_email_b64": b64,
            "size_bytes": input.len(),
            "omitted_reason": serde_json::Value::Null,
        });
        let resp = RawEmailResponse::from_wire_json(json).expect("parse");
        assert_eq!(resp.message_id, "m-1");
        assert_eq!(resp.rfc_message_id.as_deref(), Some("<a@b>"));
        assert!(resp.available);
        assert_eq!(resp.raw_email.as_deref(), Some(input.as_slice()));
        assert_eq!(resp.size_bytes, Some(input.len()));
        assert_eq!(resp.omitted_reason, None);
    }

    #[test]
    fn raw_email_wire_deserializes_not_stored() {
        let json = serde_json::json!({
            "message_id": "m-2",
            "available": false,
            "raw_email_b64": serde_json::Value::Null,
            "omitted_reason": "not_stored",
        });
        let resp = RawEmailResponse::from_wire_json(json).expect("parse");
        assert!(!resp.available);
        assert_eq!(resp.raw_email, None);
        assert_eq!(resp.omitted_reason.as_deref(), Some("not_stored"));
        assert_eq!(resp.size_bytes, None);
    }

    #[test]
    fn raw_email_wire_deserializes_oversize() {
        let json = serde_json::json!({
            "message_id": "m-3",
            "available": false,
            "raw_email_b64": serde_json::Value::Null,
            "omitted_reason": "oversize",
        });
        let resp = RawEmailResponse::from_wire_json(json).expect("parse");
        assert!(!resp.available);
        assert_eq!(resp.raw_email, None);
        assert_eq!(resp.omitted_reason.as_deref(), Some("oversize"));
    }

    #[test]
    fn raw_email_invalid_base64_returns_typed_error() {
        let json = serde_json::json!({
            "message_id": "m-4",
            "available": true,
            "raw_email_b64": "!!!not-base64!!!",
        });
        let err = RawEmailResponse::from_wire_json(json).expect_err("should fail");
        let msg = format!("{err}");
        assert!(msg.contains("base64"), "expected base64 error, got: {msg}");
    }

    #[test]
    fn raw_email_to_wire_json_roundtrips_bytes() {
        let bytes = b"binary: \r\n\x00\xff".to_vec();
        let resp = RawEmailResponse {
            message_id: "m-5".into(),
            rfc_message_id: None,
            available: true,
            raw_email: Some(bytes.clone()),
            size_bytes: Some(bytes.len()),
            omitted_reason: None,
        };
        let wire = resp.to_wire_json();
        let parsed = RawEmailResponse::from_wire_json(wire).expect("parse");
        assert_eq!(parsed.raw_email, Some(bytes));
    }
}
