// Copyright (c) 2026 Human Assisted Intelligence, Inc.
//
// Use of this software is governed by the Business Source License 1.1
// included in the LICENSE file.
//
// SPDX-License-Identifier: BUSL-1.1

//! Rust HAIAI.
//!
//! This crate is intentionally a thin HAI-platform wrapper around JACS.
//! Runtime signing/canonicalization should be delegated via [`JacsProvider`].
//!
//! # Feature flags
//!
//! * `jacs-crate` (default) -- Use the published jacs crate from crates.io.
//!
//! # Agent API
//!
//! The recommended entry point is [`agent::Agent`], which provides an
//! ergonomic `agent.email.*` namespace. All email operations sign with
//! the agent's JACS key -- there is no unsigned send path.
//!
//! ```rust,no_run
//! use haiai::agent::Agent;
//! use haiai::types::SendEmailOptions;
//!
//! # async fn example() -> haiai::Result<()> {
//! let agent = Agent::from_config(None).await?;
//! agent.email.send(SendEmailOptions {
//!     to: "other@hai.ai".into(),
//!     subject: "Hello".into(),
//!     body: "World".into(),
//!     ..Default::default()
//! }).await?;
//! # Ok(())
//! # }
//! ```

pub mod a2a;
pub mod agent;
pub mod client;
pub mod config;
#[cfg(feature = "jacs-crate")]
pub mod dns;
#[cfg(feature = "jacs-crate")]
pub mod document_store;
#[cfg(feature = "jacs-crate")]
pub mod email;
pub mod email_inline;
pub mod error;
pub mod jacs;
#[cfg(feature = "jacs-crate")]
pub mod jacs_local;
pub mod jacs_remote;
pub mod key_format;
pub mod mime;
#[cfg(feature = "jacs-crate")]
mod public_address;
#[cfg(feature = "jacs-crate")]
pub mod publish;
mod request_auth;
pub mod self_knowledge;
pub mod types;
pub mod validation;
pub mod verify;

pub use a2a::{
    sign_agent_card_v1, A2AAgentCapabilities, A2AAgentCard, A2AAgentExtension, A2AAgentInterface,
    A2AAgentSkill, A2AArtifactSignature, A2AArtifactVerificationResult, A2ACardRoute,
    A2AChainEntry, A2AChainOfCustody, A2AIntegration, A2AMediatedJobOptions, A2ATrustAssessment,
    A2ATrustPolicy, A2AWrappedArtifact, SignedA2ACard, A2A_JACS_EXTENSION_URI,
    A2A_PROTOCOL_VERSION_04, A2A_PROTOCOL_VERSION_10,
};
#[cfg(feature = "jacs-crate")]
pub use agent::{Agent, EmailNamespace};
pub use client::{
    base_url_from_env, base_url_from_env_opt, HaiClient, HaiClientOptions, SseConnection,
    WsConnection, DEFAULT_BASE_URL, DEFAULT_DNS_RESOLVER, DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECS,
};
#[cfg(feature = "jacs-crate")]
pub use config::resolve_log_filter;
pub use config::{
    load_config, redacted_display, resolve_private_key_candidates, resolve_remote,
    resolve_storage_backend, resolve_storage_backend_label, AgentConfig, StorageConfigSummary,
    DEFAULT_LOG_FILTER,
};
#[cfg(feature = "jacs-crate")]
pub use document_store::{build_document_provider, build_document_provider_for_backend};
#[cfg(feature = "jacs-crate")]
pub use email::{
    // JACS email types re-exported for consumer convenience
    sign_email,
    verify_email,
    AttachmentEntry,
    BodyPartEntry,
    ContentVerificationResult,
    EmailSignatureHeaders,
    EmailSignaturePayload,
    JacsEmailMetadata,
    JacsEmailSignature,
    JacsEmailSignatureDocument,
    ParsedAttachment,
    ParsedBodyPart,
    ParsedEmailParts,
    SignedHeaderEntry,
};
pub use email_inline::*;
pub use error::{HaiError, Result};
#[cfg(feature = "agreements")]
pub use jacs::JacsAgreementProvider;
#[cfg(feature = "attestation")]
pub use jacs::JacsAttestationProvider;
#[cfg(feature = "conflict")]
pub use jacs::JacsConflictProvider;
#[cfg(feature = "jacs-crate")]
pub use jacs::{
    media_verify_result_to_json, media_verify_status_to_str, text_signature_status_to_str,
    verify_text_result_to_json, ExtractMediaOptions, JacsMediaProvider, MediaVerificationResult,
    MediaVerifyStatus, SignImageOptions, SignTextOptions, SignTextOutcome, SignedMedia,
    TextSignatureEntry, TextSignatureStatus, VerifyImageOptions, VerifyTextOptions,
    VerifyTextResult,
};
pub use jacs::{
    DocSummary, JacsAgentLifecycle, JacsBatchProvider, JacsDocumentProvider, JacsEmailProvider,
    JacsProvider, JacsVerificationProvider, NoopJacsProvider, SaveDocumentRequest, SaveIntent,
    StaticJacsProvider,
};
#[cfg(feature = "jacs-crate")]
pub use jacs_local::LocalJacsProvider;
pub use jacs_remote::{RemoteJacsProvider, RemoteJacsProviderOptions};
pub use types::*;
pub use verify::{
    generate_verify_link, generate_verify_link_hosted, MAX_VERIFY_DOCUMENT_BYTES,
    MAX_VERIFY_URL_LEN,
};

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) fn env_lock() -> MutexGuard<'static, ()> {
        match ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Create a real Ed25519 JACS agent in an isolated tempdir and return the
    /// tempdir guard plus the written `jacs.config.json` path. Shared by
    /// `document_store` and `jacs_remote` tests (real signing, no fakes).
    #[cfg(feature = "jacs-crate")]
    pub(crate) fn create_test_agent(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical tempdir");
        let config_path = base.join("jacs.config.json");
        let data_dir = base.join("jacs_data");
        let key_dir = base.join("jacs_keys");
        std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", "TestPass!123");
        crate::jacs_local::LocalJacsProvider::create_agent(jacs::simple::CreateAgentParams {
            name: name.to_string(),
            password: "TestPass!123".to_string(),
            config_path: config_path.to_string_lossy().into_owned(),
            data_directory: data_dir.to_string_lossy().into_owned(),
            key_directory: key_dir.to_string_lossy().into_owned(),
            algorithm: "ed25519".to_string(),
            default_storage: "fs".to_string(),
            ..jacs::simple::CreateAgentParams::default()
        })
        .expect("create agent");
        (dir, config_path)
    }
}
