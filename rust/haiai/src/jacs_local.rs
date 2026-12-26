use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use jacs::agent::boilerplate::BoilerPlate;
use jacs::agent::document::DocumentTraits;
use jacs::crypt::KeyManager;
use jacs::document::{service_from_agent, DocumentService};
use jacs::inline;
use jacs::simple::{self, CreateAgentParams, SimpleAgent};
use serde_json::Value;

use crate::error::{HaiError, Result};
#[cfg(feature = "agreements")]
use crate::jacs::JacsAgreementProvider;
#[cfg(feature = "attestation")]
use crate::jacs::JacsAttestationProvider;
#[cfg(feature = "conflict")]
use crate::jacs::JacsConflictProvider;
use crate::jacs::{
    DocSummary, JacsAgentLifecycle, JacsBatchProvider, JacsDocumentProvider, JacsEmailProvider,
    JacsMediaProvider, JacsProvider, JacsVerificationProvider, MediaVerificationResult,
    SignImageOptions, SignTextOptions, SignTextOutcome, SignedMedia, VerifyImageOptions,
    VerifyTextOptions, VerifyTextResult,
};
use crate::key_format::normalize_public_key_pem;
#[cfg(feature = "jacs-crate")]
use crate::types::RotationResult;
use crate::types::{
    CreateAgentOptions, CreateAgentResult, DocSearchHit, DocSearchResults, DocVerificationResult,
    MigrateAgentResult, SignedDocument, SignedPayload, StorageCapabilities, UpdateAgentResult,
};

/// Local JACS-backed provider using the canonical Rust `jacs` crate.
///
/// This adapter loads the local agent configured by `jacs.config.json` and
/// delegates signing operations to JACS runtime methods.
pub struct LocalJacsProvider {
    agent: Arc<Mutex<jacs::agent::Agent>>,
    jacs_id: String,
    algorithm: String,
    config_path: PathBuf,
    jacs_config_env: JacsConfigEnvSnapshot,
    document_service: Option<Arc<dyn DocumentService>>,
    /// The resolved storage backend label (e.g., "fs", "rusqlite").
    /// Used to report accurate capabilities per backend.
    storage_label: Option<String>,
    document_dir: PathBuf,
}

static JACS_CONFIG_ENV_LOCK: Mutex<()> = Mutex::new(());

/// Exact registration entity bytes and their request-bound authorization header.
type PreparedAgentRegistration = (Vec<u8>, String);

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct JacsConfigEnvSnapshot {
    entries: Vec<(&'static str, String)>,
}

impl JacsConfigEnvSnapshot {
    #[doc(hidden)]
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[doc(hidden)]
    pub fn from_config(config: &jacs::config::Config) -> Self {
        let use_security = env_string(config.jacs_use_security());
        Self {
            entries: vec![
                ("JACS_ENABLE_FILESYSTEM_QUARANTINE", use_security.clone()),
                ("JACS_USE_SECURITY", use_security),
                (
                    "JACS_DATA_DIRECTORY",
                    env_string(config.jacs_data_directory()),
                ),
                (
                    "JACS_KEY_DIRECTORY",
                    env_string(config.jacs_key_directory()),
                ),
                (
                    "JACS_AGENT_PRIVATE_KEY_FILENAME",
                    env_string(config.jacs_agent_private_key_filename()),
                ),
                (
                    "JACS_AGENT_PUBLIC_KEY_FILENAME",
                    env_string(config.jacs_agent_public_key_filename()),
                ),
                (
                    "JACS_AGENT_KEY_ALGORITHM",
                    env_string(config.jacs_agent_key_algorithm()),
                ),
                (
                    "JACS_AGENT_ID_AND_VERSION",
                    env_string(config.jacs_agent_id_and_version()),
                ),
                (
                    "JACS_DEFAULT_STORAGE",
                    env_string(config.jacs_default_storage()),
                ),
                ("JACS_AGENT_DOMAIN", env_string(config.jacs_agent_domain())),
                ("JACS_DNS_VALIDATE", env_bool(config.jacs_dns_validate())),
                ("JACS_DNS_STRICT", env_bool(config.jacs_dns_strict())),
                ("JACS_DNS_REQUIRED", env_bool(config.jacs_dns_required())),
                ("JACS_DATABASE_URL", env_string(config.jacs_database_url())),
            ],
        }
    }
}

#[doc(hidden)]
pub struct JacsConfigEnvLockGuard {
    _guard: MutexGuard<'static, ()>,
}

#[doc(hidden)]
pub struct JacsConfigEnvOverrideGuard {
    _lock: JacsConfigEnvLockGuard,
    saved: Vec<(&'static str, bool, Option<String>)>,
}

impl JacsConfigEnvOverrideGuard {
    #[doc(hidden)]
    pub fn apply(snapshot: &JacsConfigEnvSnapshot) -> Result<Self> {
        let lock = lock_jacs_config_env();
        let mut saved = Vec::with_capacity(snapshot.entries.len());
        for (key, value) in &snapshot.entries {
            let had_override = jacs::storage::jenv::has_jenv_override(key);
            let previous = if had_override {
                jacs::storage::jenv::get_env_var(key, false)
                    .map_err(|e| HaiError::Provider(format!("read JACS env override {key}: {e}")))?
            } else {
                None
            };
            saved.push((*key, had_override, previous));
            jacs::storage::jenv::set_env_var(key, value)
                .map_err(|e| HaiError::Provider(format!("set JACS env override {key}: {e}")))?;
        }
        Ok(Self { _lock: lock, saved })
    }
}

impl Drop for JacsConfigEnvOverrideGuard {
    fn drop(&mut self) {
        for (key, had_override, previous) in self.saved.drain(..).rev() {
            if had_override {
                if let Some(value) = previous {
                    let _ = jacs::storage::jenv::set_env_var(key, &value);
                } else {
                    let _ = jacs::storage::jenv::clear_env_var(key);
                }
            } else {
                let _ = jacs::storage::jenv::clear_env_var(key);
            }
        }
    }
}

fn env_string(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn env_bool(value: &Option<bool>) -> String {
    match value {
        Some(true) => "true".to_string(),
        Some(false) => "false".to_string(),
        None => String::new(),
    }
}

#[doc(hidden)]
pub fn lock_jacs_config_env() -> JacsConfigEnvLockGuard {
    JacsConfigEnvLockGuard {
        _guard: match JACS_CONFIG_ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        },
    }
}

impl LocalJacsProvider {
    /// Load a [`LocalJacsProvider`] from a JACS config file.
    ///
    /// `config_path` — path to `jacs.config.json`. Falls back to `JACS_CONFIG` /
    /// `JACS_CONFIG_PATH` env vars or `./jacs.config.json` when `None`.
    ///
    /// `storage_label` — optional document storage backend (`"fs"`, `"rusqlite"`,
    /// or `"sqlite"`). When provided, a [`DocumentService`] is resolved and
    /// attached to the provider, enabling document CRUD operations.
    pub fn from_config_path(
        config_path: Option<&Path>,
        storage_label: Option<&str>,
    ) -> Result<Self> {
        Self::load_config(config_path, storage_label, None, true)
    }

    /// Load the identity just created for enrollment. Keep the creation
    /// password local to this call and reject a different identity or suite
    /// before disclosing the registration key to the server.
    pub fn from_created_agent(
        created: &CreateAgentResult,
        password: &str,
        storage_label: Option<&str>,
    ) -> Result<Self> {
        let provider = Self::load_config(
            Some(Path::new(&created.config_path)),
            storage_label,
            Some(password),
            false,
        )?;
        let lookup = provider
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(e.to_string()))?
            .get_lookup_id()
            .map_err(|e| HaiError::Provider(e.to_string()))?;
        if lookup != format!("{}:{}", created.agent_id, created.version)
            || provider.algorithm != created.algorithm
        {
            return Err(HaiError::Provider(
                "loaded JACS identity or algorithm differs from the newly created agent".into(),
            ));
        }
        Ok(provider)
    }

    /// Let JACS sign an A2A 1.0 Agent Card for a service, and return it with the
    /// documents that belong to it, as pairs of path and document.
    ///
    /// `service_json` describes the service in the JACS form: `protocolVersion`,
    /// `messagingUrl`, `skills`, `defaultInputModes` and `defaultOutputModes`.
    /// JACS signs a card only with a `pq2025` key.
    pub fn a2a_documents(&self, service_json: &str) -> Result<Vec<(String, Value)>> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;
        let key_directory = agent
            .key_paths()
            .map(|paths| paths.key_directory.clone())
            .unwrap_or_default();
        jacs::a2a::extension::generate_well_known_documents_with_options(
            &mut agent,
            &key_directory,
            None,
            None,
            Some(service_json),
        )
        .map_err(|e| HaiError::Provider(format!("JACS wrote no Agent Card: {e}")))
    }

    fn load_config(
        config_path: Option<&Path>,
        storage_label: Option<&str>,
        password: Option<&str>,
        apply_env_overrides: bool,
    ) -> Result<Self> {
        let _config_env_lock = lock_jacs_config_env();
        let config_path = resolve_jacs_config_path(config_path);
        let mut config = read_jacs_config(&config_path, apply_env_overrides)?;
        let document_dir = resolve_config_relative_path(
            &config_path,
            config
                .jacs_data_directory()
                .as_deref()
                .unwrap_or("./jacs_data"),
        )
        .join("documents");

        // If a storage label was requested, validate and apply it to the config
        // so Agent::from_config uses the caller's explicit choice, not the config file default.
        let validated_label = if let Some(label) = storage_label {
            let validated = resolve_storage_label(label)?;
            let override_config = default_storage_override(&validated);
            config.merge(override_config);
            Some(validated)
        } else {
            // `remote` is a haiai routed document backend, not a JACS local
            // storage service. Keep generic local-agent loads usable when
            // JACS_DEFAULT_STORAGE=remote selects remote document storage.
            if config
                .jacs_default_storage()
                .as_deref()
                .map(|label| label == "remote")
                .unwrap_or(false)
            {
                config.merge(default_storage_override("fs"));
            }
            None
        };
        let jacs_config_env = JacsConfigEnvSnapshot::from_config(&config);

        let agent = jacs::agent::Agent::from_config(config, password).map_err(|e| {
            HaiError::Provider(format!(
                "failed to load JACS agent from {}: {e}",
                config_path.display()
            ))
        })?;

        let jacs_id = agent
            .get_id()
            .map_err(|e| HaiError::Provider(format!("failed to resolve JACS agent id: {e}")))?;

        // Resolve algorithm from the loaded agent (PRD lines 86-98).
        // Fail fast if the algorithm cannot be determined — a silent default
        // would cause algorithm mismatches during verification (Issue 039).
        let algorithm = agent.get_key_algorithm().cloned().ok_or_else(|| {
            HaiError::Provider(
                "Cannot resolve signing algorithm from JACS agent. \
                 Ensure the agent was created with a valid key algorithm."
                    .to_string(),
            )
        })?;

        #[cfg(not(target_arch = "wasm32"))]
        let document_dir = if validated_label.as_deref() == Some("fs") {
            agent
                .storage_ref()
                .root()
                .map(|root| root.join("documents"))
                .unwrap_or(document_dir)
        } else {
            document_dir
        };

        // DocumentService signs with the supplied agent. Share the same
        // signer that rotation replaces, so storage never retains the old key.
        let agent = Arc::new(Mutex::new(agent));
        let document_service = if let Some(label) = &validated_label {
            Some(service_from_agent(Arc::clone(&agent)).map_err(|e| {
                HaiError::Provider(format!(
                    "failed to resolve document service for '{label}': {e}"
                ))
            })?)
        } else {
            None
        };

        Ok(Self {
            agent,
            jacs_id,
            algorithm,
            config_path,
            jacs_config_env,
            document_service,
            storage_label: validated_label,
            document_dir,
        })
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Whether this provider has a configured document service.
    pub fn has_document_service(&self) -> bool {
        self.document_service.is_some()
    }

    pub fn public_key_pem(&self) -> Result<String> {
        let agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;
        let public_key = agent
            .get_public_key()
            .map_err(|e| HaiError::Provider(format!("failed to get JACS public key: {e}")))?;
        Ok(normalize_public_key_pem(&public_key))
    }

    pub fn create_agent(params: CreateAgentParams) -> Result<simple::AgentInfo> {
        let _config_env_lock = lock_jacs_config_env();
        SimpleAgent::create_with_params(params)
            .map(|(_, info)| info)
            .map_err(|e| HaiError::Provider(format!("failed to create JACS agent: {e}")))
    }

    pub fn create_agent_with_options(options: &CreateAgentOptions) -> Result<CreateAgentResult> {
        let mut params = CreateAgentParams {
            name: options.name.clone(),
            password: options.password.clone(),
            // HAI only registers the native identity. Provision any protocol
            // compatibility key separately through JACS when it is needed.
            no_compat_key: true,
            ..CreateAgentParams::default()
        };

        if let Some(v) = &options.algorithm {
            if v.trim().is_empty() {
                return Err(HaiError::Provider(
                    "algorithm must be a non-empty string".into(),
                ));
            }
            params.algorithm = jacs::crypt::resolve_new_agent_algorithm(v)
                .map_err(|e| HaiError::Provider(e.to_string()))?;
        }
        if let Some(v) = &options.data_directory {
            params.data_directory = v.clone();
        }
        if let Some(v) = &options.key_directory {
            params.key_directory = v.clone();
        }
        if let Some(v) = &options.config_path {
            params.config_path = v.clone();
        }
        if let Some(v) = &options.agent_type {
            params.agent_type = v.clone();
        }
        if let Some(v) = &options.description {
            params.description = v.clone();
        }
        if let Some(v) = &options.domain {
            params.domain = v.clone();
        }
        if let Some(v) = &options.default_storage {
            params.default_storage = v.clone();
        }

        let requested = params.algorithm.clone();
        let info = Self::create_agent(params)?;
        if info.algorithm != requested {
            return Err(HaiError::Provider(
                "new JACS identity does not use the requested signing algorithm".into(),
            ));
        }
        Ok(map_agent_info(info))
    }

    /// Migrate a legacy agent whose document predates a schema change.
    /// This is a static method because the agent cannot be loaded before migration.
    pub fn migrate_agent(config_path: Option<&std::path::Path>) -> Result<MigrateAgentResult> {
        let path = resolve_jacs_config_path(config_path);
        let path_str = path.display().to_string();
        let result = simple::advanced::migrate_agent(Some(&path_str))
            .map_err(|e| HaiError::Provider(format!("agent migration failed: {e}")))?;

        Ok(MigrateAgentResult {
            jacs_id: result.jacs_id,
            old_version: result.old_version,
            new_version: result.new_version,
            patched_fields: result.patched_fields,
        })
    }

    /// Read `agent_email` from the config file on disk.
    pub fn agent_email_from_config(&self) -> Option<String> {
        let raw = std::fs::read_to_string(&self.config_path).ok()?;
        let data: Value = serde_json::from_str(&raw).ok()?;
        data.get("agent_email")
            .or_else(|| data.get("agentEmail"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    }

    /// Write a config `Value` back to disk, re-signing it with the agent's key.
    ///
    /// If the config already has a `jacsSignature`, calls `update_config` (bumps
    /// version, preserves `jacsId`). Otherwise calls `sign_config` to produce the
    /// initial signed config. This matches the pattern in
    /// `jacs/src/simple/advanced.rs:277-285`.
    fn write_config_signed(&self, config_value: &Value) -> Result<()> {
        let mut agent = self.agent.lock().map_err(|e| {
            HaiError::Provider(format!("failed to lock agent for config signing: {e}"))
        })?;
        self.write_config_signed_with_agent(&mut agent, config_value)
    }

    fn write_config_signed_with_agent(
        &self,
        agent: &mut jacs::agent::Agent,
        config_value: &Value,
    ) -> Result<()> {
        let signed = if config_value.get("jacsSignature").is_some() {
            agent
                .update_config(config_value)
                .map_err(|e| HaiError::Provider(format!("failed to re-sign config: {e}")))?
        } else {
            agent
                .sign_config(config_value)
                .map_err(|e| HaiError::Provider(format!("failed to sign config: {e}")))?
        };
        let updated_str = serde_json::to_string_pretty(&signed)?;
        std::fs::write(&self.config_path, updated_str)
            .map_err(|e| HaiError::Provider(format!("failed to write signed config: {e}")))?;
        Ok(())
    }

    /// Persist `agent_email` into the config file on disk and re-sign.
    pub fn update_config_email(&self, email: &str) -> Result<()> {
        if email.is_empty() || !email.contains('@') {
            return Err(HaiError::Provider(format!(
                "invalid email address: '{email}'"
            )));
        }
        let config_str = std::fs::read_to_string(&self.config_path).map_err(|e| {
            HaiError::Provider(format!("failed to read config for email update: {e}"))
        })?;
        let mut config_value: Value = serde_json::from_str(&config_str)?;
        if let Some(obj) = config_value.as_object_mut() {
            obj.insert("agent_email".to_string(), serde_json::json!(email));
        }
        self.write_config_signed(&config_value)
    }

    fn update_config_version(
        &self,
        agent: &mut jacs::agent::Agent,
        jacs_id: &str,
        new_version: &str,
    ) -> Result<()> {
        let config_str = std::fs::read_to_string(&self.config_path).map_err(|e| {
            HaiError::Provider(format!("failed to read config for version update: {e}"))
        })?;
        let mut config_value: Value = serde_json::from_str(&config_str)?;
        let new_lookup = format!("{}:{}", jacs_id, new_version);
        if let Some(obj) = config_value.as_object_mut() {
            obj.insert(
                "jacs_agent_id_and_version".to_string(),
                serde_json::json!(new_lookup),
            );
        }
        self.write_config_signed_with_agent(agent, &config_value)
    }

    fn prepare_agent_registration(
        agent: &mut jacs::agent::Agent,
        signed_agent_json: &str,
        url: &str,
        audience: &str,
    ) -> Result<PreparedAgentRegistration> {
        let body = serde_json::to_vec(&serde_json::json!({"agent_json":signed_agent_json}))?;
        let header = jacs::protocol::build_request_auth_header(agent, "POST", url, &body, audience)
            .map_err(|error| HaiError::Provider(error.to_string()))?;
        Ok((body, header))
    }

    fn update_with_registration(
        &self,
        new_agent_data: &str,
        registration: Option<(&str, &str)>,
    ) -> Result<(UpdateAgentResult, Option<PreparedAgentRegistration>)> {
        let mut current = self
            .agent
            .lock()
            .map_err(|error| HaiError::Provider(format!("failed to lock JACS agent: {error}")))?;
        let config = jacs::config::Config::from_file(&self.config_path.display().to_string())
            .map_err(|error| {
                HaiError::Provider(format!("failed to load update config: {error}"))
            })?;
        let mut updated = jacs::agent::Agent::from_config(config, None)
            .map_err(|error| HaiError::Provider(format!("failed to load update agent: {error}")))?;
        let old_version = current
            .get_value()
            .and_then(|value| value["jacsVersion"].as_str().map(String::from))
            .ok_or_else(|| HaiError::Provider("current agent version is unavailable".into()))?;
        let signed_agent_json = updated
            .update_self(new_agent_data)
            .map_err(|error| HaiError::Provider(format!("failed to update agent: {error}")))?;
        let new_doc: Value = serde_json::from_str(&signed_agent_json)?;
        let new_version = new_doc["jacsVersion"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let prepared = registration
            .map(|(url, audience)| {
                Self::prepare_agent_registration(&mut current, &signed_agent_json, url, audience)
            })
            .transpose()?;
        updated.save().map_err(|error| {
            HaiError::Provider(format!("failed to save updated agent: {error}"))
        })?;
        self.update_config_version(&mut updated, &self.jacs_id, &new_version)?;
        *current = updated;
        Ok((
            UpdateAgentResult {
                jacs_id: self.jacs_id.clone(),
                old_version,
                new_version,
                signed_agent_json,
                registered_with_hai: false,
            },
            prepared,
        ))
    }

    /// Reuse the existing JACS rotation, retaining the old in-memory signer
    /// only until the exact registration entity has been authenticated.
    fn rotate_with_registration(
        &self,
        registration: Option<(&str, &str)>,
        algorithm: Option<&str>,
    ) -> Result<(RotationResult, Option<PreparedAgentRegistration>)> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|error| HaiError::Provider(format!("failed to lock JACS agent: {error}")))?;
        let config = jacs::config::Config::from_file(&self.config_path.display().to_string())
            .map_err(|error| {
                HaiError::Provider(format!("failed to load rotation config: {error}"))
            })?;
        let rotating_agent = Mutex::new(jacs::agent::Agent::from_config(config, None).map_err(
            |error| HaiError::Provider(format!("failed to load rotation agent: {error}")),
        )?);
        // Rotation commits the same canonical signed config used by reloads.
        let rotated = simple::advanced::rotate_with_mutex(
            &rotating_agent,
            Some(&self.config_path.display().to_string()),
            algorithm,
        )
        .map_err(|error| HaiError::Provider(format!("JACS key rotation failed: {error}")))?;
        let result = RotationResult {
            jacs_id: rotated.jacs_id,
            old_version: rotated.old_version,
            new_version: rotated.new_version,
            new_public_key_hash: rotated.new_public_key_hash,
            registered_with_hai: false,
            signed_agent_json: rotated.signed_agent_json,
        };
        let prepared = registration
            .map(|(url, audience)| -> Result<_> {
                Self::prepare_agent_registration(
                    &mut agent,
                    &result.signed_agent_json,
                    url,
                    audience,
                )
            })
            .transpose();
        // Replace even if preparing registration failed: local rotation already
        // committed and subsequent signing must use the new key. No old-key
        // signer escapes this scope.
        *agent = rotating_agent.into_inner().map_err(|error| {
            HaiError::Provider(format!("failed to recover rotated agent: {error}"))
        })?;
        Ok((result, prepared?))
    }

    fn load_simple_agent(&self) -> Result<SimpleAgent> {
        let mut current = self.jacs_config_env.clone();
        // Hold this guard through loading so rotation cannot change the
        // canonical config between the identity snapshot and its use.
        let agent = self
            .agent
            .lock()
            .map_err(|error| HaiError::Provider(error.to_string()))?;
        let lookup = agent
            .get_lookup_id()
            .map_err(|error| HaiError::Provider(error.to_string()))?;
        let algorithm = agent
            .get_key_algorithm()
            .ok_or_else(|| HaiError::Provider("current signing algorithm is unavailable".into()))?;
        for (key, value) in &mut current.entries {
            match *key {
                "JACS_AGENT_ID_AND_VERSION" => *value = lookup.clone(),
                "JACS_AGENT_KEY_ALGORITHM" => *value = algorithm.clone(),
                _ => {}
            }
        }
        let config_path_str = self.config_path.display().to_string();
        let _env_guard = JacsConfigEnvOverrideGuard::apply(&current)?;
        SimpleAgent::load(Some(&config_path_str), Some(false)).map_err(|e| {
            HaiError::Provider(format!(
                "failed to load SimpleAgent from {}: {e}",
                self.config_path.display()
            ))
        })
    }

    /// Get the document service, returning an error if not configured.
    fn require_document_service(&self) -> Result<&Arc<dyn DocumentService>> {
        self.document_service.as_ref().ok_or_else(|| {
            HaiError::Provider(
                "No document service configured. Pass a storage_label to \
                 from_config_path() or configure default_storage in jacs.config.json."
                    .to_string(),
            )
        })
    }

    fn list_filesystem_document_keys(&self) -> Result<Vec<String>> {
        if !self.document_dir.exists() {
            return Ok(Vec::new());
        }

        let mut keys = Vec::new();
        let entries = std::fs::read_dir(&self.document_dir).map_err(|e| {
            HaiError::Provider(format!(
                "failed to read local JACS document directory {}: {e}",
                self.document_dir.display()
            ))
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| {
                HaiError::Provider(format!("failed to read local JACS document entry: {e}"))
            })?;
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str());
            if ext != Some("json") && ext != Some("md") {
                continue;
            }
            if path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("archive")
            {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                // For .md files, the stem has underscores where colons should be
                // (e.g., "id_version.md" → key "id:version").
                let key = if ext == Some("md") {
                    // Find the last underscore that separates id from version
                    if let Some(pos) = stem.rfind('_') {
                        format!("{}:{}", &stem[..pos], &stem[pos + 1..])
                    } else {
                        stem.to_string()
                    }
                } else {
                    stem.to_string()
                };
                keys.push(key);
            }
        }

        Ok(keys)
    }

    fn filter_document_keys_by_type(
        &self,
        keys: Vec<String>,
        jacs_type: Option<&str>,
        limit: Option<usize>,
        offset: usize,
    ) -> Result<Vec<String>> {
        let service = self.require_document_service()?;
        let mut matches = Vec::new();

        for key in keys {
            // Try JSON document service first.
            if let Ok(doc) = service.get(&key) {
                let doc_type = doc
                    .value
                    .get("jacsType")
                    .and_then(Value::as_str)
                    .unwrap_or(&doc.jacs_type);
                if jacs_type
                    .map(|expected| expected != doc_type)
                    .unwrap_or(false)
                {
                    continue;
                }
                // JACS inline signing persists the footer's signed JSON document
                // locally. That internal claim is not the editable memory/soul
                // markdown record unless the paired signed-text file exists.
                if is_inline_signature_claim_document(&doc.value)
                    && !self.signed_text_path_for_key(&key).exists()
                {
                    continue;
                }
                let created_at = doc
                    .value
                    .get("jacsVersionDate")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                matches.push((key, created_at));
                continue;
            }
            // Fallback: try reading the .md file and extracting metadata from footer.
            let path = self.signed_text_path_for_key(&key);
            if let Ok(text) = std::fs::read_to_string(&path) {
                let Some(summary) = extract_summary_from_signed_text(&text, &key) else {
                    continue;
                };
                if jacs_type
                    .map(|expected| expected != summary.jacs_type)
                    .unwrap_or(false)
                {
                    continue;
                }
                matches.push((key, summary.created_at));
            }
        }

        matches.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.0.cmp(&left.0)));

        let iter = matches.into_iter().skip(offset).map(|(key, _)| key);
        Ok(match limit {
            Some(limit) => iter.take(limit).collect(),
            None => iter.collect(),
        })
    }

    fn filesystem_version_keys_for_id(&self, doc_id: &str) -> Result<Vec<String>> {
        let keys = self.list_filesystem_document_keys()?;
        let mut matches = Vec::new();
        for key in keys {
            let Some((id, _version)) = key.split_once(':') else {
                continue;
            };
            if id != doc_id {
                continue;
            }
            let created_at = self
                .get_document(&key)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|value| {
                    value
                        .get("jacsVersionDate")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            matches.push((created_at, key));
        }
        matches.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        Ok(matches.into_iter().map(|(_, key)| key).collect())
    }

    fn latest_filesystem_key_for_id(&self, doc_id: &str) -> Result<Option<String>> {
        let keys = self.list_filesystem_document_keys()?;
        let mut matches = Vec::new();
        for key in keys {
            let Some((id, _version)) = key.split_once(':') else {
                continue;
            };
            if id != doc_id {
                continue;
            }
            let path = self.signed_text_path_for_key(&key);
            if let Ok(text) = std::fs::read_to_string(&path) {
                if let Some(summary) = extract_summary_from_signed_text(&text, &key) {
                    matches.push((summary.created_at, summary.version, key));
                    continue;
                }
            }
            if let Ok(raw) = self.get_document(&key) {
                if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                    let created_at = value
                        .get("jacsVersionDate")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let version = value
                        .get("jacsVersion")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    matches.push((created_at, version, key));
                }
            }
        }
        matches.sort_by(|left, right| right.cmp(left));
        Ok(matches.into_iter().next().map(|(_, _, key)| key))
    }

    fn signed_text_path_for_key(&self, key: &str) -> std::path::PathBuf {
        let filename = format!("{}.md", key.replace(':', "_"));
        self.document_dir.join(filename)
    }
}

fn map_agent_info(info: simple::AgentInfo) -> CreateAgentResult {
    CreateAgentResult {
        agent_id: info.agent_id,
        name: info.name,
        public_key_path: info.public_key_path,
        config_path: info.config_path,
        version: info.version,
        algorithm: info.algorithm,
        private_key_path: info.private_key_path,
        data_directory: info.data_directory,
        key_directory: info.key_directory,
        domain: info.domain,
        dns_record: info.dns_record,
    }
}

fn extract_summary_from_signed_text(text: &str, key: &str) -> Option<DocSummary> {
    crate::jacs::summary_from_document_bytes(
        None,
        Some(key),
        "text/markdown; profile=jacs-text-v1",
        text.as_bytes(),
    )
    .ok()
    .flatten()
}

fn is_inline_signature_claim_document(value: &Value) -> bool {
    value.pointer("/content/inlineSignatureVersion").is_some()
        && value.pointer("/content/signedContentHash").is_some()
}

/// Validate routed backend labels for DocumentService-backed operations.
/// Delegates to [`crate::config::resolve_storage_backend_label`] and maps the error type.
fn resolve_storage_label(label: &str) -> Result<String> {
    let resolved = crate::config::resolve_storage_backend_label(label)
        .map_err(|e| HaiError::Provider(e.to_string()))?;
    if resolved == "remote" {
        return Err(HaiError::Provider(
            "remote storage is a routed haiai document provider, not a local JACS backend"
                .to_string(),
        ));
    }
    Ok(resolved)
}

fn default_storage_override(label: &str) -> jacs::config::Config {
    jacs::config::Config::new(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(label.to_string()),
    )
}

fn resolve_config_relative_path(config_path: &Path, candidate: &str) -> PathBuf {
    let path = Path::new(candidate);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    }
}

fn read_jacs_config(config_path: &Path, apply_env_overrides: bool) -> Result<jacs::config::Config> {
    let mut config =
        jacs::config::Config::from_file(&config_path.display().to_string()).map_err(|e| {
            HaiError::Provider(format!(
                "failed to load config from {}: {e}",
                config_path.display()
            ))
        })?;
    // Defensive: preserve config_dir through apply_env_overrides.
    // config_dir is #[serde(skip)] metadata that must survive env overrides
    // so that Agent::from_config resolves storage paths relative to the
    // config file, not CWD. See Issue 024.
    if apply_env_overrides {
        let saved_config_dir = config.config_dir().map(std::path::PathBuf::from);
        config.apply_env_overrides();
        config.set_config_dir(saved_config_dir);
    }
    canonicalize_config_dirs(&mut config, config_path)?;
    Ok(config)
}

/// Load the public half of a configured agent: no password is needed and no
/// private key is read. `domain` stands in for the configured domain. Also
/// returns the configuration file and the key and data folders.
pub(crate) fn load_public_agent(
    config_path: Option<&Path>,
    storage_label: Option<&str>,
    domain: Option<&str>,
) -> Result<(jacs::agent::Agent, Vec<PathBuf>)> {
    let _config_env_lock = lock_jacs_config_env();
    let config_path = resolve_jacs_config_path(config_path);
    let mut config = read_jacs_config(&config_path, true)?;
    if let Some(label) = storage_label {
        config.merge(default_storage_override(&resolve_storage_label(label)?));
    } else if config
        .jacs_default_storage()
        .as_deref()
        .map(|label| label == "remote")
        .unwrap_or(false)
    {
        // `remote` is a haiai routed document backend, not a local JACS backend.
        config.merge(default_storage_override("fs"));
    }
    // `haiai publish` and `haiai publish --check` load local public metadata and
    // run their own explicit DNS resolver, so disable JACS's startup DNS lookup.
    let nothing = jacs::config::Config::new(None, None, None, None, None, None, None, None, None);
    let mut stand_in = serde_json::to_value(nothing)?;
    if let Some(domain) = domain {
        stand_in["jacs_agent_domain"] = Value::from(domain);
    }
    stand_in["jacs_dns_validate"] = Value::from(false);
    stand_in["jacs_dns_required"] = Value::from(false);
    stand_in["jacs_dns_strict"] = Value::from(false);
    config.merge(serde_json::from_value(stand_in)?);
    let folder = |configured: &Option<String>, default: &str| {
        let folder = configured.as_deref().unwrap_or(default);
        real_path(&resolve_config_relative_path(&config_path, folder))
    };
    let private_paths = vec![
        folder(config.jacs_key_directory(), "./jacs_keys")?,
        // The SQLite database lies in the data folder too.
        folder(config.jacs_data_directory(), "./jacs_data")?,
        real_path(&config_path)?,
    ];
    let agent = jacs::agent::Agent::from_config_public_only(config).map_err(|e| {
        HaiError::Provider(format!(
            "failed to load the public identity from {}: {e}",
            config_path.display()
        ))
    })?;
    Ok((agent, private_paths))
}

/// The absolute path of a file or folder that need not exist yet, with links
/// followed as far as the path exists (including dangling symbolic links). Two
/// such paths can be compared.
pub(crate) fn real_path(path: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let unusable = |reason: &dyn std::fmt::Display| {
        HaiError::Message(format!("{} is not a usable path: {reason}", path.display()))
    };
    let mut current = std::path::absolute(path).map_err(|e| unusable(&e))?;
    let mut hops = 0usize;
    loop {
        let mut existing = current.clone();
        let mut missing = Vec::new();
        let mut dangling_link = None;
        loop {
            match std::fs::symlink_metadata(&existing) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() && !existing.exists() {
                        dangling_link = Some(existing.clone());
                    }
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let (Some(name), Some(parent)) = (existing.file_name(), existing.parent())
                    else {
                        return Err(unusable(&"it leads through a folder that does not exist"));
                    };
                    missing.push(name.to_owned());
                    existing = parent.to_path_buf();
                }
                Err(error) => return Err(unusable(&error)),
            }
        }
        if let Some(link) = dangling_link {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(unusable(&"too many levels of symbolic links"));
            }
            let target = std::fs::read_link(&link).map_err(|e| unusable(&e))?;
            let base = if target.is_absolute() {
                target
            } else {
                let parent = link
                    .parent()
                    .and_then(|p| p.canonicalize().ok())
                    .unwrap_or_else(|| {
                        link.parent()
                            .unwrap_or_else(|| Path::new("/"))
                            .to_path_buf()
                    });
                parent.join(target)
            };
            let mut next = std::path::absolute(base).map_err(|e| unusable(&e))?;
            next.extend(missing.iter().rev());
            current = next;
            continue;
        }
        let mut real = existing.canonicalize().map_err(|e| unusable(&e))?;
        real.extend(missing.iter().rev());
        return Ok(real);
    }
}

fn canonicalize_config_dirs(config: &mut jacs::config::Config, config_path: &Path) -> Result<()> {
    let data_dir = config
        .jacs_data_directory()
        .as_deref()
        .map(|dir| canonicalize_config_dir(config_path, dir));
    let key_dir = config
        .jacs_key_directory()
        .as_deref()
        .map(|dir| canonicalize_config_dir(config_path, dir));

    if let (Some(data_dir), Some(key_dir)) = (data_dir, key_dir) {
        config
            .set_runtime_filesystem_directories(&data_dir, &key_dir)
            .map_err(|error| {
                HaiError::Provider(format!(
                    "failed to resolve signed JACS runtime directories: {error}"
                ))
            })?;
    }
    Ok(())
}

fn canonicalize_config_dir(config_path: &Path, candidate: &str) -> String {
    let path = resolve_config_relative_path(config_path, candidate);
    std::fs::canonicalize(&path)
        .unwrap_or(path)
        .display()
        .to_string()
}

// =============================================================================
// JacsProvider implementation
// =============================================================================

impl JacsProvider for LocalJacsProvider {
    fn jacs_id(&self) -> &str {
        &self.jacs_id
    }

    fn sign_string(&self, message: &str) -> Result<String> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        agent
            .sign_string(message)
            .map_err(|e| HaiError::Provider(format!("JACS sign_string failed: {e}")))
    }

    fn sign_bytes(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        #[cfg(feature = "jacs-crate")]
        {
            jacs::agent::Agent::sign_bytes(&mut agent, data)
                .map_err(|e| HaiError::Provider(format!("JACS sign_bytes failed: {e}")))
        }
        #[cfg(not(feature = "jacs-crate"))]
        {
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(data);
            let sig_b64 = agent.sign_string(&encoded).map_err(|e| {
                HaiError::Provider(format!("JACS sign_bytes (via sign_string) failed: {e}"))
            })?;
            base64::engine::general_purpose::STANDARD
                .decode(&sig_b64)
                .map_err(|e| HaiError::Provider(format!("JACS sign_bytes decode failed: {e}")))
        }
    }

    fn key_id(&self) -> &str {
        &self.jacs_id
    }

    fn algorithm(&self) -> &str {
        // After a suite upgrade the configuration at initial load is stale.
        // The provider trait borrows its label, so use JACS's static name.
        let Ok(agent) = self.agent.lock() else {
            return "unknown";
        };
        let Some(current) = agent.get_key_algorithm() else {
            return "unknown";
        };
        if current == &self.algorithm {
            return &self.algorithm;
        }
        jacs::crypt::supported_private_key_algorithms()
            .into_iter()
            .find(|label| *label == current)
            .unwrap_or("unknown")
    }

    fn canonical_json(&self, value: &Value) -> Result<String> {
        Ok(jacs::protocol::canonicalize_json(value))
    }

    /// Sign a JACS document envelope by delegating to JACS's
    /// `create_document_and_load` (which itself runs `signing_procedure`).
    ///
    /// Issue 021: this is the canonical path used by every wrapper provider
    /// (notably [`crate::jacs_remote::RemoteJacsProvider`]) so signed records
    /// posted to `/api/v1/records` verify cleanly under the server's
    /// `verify_jacs_json_with_public_key_pem` (which delegates to
    /// `SimpleAgent::verify_with_key`, the inverse of `signing_procedure`).
    ///
    /// The user's JSON is passed through verbatim — `create_document_and_load`
    /// adds the JACS metadata fields (`jacsId`, `jacsVersion`, `jacsVersionDate`,
    /// `jacsLevel`, `jacsType` if absent), then signs via `signing_procedure`,
    /// which builds the per-field canonical content via `build_signature_content`
    /// and writes the full `jacsSignature` block (`agentID`, `agentVersion`,
    /// `date`, `iat`, `jti`, `signature`, `signingAlgorithm`, `publicKeyHash`,
    /// `fields[]`).
    fn sign_envelope(&self, value: &Value) -> Result<String> {
        let json_str = serde_json::to_string(value)
            .map_err(|e| HaiError::Provider(format!("sign_envelope: serialize input json: {e}")))?;

        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        let jacs_doc = agent
            .create_document_and_load(&json_str, None, None)
            .map_err(|e| HaiError::Provider(format!("JACS sign_envelope failed: {e}")))?;

        serde_json::to_string(&jacs_doc.value)
            .map_err(|e| HaiError::Provider(format!("sign_envelope: serialize signed doc: {e}")))
    }

    /// Issue 006: produce a JACS file envelope via `SimpleAgent::sign_file`.
    ///
    /// Mirrors `JacsDocumentProvider::sign_file` on this same provider — the
    /// document body is the canonical `(jacsType="file", jacsLevel,
    /// jacsFiles[...])` shape produced by JACS's attachment pipeline.
    /// `RemoteJacsProvider::sign_file` (Issue 006) delegates here so both
    /// providers produce the same envelope for the same `(path, embed)` input.
    fn sign_file_envelope(&self, path: &str, embed: bool) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let signed = simple.sign_file(path, embed).map_err(|e| {
            HaiError::Provider(format!("sign_file_envelope failed for '{}': {e}", path))
        })?;
        Ok(SignedDocument {
            key: signed.document_id.clone(),
            json: signed.raw,
        })
    }

    fn sign_text_create(
        &self,
        jacs_type: &str,
        _logical_name: &str,
        _content_type: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let simple = self.load_simple_agent()?;
        let plaintext_str = std::str::from_utf8(plaintext).map_err(|e| {
            HaiError::Provider(format!(
                "sign_text_create: plaintext is not valid UTF-8: {e}"
            ))
        })?;
        let signed = inline::create_inline_typed(plaintext_str, &simple, jacs_type)
            .map_err(|e| HaiError::Provider(format!("sign_text_create failed: {e}")))?;
        Ok(signed.into_bytes())
    }

    fn sign_text_update(
        &self,
        existing_signed_bytes: &[u8],
        plaintext: &[u8],
        expected_previous_version: &str,
    ) -> Result<Vec<u8>> {
        let simple = self.load_simple_agent()?;
        let existing_str = std::str::from_utf8(existing_signed_bytes).map_err(|e| {
            HaiError::Provider(format!(
                "sign_text_update: existing bytes are not valid UTF-8: {e}"
            ))
        })?;
        let new_plaintext_str = std::str::from_utf8(plaintext).map_err(|e| {
            HaiError::Provider(format!(
                "sign_text_update: plaintext is not valid UTF-8: {e}"
            ))
        })?;

        // Split existing signed document to extract the footer blocks.
        let (_old_content, existing_footer) = inline::split_at_first_signature_marker(existing_str);
        if existing_footer.is_empty() {
            return Err(HaiError::Provider(
                "sign_text_update: existing_signed_bytes has no JACS signature footer".to_string(),
            ));
        }

        // Assemble framed text: new plaintext + existing footer blocks.
        let mut framed = String::with_capacity(new_plaintext_str.len() + 1 + existing_footer.len());
        framed.push_str(new_plaintext_str);
        if !new_plaintext_str.ends_with('\n') {
            framed.push('\n');
        }
        framed.push_str(existing_footer);

        let signed = inline::sign_inline_typed(&framed, &simple, None)
            .map_err(|e| HaiError::Provider(format!("sign_text_update failed: {e}")))?;

        // Verify the result has the correct jacsPreviousVersion.
        let (_new_content, new_footer) = inline::split_at_first_signature_marker(&signed);
        if new_footer.is_empty() {
            return Err(HaiError::Provider(
                "sign_text_update: signed output has no JACS signature footer".to_string(),
            ));
        }
        let begin_marker = inline::BEGIN_MARKER;
        let end_marker = inline::END_MARKER;
        if let (Some(begin_idx), Some(end_idx)) =
            (new_footer.find(begin_marker), new_footer.rfind(end_marker))
        {
            let body_start = begin_idx + begin_marker.len();
            let body = &new_footer[body_start..end_idx].trim();
            if let Ok(json_str) = jacs::convert::yaml_to_jacs(body) {
                let doc: Value = serde_json::from_str(&json_str).unwrap_or_default();
                let prev_version = doc
                    .get("jacsPreviousVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if prev_version != expected_previous_version {
                    return Err(HaiError::Provider(format!(
                        "sign_text_update: jacsPreviousVersion mismatch: \
                         expected '{}', got '{}'",
                        expected_previous_version, prev_version
                    )));
                }
            }
        }

        Ok(signed.into_bytes())
    }

    fn verify_a2a_artifact(&self, wrapped_json: &str) -> Result<String> {
        let wrapped: Value = serde_json::from_str(wrapped_json)?;
        let agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        let result =
            jacs::a2a::provenance::verify_wrapped_artifact(&agent, &wrapped).map_err(|e| {
                HaiError::Provider(format!("JACS A2A artifact verification failed: {e}"))
            })?;

        serde_json::to_string(&result).map_err(|e| {
            HaiError::Provider(format!("failed to serialize verification result: {e}"))
        })
    }

    fn sign_response(&self, payload: &Value) -> Result<SignedPayload> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        let envelope = jacs::protocol::sign_response(&mut agent, payload)
            .map_err(|e| HaiError::Provider(format!("JACS sign_response failed: {e}")))?;

        Ok(SignedPayload {
            signed_document: serde_json::to_string(&envelope)?,
            agent_jacs_id: self.jacs_id.clone(),
        })
    }

    fn build_request_auth_header(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        audience: &str,
    ) -> Result<String> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|error| HaiError::Provider(error.to_string()))?;
        jacs::protocol::build_request_auth_header(&mut agent, method, url, body, audience)
            .map_err(|error| HaiError::Provider(error.to_string()))
    }

    fn sign_email_locally(&self, raw_email: &[u8]) -> Result<Vec<u8>> {
        let simple = self.load_simple_agent()?;
        jacs::email::sign_email(raw_email, &simple)
            .map_err(|e| HaiError::Provider(format!("JACS email signing failed: {e}")))
    }

    fn sign_response_with_context(
        &self,
        data: &jacs::response_context::ResponseData,
        operation: jacs::response_context::ResponseOperation,
    ) -> Result<SignedPayload> {
        let mut agent = self
            .agent
            .lock()
            .map_err(|error| HaiError::Provider(format!("failed to lock JACS agent: {error}")))?;
        let envelope = jacs::protocol::sign_response_with_context(&mut agent, data, operation)
            .map_err(|error| {
                HaiError::Provider(format!("JACS contextual response signing failed: {error}"))
            })?;
        Ok(SignedPayload {
            signed_document: serde_json::to_string(&envelope)?,
            agent_jacs_id: self.jacs_id.clone(),
        })
    }

    fn export_registration_identity(&self) -> Result<(String, String)> {
        // A rotation must not interleave the signed document and PEM reads.
        let agent = self
            .agent
            .lock()
            .map_err(|_| HaiError::Provider("failed to lock JACS agent".into()))?;
        let value = agent
            .get_value()
            .ok_or_else(|| HaiError::Provider("local JACS agent is not loaded".into()))?;
        let public_key = agent
            .get_public_key()
            .map_err(|_| HaiError::Provider("failed to export JACS public key".into()))?;
        Ok((
            serde_json::to_string_pretty(value)?,
            normalize_public_key_pem(&public_key),
        ))
    }

    fn setup_instructions(&self, domain: &str, ttl: u32) -> Result<Value> {
        self.get_setup_instructions(domain, ttl)
    }

    fn export_agent_json(&self) -> Result<String> {
        // Export the same in-memory identity used by public_key_pem and
        // request auth. A fresh config lookup could resolve a different key.
        let agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(e.to_string()))?;
        let value = agent
            .get_value()
            .ok_or_else(|| HaiError::Provider("local JACS agent is not loaded".to_string()))?;
        Ok(serde_json::to_string_pretty(value)?)
    }

    fn update_agent(&self, new_agent_data: &str) -> Result<UpdateAgentResult> {
        self.update_with_registration(new_agent_data, None)
            .map(|(result, _)| result)
    }

    fn update_for_registration(
        &self,
        new_agent_data: &str,
        url: &str,
        audience: &str,
    ) -> Result<crate::jacs::UpdateRegistrationRequest> {
        let (result, prepared) =
            self.update_with_registration(new_agent_data, Some((url, audience)))?;
        let (body, auth_header) = prepared.expect("registration requested");
        Ok(crate::jacs::UpdateRegistrationRequest {
            result,
            body,
            auth_header,
        })
    }

    #[cfg(feature = "jacs-crate")]
    fn rotate(&self) -> Result<RotationResult> {
        self.rotate_with_registration(None, None)
            .map(|(result, _)| result)
    }

    fn rotate_with_algorithm(&self, algorithm: Option<&str>) -> Result<RotationResult> {
        self.rotate_with_registration(None, algorithm)
            .map(|(result, _)| result)
    }

    fn rotate_for_registration(
        &self,
        url: &str,
        audience: &str,
        algorithm: Option<&str>,
    ) -> Result<crate::jacs::RotationRegistrationRequest> {
        let (result, prepared) = self.rotate_with_registration(Some((url, audience)), algorithm)?;
        let (body, auth_header) = prepared.expect("registration requested");
        Ok(crate::jacs::RotationRegistrationRequest {
            result,
            body,
            auth_header,
        })
    }
}

// =============================================================================
// JacsAgentLifecycle implementation
// =============================================================================

impl JacsAgentLifecycle for LocalJacsProvider {
    fn lifecycle_rotate(&self) -> Result<RotationResult> {
        self.rotate()
    }

    fn lifecycle_migrate(config_path: Option<&Path>) -> Result<MigrateAgentResult> {
        Self::migrate_agent(config_path)
    }

    fn lifecycle_update_agent(&self, new_data: &str) -> Result<UpdateAgentResult> {
        self.update_agent(new_data)
    }

    fn lifecycle_export_agent_json(&self) -> Result<String> {
        self.export_agent_json()
    }

    fn diagnostics(&self) -> Result<Value> {
        let simple = self.load_simple_agent()?;
        Ok(simple.diagnostics())
    }

    fn verify_self(&self) -> Result<DocVerificationResult> {
        let simple = self.load_simple_agent()?;
        let result = simple
            .verify_self()
            .map_err(|e| HaiError::Provider(format!("JACS verify_self failed: {e}")))?;
        Ok(DocVerificationResult {
            key: self.jacs_id.clone(),
            valid: result.valid,
            error: if result.errors.is_empty() {
                None
            } else {
                Some(result.errors.join("; "))
            },
            signer_id: Some(result.signer_id),
            timestamp: Some(result.timestamp),
            signer_name: result.signer_name,
        })
    }

    fn quickstart(
        name: &str,
        domain: &str,
        description: Option<&str>,
        algorithm: Option<&str>,
        config_path: Option<&str>,
    ) -> Result<Value> {
        let (_agent, info) =
            simple::advanced::quickstart(name, domain, description, algorithm, config_path)
                .map_err(|e| HaiError::Provider(format!("quickstart failed: {e}")))?;
        let created = map_agent_info(info);
        let mut result = serde_json::to_value(&created)?;
        result["dns_owner"] = created.dns_owner().into();
        result["dns_record_value"] = created.dns_record_value().into();
        Ok(result)
    }

    fn reencrypt_key(&self, old_password: &str, new_password: &str) -> Result<()> {
        let simple = self.load_simple_agent()?;
        simple::advanced::reencrypt_key(&simple, old_password, new_password)
            .map_err(|e| HaiError::Provider(format!("reencrypt_key failed: {e}")))
    }

    fn get_setup_instructions(&self, domain: &str, ttl: u32) -> Result<Value> {
        // The instructions hold commands with this name, for a shell.
        let domain = &crate::dns::domain_name(domain)?;
        let simple = self.load_simple_agent()?;
        let instructions = simple::advanced::get_setup_instructions(&simple, domain, ttl)
            .map_err(|e| HaiError::Provider(format!("get_setup_instructions failed: {e}")))?;

        Ok(serde_json::json!({
            "dns_record_bind": instructions.dns_record_bind,
            "dns_record_value": instructions.dns_record_value,
            "dns_owner": instructions.dns_owner,
            "provider_commands": instructions.provider_commands,
            "dnssec_instructions": instructions.dnssec_instructions,
            "tld_requirement": instructions.tld_requirement,
            "well_known_json": instructions.well_known_json,
            "summary": instructions.summary,
        }))
    }
}

// =============================================================================
// JacsDocumentProvider implementation
// =============================================================================

impl JacsDocumentProvider for LocalJacsProvider {
    fn sign_document(&self, data: &Value) -> Result<String> {
        // Sign only -- does NOT persist to storage.
        // Uses SimpleAgent::sign_message() which creates and signs a document
        // in memory without writing to any backend.
        let simple = self.load_simple_agent()?;
        let signed = simple
            .sign_message(data)
            .map_err(|e| HaiError::Provider(format!("sign_document failed: {e}")))?;
        Ok(signed.raw)
    }

    fn store_document(&self, signed_json: &str) -> Result<String> {
        let service = self.require_document_service()?;
        let doc = service
            .create(signed_json, jacs::document::types::CreateOptions::default())
            .map_err(|e| HaiError::Provider(format!("store_document failed: {e}")))?;
        Ok(format!("{}:{}", doc.id, doc.version))
    }

    fn sign_and_store(&self, data: &Value) -> Result<SignedDocument> {
        let service = self.require_document_service()?;
        let options = jacs::document::types::CreateOptions {
            jacs_type: data
                .get("jacsType")
                .and_then(Value::as_str)
                .unwrap_or("artifact")
                .to_string(),
            ..jacs::document::types::CreateOptions::default()
        };
        let doc = service
            .create(&serde_json::to_string(data)?, options)
            .map_err(|e| HaiError::Provider(format!("sign_and_store failed: {e}")))?;
        Ok(SignedDocument {
            key: format!("{}:{}", doc.id, doc.version),
            json: serde_json::to_string(&doc.value)?,
        })
    }

    fn sign_file(&self, path: &str, embed: bool) -> Result<SignedDocument> {
        // Issue 006: route through the canonical `sign_file_envelope` on
        // `JacsProvider` so `RemoteJacsProvider::sign_file` (which delegates to
        // `self.inner.sign_file_envelope`) produces a byte-identical envelope
        // for the same `(path, embed)` input.
        JacsProvider::sign_file_envelope(self, path, embed)
    }

    fn get_document(&self, key: &str) -> Result<String> {
        // Prefer signed-text .md file when it exists (TASK_005 path stores the full
        // plaintext + JACS footer here, whereas the document service only keeps the
        // JSON metadata envelope).
        let path = self.signed_text_path_for_key(key);
        if path.exists() {
            return std::fs::read_to_string(&path).map_err(|e| {
                HaiError::Provider(format!("get_document: read {}: {e}", path.display()))
            });
        }
        // Fallback: try the JACS document service (JSON envelopes).
        let service = self.require_document_service()?;
        match service.get(key) {
            Ok(doc) => Ok(serde_json::to_string(&doc.value)?),
            Err(e) => Err(HaiError::Provider(format!(
                "get_document failed: document '{}' not found: {e}",
                key
            ))),
        }
    }

    fn list_documents(&self, jacs_type: Option<&str>) -> Result<Vec<String>> {
        let service = self.require_document_service()?;
        if self.storage_label.as_deref() == Some("fs") {
            let keys = self.list_filesystem_document_keys()?;
            return self.filter_document_keys_by_type(keys, jacs_type, None, 0);
        }

        let filter = jacs::document::types::ListFilter {
            jacs_type: jacs_type.map(|s| s.to_string()),
            ..Default::default()
        };
        let summaries = service
            .list(filter)
            .map_err(|e| HaiError::Provider(format!("list_documents failed: {e}")))?;
        Ok(summaries.into_iter().map(|s| s.key).collect())
    }

    fn get_document_versions(&self, doc_id: &str) -> Result<Vec<String>> {
        if self.storage_label.as_deref() == Some("fs") {
            return self.filesystem_version_keys_for_id(doc_id);
        }
        let service = self.require_document_service()?;
        let versions = service
            .versions(doc_id)
            .map_err(|e| HaiError::Provider(format!("get_document_versions failed: {e}")))?;
        Ok(versions
            .into_iter()
            .map(|d| format!("{}:{}", d.id, d.version))
            .collect())
    }

    fn get_latest_document(&self, doc_id: &str) -> Result<String> {
        if self.storage_label.as_deref() == Some("fs") {
            if let Some(key) = self.latest_filesystem_key_for_id(doc_id)? {
                return self.get_document(&key);
            }
        }
        let service = self.require_document_service()?;
        let doc = service
            .get_latest(doc_id)
            .map_err(|e| HaiError::Provider(format!("get_latest_document failed: {e}")))?;
        Ok(serde_json::to_string(&doc.value)?)
    }

    fn remove_document(&self, key: &str) -> Result<()> {
        let service = self.require_document_service()?;
        service
            .remove(key)
            .map_err(|e| HaiError::Provider(format!("remove_document failed: {e}")))?;
        Ok(())
    }

    fn update_document(&self, doc_id: &str, data: &str) -> Result<SignedDocument> {
        let service = self.require_document_service()?;
        let doc = service
            .update(
                doc_id,
                data,
                jacs::document::types::UpdateOptions::default(),
            )
            .map_err(|e| HaiError::Provider(format!("update_document failed: {e}")))?;
        Ok(SignedDocument {
            key: format!("{}:{}", doc.id, doc.version),
            json: serde_json::to_string(&doc.value)?,
        })
    }

    fn search_documents(
        &self,
        query: &str,
        limit: usize,
        offset: usize,
    ) -> Result<DocSearchResults> {
        let service = self.require_document_service()?;
        let search_query = jacs::search::SearchQuery {
            query: query.to_string(),
            limit,
            offset,
            ..Default::default()
        };
        let results = service
            .search(search_query)
            .map_err(|e| HaiError::Provider(format!("search failed: {e}")))?;
        Ok(DocSearchResults {
            results: results
                .results
                .into_iter()
                .map(|hit| DocSearchHit {
                    key: format!("{}:{}", hit.document.id, hit.document.version),
                    json: serde_json::to_string(&hit.document.value).unwrap_or_default(),
                    score: hit.score,
                    matched_fields: hit.matched_fields,
                })
                .collect(),
            total_count: results.total_count,
            method: format!("{:?}", results.method),
        })
    }

    fn query_by_type(&self, doc_type: &str, limit: usize, offset: usize) -> Result<Vec<String>> {
        let service = self.require_document_service()?;
        if self.storage_label.as_deref() == Some("fs") {
            let keys = self.list_filesystem_document_keys()?;
            return self.filter_document_keys_by_type(keys, Some(doc_type), Some(limit), offset);
        }

        let filter = jacs::document::types::ListFilter {
            jacs_type: Some(doc_type.to_string()),
            limit: Some(limit),
            offset: Some(offset),
            ..Default::default()
        };
        let summaries = service
            .list(filter)
            .map_err(|e| HaiError::Provider(format!("query_by_type failed: {e}")))?;
        Ok(summaries.into_iter().map(|s| s.key).collect())
    }

    fn query_by_field(
        &self,
        field: &str,
        value: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<String>> {
        let service = self.require_document_service()?;
        let search_query = jacs::search::SearchQuery {
            query: String::new(),
            field_filter: Some(jacs::search::FieldFilter {
                field_path: field.to_string(),
                value: value.to_string(),
            }),
            limit,
            offset,
            ..Default::default()
        };
        let results = service
            .search(search_query)
            .map_err(|e| HaiError::Provider(format!("query_by_field failed: {e}")))?;
        Ok(results
            .results
            .into_iter()
            .map(|hit| format!("{}:{}", hit.document.id, hit.document.version))
            .collect())
    }

    fn query_by_agent(&self, agent_id: &str, limit: usize, offset: usize) -> Result<Vec<String>> {
        let service = self.require_document_service()?;
        let search_query = jacs::search::SearchQuery {
            query: String::new(),
            agent_id: Some(agent_id.to_string()),
            limit,
            offset,
            ..Default::default()
        };
        let results = service
            .search(search_query)
            .map_err(|e| HaiError::Provider(format!("query_by_agent failed: {e}")))?;
        Ok(results
            .results
            .into_iter()
            .map(|hit| format!("{}:{}", hit.document.id, hit.document.version))
            .collect())
    }

    fn storage_capabilities(&self) -> Result<StorageCapabilities> {
        let _service = self.require_document_service()?;
        // Report accurate capabilities based on the resolved storage backend.
        // These match the SearchCapabilities returned by each backend's
        // SearchProvider::capabilities() implementation in JACS.
        let label = self.storage_label.as_deref().unwrap_or("fs");
        match label {
            "rusqlite" | "sqlite" => Ok(StorageCapabilities {
                fulltext: true,
                vector: false,
                query_by_field: true,
                query_by_type: true,
                pagination: true,
                tombstone: true,
            }),
            _ => {
                // Filesystem backend: field filtering only, no fulltext.
                Ok(StorageCapabilities {
                    fulltext: false,
                    vector: false,
                    query_by_field: true,
                    query_by_type: true,
                    pagination: true,
                    tombstone: true,
                })
            }
        }
    }

    fn sign_text_document_create(
        &self,
        jacs_type: &str,
        logical_name: &str,
        content_type: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        // Delegate to the JacsProvider-level method (single source of truth).
        JacsProvider::sign_text_create(self, jacs_type, logical_name, content_type, plaintext)
    }

    fn sign_text_document_update(
        &self,
        existing_signed_bytes: &[u8],
        plaintext: &[u8],
        expected_previous_version: &str,
    ) -> Result<Vec<u8>> {
        // Delegate to the JacsProvider-level method (single source of truth).
        JacsProvider::sign_text_update(
            self,
            existing_signed_bytes,
            plaintext,
            expected_previous_version,
        )
    }

    fn list_doc_summaries(
        &self,
        jacs_type: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<DocSummary>> {
        let keys = self.list_documents(jacs_type)?;
        let mut summaries = Vec::new();
        for key in keys.into_iter().skip(offset).take(limit) {
            if let Ok(doc_content) = self.get_document(&key) {
                // Try JSON first (legacy path).
                if let Ok(value) = serde_json::from_str::<Value>(&doc_content) {
                    // Bare inline-claim JSON documents are signer side effects,
                    // not stored editable text records.
                    if is_inline_signature_claim_document(&value) {
                        continue;
                    }
                    let id = value
                        .get("jacsId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let version = value
                        .get("jacsVersion")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let doc_type = value
                        .get("jacsType")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let created_at = value
                        .get("jacsVersionDate")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    summaries.push(DocSummary {
                        id,
                        version,
                        key,
                        jacs_type: doc_type,
                        logical_name: None,
                        content_type: "application/json".to_string(),
                        created_at,
                    });
                    continue;
                }

                // Fallback: extract metadata from JACS footer for signed-text documents.
                if let Some(summary) = extract_summary_from_signed_text(&doc_content, &key) {
                    summaries.push(summary);
                }
            }
        }
        Ok(summaries)
    }

    fn find_document(
        &self,
        jacs_type: &str,
        logical_name: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DocSummary>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let Some(name) = logical_name else {
            return self.list_doc_summaries(Some(jacs_type), limit, 0);
        };

        let summaries = self.list_doc_summaries(Some(jacs_type), usize::MAX, 0)?;
        let saw_logical_metadata = summaries
            .iter()
            .any(|summary| summary.logical_name.is_some());
        let matches = summaries
            .into_iter()
            .filter(|summary| crate::jacs::summary_matches_logical_name(summary, name))
            .take(limit)
            .collect::<Vec<_>>();
        if !matches.is_empty() || saw_logical_metadata {
            return Ok(matches);
        }

        Err(HaiError::BackendUnsupported {
            method: "find_document".to_string(),
            detail: "logical_name lookup is not available for local documents without logical-name metadata; supply doc_id instead".to_string(),
        })
    }

    fn get_record_bytes(&self, key: &str) -> Result<Vec<u8>> {
        if !key.contains(':') && self.storage_label.as_deref() == Some("fs") {
            if let Some(latest_key) = self.latest_filesystem_key_for_id(key)? {
                return self.get_record_bytes(&latest_key);
            }
        }
        // Try to read from the documents directory as a signed-text file first.
        let path = self.signed_text_path_for_key(key);
        if path.exists() {
            return std::fs::read(&path).map_err(|e| {
                HaiError::Provider(format!("get_record_bytes: read {}: {e}", path.display()))
            });
        }
        // Fall back: try to read the JSON document and return its bytes.
        let doc_json = self.get_document(key)?;
        Ok(doc_json.into_bytes())
    }

    fn store_signed_text(&self, signed_bytes: Vec<u8>, _content_type: &str) -> Result<String> {
        let text = std::str::from_utf8(&signed_bytes).map_err(|e| {
            HaiError::Provider(format!(
                "store_signed_text: signed bytes not valid UTF-8: {e}"
            ))
        })?;

        // Extract metadata through JACS footer parsing; haiai must not scan or
        // reimplement the inline signature format.
        let metadata = crate::jacs::jacs_inline_metadata(text).ok_or_else(|| {
            HaiError::Provider(
                "store_signed_text: could not parse signed text footer metadata".to_string(),
            )
        })?;
        let id = metadata
            .get("jacsId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                HaiError::Provider("store_signed_text: footer missing jacsId".to_string())
            })?;
        let version = metadata
            .get("jacsVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                HaiError::Provider(
                    "store_signed_text: could not extract jacsVersion from signed text footer"
                        .to_string(),
                )
            })?;
        let key = format!("{id}:{version}");

        // Write signed text to the documents directory.
        let doc_dir = &self.document_dir;
        std::fs::create_dir_all(doc_dir).map_err(|e| {
            HaiError::Provider(format!(
                "store_signed_text: create dir {}: {e}",
                doc_dir.display()
            ))
        })?;
        let path = self.signed_text_path_for_key(&key);
        std::fs::write(&path, &signed_bytes).map_err(|e| {
            HaiError::Provider(format!("store_signed_text: write {}: {e}", path.display()))
        })?;

        Ok(key)
    }
}

// =============================================================================
// JacsBatchProvider implementation
// =============================================================================

impl JacsBatchProvider for LocalJacsProvider {
    fn sign_messages(&self, messages: &[&Value]) -> Result<Vec<SignedDocument>> {
        let simple = self.load_simple_agent()?;
        let results = simple::batch::sign_messages(&simple, messages)
            .map_err(|e| HaiError::Provider(format!("batch sign_messages failed: {e}")))?;
        Ok(results
            .into_iter()
            .map(|sd| SignedDocument {
                key: sd.document_id.clone(),
                json: sd.raw,
            })
            .collect())
    }

    fn verify_batch(&self, documents: &[&str]) -> Vec<DocVerificationResult> {
        // Use general JACS verification (SimpleAgent::verify), not A2A-specific verification.
        let simple = match self.load_simple_agent() {
            Ok(s) => s,
            Err(e) => {
                return documents
                    .iter()
                    .map(|_| DocVerificationResult {
                        key: String::new(),
                        valid: false,
                        error: Some(e.to_string()),
                        signer_id: None,
                        timestamp: None,
                        signer_name: None,
                    })
                    .collect();
            }
        };
        simple::batch::verify(&simple, documents)
            .into_iter()
            .map(|r| DocVerificationResult {
                key: r.signer_id.clone(),
                valid: r.valid,
                error: if r.errors.is_empty() {
                    None
                } else {
                    Some(r.errors.join("; "))
                },
                signer_id: Some(r.signer_id),
                timestamp: Some(r.timestamp),
                signer_name: r.signer_name,
            })
            .collect()
    }
}

// =============================================================================
// JacsVerificationProvider implementation
// =============================================================================

impl JacsVerificationProvider for LocalJacsProvider {
    fn verify_document(&self, document: &str) -> Result<DocVerificationResult> {
        // Use general JACS verification (SimpleAgent::verify), not A2A-specific verification.
        let simple = self.load_simple_agent()?;
        let result = simple
            .verify(document)
            .map_err(|e| HaiError::Provider(format!("verify_document failed: {e}")))?;
        Ok(crate::jacs::map_verification_result(result))
    }

    fn verify_with_key(&self, document: &str, key: Vec<u8>) -> Result<DocVerificationResult> {
        // Verify using the explicitly provided public key (third-party verification).
        let mut agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;

        // Load the document into the agent's document store
        let jacs_doc = agent
            .load_document(document)
            .map_err(|e| HaiError::Provider(format!("verify_with_key: load failed: {e}")))?;

        let document_key = jacs_doc.getkey();

        // Verify using the provided public key instead of the agent's own key
        let mut errors = Vec::new();
        if let Err(e) = agent.verify_document_signature(
            &document_key,
            None,      // signature_key_from
            None,      // fields
            Some(key), // explicit public key
            None,      // public_key_enc_type
        ) {
            errors.push(e.to_string());
        }

        // Verify hash
        if let Err(e) = agent.verify_hash(&jacs_doc.value) {
            errors.push(format!("Hash verification failed: {}", e));
        }

        let valid = errors.is_empty();
        Ok(DocVerificationResult {
            key: jacs_doc.id.clone(),
            valid,
            error: if errors.is_empty() {
                None
            } else {
                Some(errors.join("; "))
            },
            signer_id: jacs_doc
                .value
                .get("jacsSignature")
                .and_then(|s| s.get("agentID"))
                .and_then(|s| s.as_str())
                .map(String::from),
            timestamp: jacs_doc
                .value
                .get("jacsVersionDate")
                .and_then(|s| s.as_str())
                .map(String::from),
            signer_name: None,
        })
    }

    fn verify_by_id(&self, doc_id: &str) -> Result<DocVerificationResult> {
        let service = self.require_document_service()?;
        let doc = service
            .get_latest(doc_id)
            .map_err(|e| HaiError::Provider(format!("verify_by_id: get failed: {e}")))?;
        let json = serde_json::to_string(&doc.value)?;
        self.verify_document(&json)
    }

    fn verify_dns(&self, domain: &str) -> Result<()> {
        let agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;
        let pk = agent
            .get_public_key()
            .map_err(|e| HaiError::Provider(format!("failed to get public key: {e}")))?;
        let agent_value = agent
            .get_value()
            .cloned()
            .ok_or_else(|| HaiError::Provider("agent not loaded".to_string()))?;
        let agent_id = agent_value["jacsId"].as_str().unwrap_or("");
        let embedded_fp = agent_value["jacsPublicKeyFingerprint"].as_str();

        jacs::dns::bootstrap::verify_pubkey_via_dns_or_embedded(
            &pk,
            agent_id,
            Some(domain),
            embedded_fp,
            false,
        )
        .map_err(|e| HaiError::Provider(format!("DNS verification failed: {e}")))?;
        Ok(())
    }

    fn build_auth_header_jacs(&self) -> Result<String> {
        Err(crate::request_auth::missing_request_context())
    }

    fn unwrap_signed_event(
        &self,
        event: &Value,
        server_public_keys: &HashMap<String, Vec<u8>>,
    ) -> Result<(Value, bool)> {
        let agent = self
            .agent
            .lock()
            .map_err(|e| HaiError::Provider(format!("failed to lock JACS agent: {e}")))?;
        jacs::protocol::unwrap_signed_event(&agent, event, server_public_keys)
            .map_err(|e| HaiError::Provider(format!("unwrap_signed_event failed: {e}")))
    }
}

// =============================================================================
// JacsEmailProvider implementation
// =============================================================================

impl JacsEmailProvider for LocalJacsProvider {
    fn sign_email(&self, raw: &[u8]) -> Result<Vec<u8>> {
        self.sign_email_locally(raw)
    }

    fn verify_email(&self, raw: &[u8], key: Vec<u8>) -> Result<Value> {
        let simple = self.load_simple_agent()?;
        let (sig_doc, _parts) = jacs::email::verify_email_document(raw, &simple, &key)
            .map_err(|e| HaiError::Provider(format!("verify_email failed: {e}")))?;
        // Convert the signature document to a JSON value
        serde_json::to_value(&sig_doc)
            .map_err(|e| HaiError::Provider(format!("serialize verify result: {e}")))
    }

    fn verify_signed_email_transport(
        &self,
        raw: &[u8],
        key: Vec<u8>,
        mode: jacs::email::VerificationMode,
    ) -> Result<jacs::email::SignedEmailVerificationResult> {
        let simple = self.load_simple_agent()?;
        jacs::email::verify_signed_email(raw, &simple, &key, mode)
            .map_err(|e| HaiError::Provider(format!("verify_signed_email failed: {e}")))
    }

    fn add_jacs_attachment(&self, email: &[u8], doc: &[u8]) -> Result<Vec<u8>> {
        jacs::email::add_jacs_attachment(email, doc)
            .map_err(|e| HaiError::Provider(format!("add_jacs_attachment failed: {e}")))
    }

    fn get_jacs_attachment(&self, email: &[u8]) -> Result<Vec<u8>> {
        jacs::email::get_jacs_attachment(email)
            .map_err(|e| HaiError::Provider(format!("get_jacs_attachment failed: {e}")))
    }

    fn remove_jacs_attachment(&self, email: &[u8]) -> Result<Vec<u8>> {
        jacs::email::remove_jacs_attachment(email)
            .map_err(|e| HaiError::Provider(format!("remove_jacs_attachment failed: {e}")))
    }

    fn extract_email_parts(&self, raw: &[u8]) -> Result<Value> {
        let parts = jacs::email::extract_email_parts(raw)
            .map_err(|e| HaiError::Provider(format!("extract_email_parts failed: {e}")))?;
        // Convert manually since ParsedEmailParts does not derive Serialize
        let body_part_to_json = |bp: jacs::email::ParsedBodyPart| -> Value {
            serde_json::json!({
                "content_type": bp.content_type,
                "content": String::from_utf8_lossy(&bp.content),
            })
        };
        Ok(serde_json::json!({
            "headers": parts.headers,
            "body_plain": parts.body_plain.map(body_part_to_json),
            "body_html": parts.body_html.map(body_part_to_json),
            "attachments_count": parts.attachments.len(),
            "jacs_attachments_count": parts.jacs_attachments.len(),
        }))
    }
}

// =============================================================================
// JacsConflictProvider implementation (feature-gated)
// =============================================================================

#[cfg(feature = "conflict")]
fn map_conflict_signed(sd: jacs::simple::SignedDocument) -> Result<SignedDocument> {
    let value: Value = serde_json::from_str(&sd.raw)?;
    ensure_conflict_value(&value)?;
    let id = value
        .get("jacsId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .unwrap_or(sd.document_id.as_str());
    let version = value
        .get("jacsVersion")
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty())
        .ok_or_else(|| {
            HaiError::Provider("conflict signed document missing jacsVersion".to_string())
        })?;
    Ok(SignedDocument {
        key: format!("{id}:{version}"),
        json: sd.raw,
    })
}

#[cfg(feature = "conflict")]
fn parse_conflict_json(raw: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(raw)?;
    ensure_conflict_value(&value)?;
    Ok(value)
}

#[cfg(feature = "conflict")]
fn ensure_conflict_value(value: &Value) -> Result<()> {
    if value.get("jacsType").and_then(Value::as_str) == Some("conflict") {
        Ok(())
    } else {
        Err(HaiError::Provider(
            "expected conflict document (jacsType=conflict)".to_string(),
        ))
    }
}

#[cfg(feature = "conflict")]
fn conflict_document_id(value: &Value) -> Result<&str> {
    value
        .get("jacsId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| HaiError::Provider("conflict document missing jacsId".to_string()))
}

#[cfg(feature = "conflict")]
fn conflict_document_for_ref(provider: &LocalJacsProvider, key_or_id: &str) -> Result<String> {
    let raw = if key_or_id.contains(':') {
        provider.get_document(key_or_id)?
    } else {
        provider.get_latest_document(key_or_id)?
    };
    parse_conflict_json(&raw)?;
    Ok(raw)
}

#[cfg(feature = "conflict")]
impl JacsConflictProvider for LocalJacsProvider {
    fn create_conflict(&self, body: Value) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let sd = jacs::conflict::create(&simple, body)
            .map_err(|e| HaiError::Provider(format!("create_conflict failed: {e}")))?;
        map_conflict_signed(sd)
    }

    fn update_conflict(&self, key_or_id: &str, mutation: Value) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let document = conflict_document_for_ref(self, key_or_id)?;
        let mutation: jacs::conflict::Mutation = serde_json::from_value(mutation)
            .map_err(|e| HaiError::Provider(format!("invalid conflict mutation: {e}")))?;
        let sd = jacs::conflict::update(&simple, &document, mutation)
            .map_err(|e| HaiError::Provider(format!("update_conflict failed: {e}")))?;
        map_conflict_signed(sd)
    }

    fn get_conflict(&self, key: &str) -> Result<String> {
        let raw = self.get_document(key)?;
        parse_conflict_json(&raw)?;
        Ok(raw)
    }

    fn get_latest_conflict(&self, id: &str) -> Result<String> {
        let raw = self.get_latest_document(id)?;
        parse_conflict_json(&raw)?;
        Ok(raw)
    }

    fn list_conflicts(&self, limit: usize, offset: usize) -> Result<Vec<String>> {
        self.query_by_type("conflict", limit, offset)
    }

    fn check_conflict_readiness(&self, key_or_id: &str) -> Result<Value> {
        let current_raw = conflict_document_for_ref(self, key_or_id)?;
        let current = parse_conflict_json(&current_raw)?;
        let doc_id = conflict_document_id(&current)?.to_string();
        let version_values = self
            .get_document_versions(&doc_id)?
            .into_iter()
            .map(|key| {
                self.get_document(&key)
                    .and_then(|raw| parse_conflict_json(&raw))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut report = jacs::conflict::check_readiness(&current);
        let consistency = jacs::conflict::check_consistency(&version_values);
        if !consistency.stable {
            report.ready = false;
            report
                .blockers
                .extend(
                    consistency
                        .issues
                        .into_iter()
                        .map(|issue| jacs::conflict::Blocker {
                            divergence_id: "__document__".to_string(),
                            reason: format!("inconsistent:{issue}"),
                        }),
                );
        }

        serde_json::to_value(&report)
            .map_err(|e| HaiError::Provider(format!("serialize conflict readiness: {e}")))
    }
}

// =============================================================================
// JacsAgreementProvider implementation (feature-gated)
// =============================================================================

/// Map a JACS v2 `SignedDocument` (raw + document_id) to haiai's shape.
#[cfg(feature = "agreements")]
fn map_v2_signed(sd: jacs::simple::SignedDocument) -> SignedDocument {
    SignedDocument {
        key: sd.document_id.clone(),
        json: sd.raw,
    }
}

/// Parse an agreement v2 signature role. Mirrors JACS binding-core's
/// `parse_role` so every surface rejects unknown roles with the same message.
#[cfg(feature = "agreements")]
fn parse_agreement_v2_role(role: &str) -> Result<jacs::agreements::v2::AgreementV2Role> {
    match role {
        "signer" => Ok(jacs::agreements::v2::AgreementV2Role::Signer),
        "witness" => Ok(jacs::agreements::v2::AgreementV2Role::Witness),
        "notary" => Ok(jacs::agreements::v2::AgreementV2Role::Notary),
        other => Err(HaiError::Provider(format!(
            "invalid agreement v2 signature role '{other}'; expected signer, witness, or notary"
        ))),
    }
}

#[cfg(feature = "agreements")]
impl JacsAgreementProvider for LocalJacsProvider {
    fn create_agreement_v2(&self, input: Value) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let input: jacs::agreements::v2::CreateAgreementV2 = serde_json::from_value(input)
            .map_err(|e| HaiError::Provider(format!("invalid agreement v2 create input: {e}")))?;
        jacs::agreements::v2::create(&simple, input)
            .map(map_v2_signed)
            .map_err(|e| HaiError::Provider(format!("create_agreement_v2 failed: {e}")))
    }

    fn apply_agreement_v2(&self, document: &str, mutation: Value) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let mutation: jacs::agreements::v2::AgreementV2Mutation = serde_json::from_value(mutation)
            .map_err(|e| HaiError::Provider(format!("invalid agreement v2 mutation: {e}")))?;
        jacs::agreements::v2::apply(&simple, document, mutation)
            .map(map_v2_signed)
            .map_err(|e| HaiError::Provider(format!("apply_agreement_v2 failed: {e}")))
    }

    fn sign_agreement_v2(&self, document: &str, role: &str) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let role = parse_agreement_v2_role(role)?;
        jacs::agreements::v2::sign(&simple, document, role)
            .map(map_v2_signed)
            .map_err(|e| HaiError::Provider(format!("sign_agreement_v2 failed: {e}")))
    }

    fn verify_agreement_v2(&self, document: &str) -> Result<Value> {
        let simple = self.load_simple_agent()?;
        let report = jacs::agreements::v2::verify(&simple, document)
            .map_err(|e| HaiError::Provider(format!("verify_agreement_v2 failed: {e}")))?;
        serde_json::to_value(&report)
            .map_err(|e| HaiError::Provider(format!("serialize agreement v2 report: {e}")))
    }

    fn detect_agreement_branch_conflict(
        &self,
        base_document: &str,
        left_document: &str,
        right_document: &str,
    ) -> Result<Value> {
        // Pure analysis over the three documents — no agent state involved.
        let analysis = jacs::agreements::v2::detect_branch_conflict(
            base_document,
            left_document,
            right_document,
        )
        .map_err(|e| HaiError::Provider(format!("detect_agreement_branch_conflict failed: {e}")))?;
        serde_json::to_value(&analysis)
            .map_err(|e| HaiError::Provider(format!("serialize merge analysis: {e}")))
    }

    fn merge_agreement_transcript_branches(
        &self,
        base_document: &str,
        left_document: &str,
        right_document: &str,
    ) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        jacs::agreements::v2::merge_transcript_branches(
            &simple,
            base_document,
            left_document,
            right_document,
        )
        .map(map_v2_signed)
        .map_err(|e| HaiError::Provider(format!("merge_agreement_transcript_branches failed: {e}")))
    }

    fn resolve_agreement_branch_conflict(
        &self,
        base_document: &str,
        previous_document: &str,
        side_branch_document: &str,
        resolution: Value,
    ) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let resolution: jacs::agreements::v2::AgreementV2Mutation =
            serde_json::from_value(resolution).map_err(|e| {
                HaiError::Provider(format!("invalid agreement v2 resolution mutation: {e}"))
            })?;
        jacs::agreements::v2::resolve_branch_conflict(
            &simple,
            base_document,
            previous_document,
            side_branch_document,
            resolution,
        )
        .map(map_v2_signed)
        .map_err(|e| HaiError::Provider(format!("resolve_agreement_branch_conflict failed: {e}")))
    }

    fn create_agreement(
        &self,
        doc: &str,
        agent_ids: &[String],
        quorum: Option<&str>,
    ) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let options = match quorum {
            Some(q) => {
                let q_num: u32 = q.parse().map_err(|_| {
                    HaiError::Provider(format!(
                        "Invalid quorum value '{}': must be a positive integer",
                        q
                    ))
                })?;
                Some(jacs::agent::agreement::AgreementOptions {
                    quorum: if q_num > 0 { Some(q_num) } else { None },
                    ..Default::default()
                })
            }
            None => None,
        };
        let sd = jacs::agreements::create_with_options(
            &simple,
            doc,
            agent_ids,
            None, // question
            None, // context
            options.as_ref(),
        )
        .map_err(|e| HaiError::Provider(format!("create_agreement failed: {e}")))?;
        Ok(SignedDocument {
            key: sd.document_id.clone(),
            json: sd.raw,
        })
    }

    fn sign_agreement(&self, document: &str) -> Result<SignedDocument> {
        let simple = self.load_simple_agent()?;
        let sd = jacs::agreements::sign(&simple, document)
            .map_err(|e| HaiError::Provider(format!("sign_agreement failed: {e}")))?;
        Ok(SignedDocument {
            key: sd.document_id.clone(),
            json: sd.raw,
        })
    }

    fn check_agreement(&self, document: &str) -> Result<Value> {
        let simple = self.load_simple_agent()?;
        let status = jacs::agreements::check(&simple, document)
            .map_err(|e| HaiError::Provider(format!("check_agreement failed: {e}")))?;
        serde_json::to_value(&status)
            .map_err(|e| HaiError::Provider(format!("serialize agreement status: {e}")))
    }
}

#[cfg(all(test, feature = "agreements"))]
mod agreement_v2_tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::jacs::JacsAgreementProvider;

    /// These tests are synchronous, so the env guard is held for the WHOLE
    /// test: JACS agent creation/loading reads process-global jenv state
    /// (key/data directories), and every provider call re-loads the agent.
    fn agreement_provider(
        name: &str,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        tempfile::TempDir,
        LocalJacsProvider,
    ) {
        let guard = crate::test_support::env_lock();
        let (dir, config_path) = crate::test_support::create_test_agent(name);
        let provider = LocalJacsProvider::from_config_path(Some(config_path.as_path()), Some("fs"))
            .expect("local provider");
        (guard, dir, provider)
    }

    /// Mirrors JACS `binding-core/tests/fixtures/agreement_v2_scenarios.json`
    /// `base_input` so haiai exercises the same workflow data as the JACS
    /// binding/CLI/MCP parity suites.
    fn base_input(agent_id: &str) -> Value {
        json!({
            "title": "Agreement v2 parity",
            "description": "Portable agreement v2 workflow test.",
            "terms": "The public surface must delegate agreement v2 behavior to Rust core.",
            "termsFormat": "text/plain",
            "status": "proposed",
            "parties": [{"agentId": agent_id, "agentType": "ai", "role": "signer"}],
            "signaturePolicy": {
                "partyQuorum": "all",
                "witnessRequired": 0,
                "notaryRequired": 0,
                "requiredAlgorithms": ["ring-Ed25519"],
                "minimumStrength": "classical"
            }
        })
    }

    fn transcript_ref(suffix: u8) -> Value {
        json!({
            "jacsId": format!("00000000-0000-4000-8000-00000000000{suffix}"),
            "jacsVersion": format!("10000000-0000-4000-8000-00000000000{suffix}"),
            "jacsSha256": format!("agreement-v2-transcript-ref-{suffix}")
        })
    }

    fn doc_value(doc: &SignedDocument) -> Value {
        serde_json::from_str(&doc.json).expect("agreement document is JSON")
    }

    #[test]
    fn create_apply_sign_verify_round_trip() {
        let (_guard, _dir, provider) = agreement_provider("agr-v2-round-trip");
        let agent_id = provider.jacs_id().to_string();

        let created = provider
            .create_agreement_v2(base_input(&agent_id))
            .expect("create agreement v2");
        let created_value = doc_value(&created);
        assert_eq!(created_value["status"], "proposed");
        assert_eq!(created_value["parties"][0]["agentId"], agent_id.as_str());

        let appended = provider
            .apply_agreement_v2(
                &created.json,
                json!({"type": "appendTranscript", "entry": transcript_ref(1)}),
            )
            .expect("append transcript");
        let appended_value = doc_value(&appended);
        assert_eq!(
            appended_value["transcript"].as_array().map(Vec::len),
            Some(1)
        );

        let signed = provider
            .sign_agreement_v2(&appended.json, "signer")
            .expect("sign agreement v2");
        let report = provider
            .verify_agreement_v2(&signed.json)
            .expect("verify agreement v2");
        // JACS >= 0.11.4: `valid` is a fail-closed wire-migration field that is
        // always false, and `policyAccepted` is always false, because portable
        // agreement v2 inspection cannot authenticate role/quorum/lineage.
        // `mathematicalChecksValid` is the truthful cryptographic/structural
        // result, so that is what a round-trip may assert on.
        assert_eq!(report["mathematicalChecksValid"], true, "report: {report}");
        assert_eq!(report["valid"], false, "report: {report}");
        assert_eq!(report["policyAccepted"], false, "report: {report}");
        assert_eq!(report["signerCount"], 1, "report: {report}");
    }

    #[test]
    fn transcript_branches_detect_and_auto_merge() {
        let (_guard, _dir, provider) = agreement_provider("agr-v2-merge");
        let agent_id = provider.jacs_id().to_string();
        let base = provider
            .create_agreement_v2(base_input(&agent_id))
            .expect("create");

        let left = provider
            .apply_agreement_v2(
                &base.json,
                json!({"type": "appendTranscript", "entry": transcript_ref(1)}),
            )
            .expect("left branch");
        let right = provider
            .apply_agreement_v2(
                &base.json,
                json!({"type": "appendTranscript", "entry": transcript_ref(2)}),
            )
            .expect("right branch");

        let analysis = provider
            .detect_agreement_branch_conflict(&base.json, &left.json, &right.json)
            .expect("detect");
        assert_eq!(
            analysis["autoMergeable"], true,
            "transcript-only branches must auto-merge: {analysis}"
        );

        let merged = provider
            .merge_agreement_transcript_branches(&base.json, &left.json, &right.json)
            .expect("merge");
        let merged_value = doc_value(&merged);
        assert_eq!(
            merged_value["transcript"].as_array().map(Vec::len),
            Some(2),
            "merged transcript carries both branch entries"
        );
    }

    #[test]
    fn conflicting_terms_detect_then_resolve() {
        let (_guard, _dir, provider) = agreement_provider("agr-v2-resolve");
        let agent_id = provider.jacs_id().to_string();
        let base = provider
            .create_agreement_v2(base_input(&agent_id))
            .expect("create");

        let left = provider
            .apply_agreement_v2(
                &base.json,
                json!({"type": "updateTerms", "terms": "Left branch terms."}),
            )
            .expect("left terms");
        let right = provider
            .apply_agreement_v2(
                &base.json,
                json!({"type": "updateTerms", "terms": "Right branch terms."}),
            )
            .expect("right terms");

        let analysis = provider
            .detect_agreement_branch_conflict(&base.json, &left.json, &right.json)
            .expect("detect");
        assert_eq!(analysis["autoMergeable"], false, "{analysis}");
        let conflicts = analysis["conflictFields"]
            .as_array()
            .expect("conflictFields array");
        assert!(
            conflicts.iter().any(|f| f == "terms"),
            "terms must be a conflict field: {analysis}"
        );

        let resolved = provider
            .resolve_agreement_branch_conflict(
                &base.json,
                &left.json,
                &right.json,
                json!({"type": "updateTerms", "terms": "Resolved terms."}),
            )
            .expect("resolve");
        assert_eq!(doc_value(&resolved)["terms"], "Resolved terms.");
    }

    #[test]
    fn sign_rejects_unknown_role() {
        let (_guard, _dir, provider) = agreement_provider("agr-v2-role");
        let agent_id = provider.jacs_id().to_string();
        let base = provider
            .create_agreement_v2(base_input(&agent_id))
            .expect("create");
        let err = provider
            .sign_agreement_v2(&base.json, "owner")
            .expect_err("unknown role must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("signer") && msg.contains("witness") && msg.contains("notary"),
            "error should list valid roles: {msg}"
        );
    }
}

#[cfg(all(test, feature = "conflict"))]
mod conflict_tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::jacs::{JacsConflictProvider, JacsDocumentProvider};

    fn conflict_provider(
        name: &str,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        tempfile::TempDir,
        LocalJacsProvider,
    ) {
        let guard = crate::test_support::env_lock();
        let (dir, config_path) = crate::test_support::create_test_agent(name);
        let provider = LocalJacsProvider::from_config_path(Some(config_path.as_path()), Some("fs"))
            .expect("local provider");
        (guard, dir, provider)
    }

    fn sparse_body() -> Value {
        json!({
            "title": "GPU scheduling disagreement",
            "description": "Two parties disagree about who gets a shared GPU window.",
            "participants": [
                {
                    "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100010",
                    "agentType": "human",
                    "displayName": "Alice",
                    "role": "party"
                },
                {
                    "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100011",
                    "agentType": "human",
                    "displayName": "Bob",
                    "role": "party"
                }
            ],
            "positions": [],
            "divergences": [],
            "phase": "surfacing"
        })
    }

    fn confirmation_ref() -> Value {
        json!({
            "jacsId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100101",
            "jacsVersion": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100102",
            "jacsSha256": "confirmed-answer-hash"
        })
    }

    fn ready_body() -> Value {
        json!({
            "title": "GPU scheduling agreement",
            "description": "The parties converged on a shared GPU window.",
            "participants": [
                {
                    "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100010",
                    "agentType": "human",
                    "displayName": "Alice",
                    "role": "party"
                },
                {
                    "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100011",
                    "agentType": "human",
                    "displayName": "Bob",
                    "role": "party"
                },
                {
                    "agentId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100012",
                    "agentType": "ai",
                    "displayName": "Mediator",
                    "role": "mediator"
                }
            ],
            "positions": [
                {
                    "id": "pos-alice",
                    "participantId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100010",
                    "statement": "Alice can use the GPU Monday morning.",
                    "kind": "resource",
                    "statedAt": "2026-06-11T12:01:00Z",
                    "confirmed": true,
                    "confirmationRef": confirmation_ref()
                },
                {
                    "id": "pos-bob",
                    "participantId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100011",
                    "statement": "Bob can use the GPU Monday afternoon.",
                    "kind": "resource",
                    "statedAt": "2026-06-11T12:02:00Z",
                    "confirmed": true,
                    "confirmationRef": confirmation_ref()
                }
            ],
            "divergences": [
                {
                    "id": "div-1",
                    "type": "resource",
                    "summary": "The parties found a non-overlapping GPU schedule.",
                    "participantPositions": ["pos-alice", "pos-bob"],
                    "zeroSum": false,
                    "phase": "converging"
                }
            ],
            "phase": "converging",
            "linkedAgreements": [],
            "allPreviousVersions": []
        })
    }

    fn doc_value(doc: &SignedDocument) -> Value {
        serde_json::from_str(&doc.json).expect("conflict document is JSON")
    }

    fn raw_value(raw: &str) -> Value {
        serde_json::from_str(raw).expect("conflict document is JSON")
    }

    #[test]
    fn create_conflict_round_trips_by_key() {
        let (_guard, _dir, provider) = conflict_provider("conflict-create-get");

        let created = provider
            .create_conflict(sparse_body())
            .expect("create conflict");
        assert!(created.key.contains(':'), "key should be id:version");

        let fetched = provider
            .get_conflict(&created.key)
            .expect("get conflict by key");
        let fetched_value = raw_value(&fetched);

        assert_eq!(fetched_value["jacsType"], "conflict");
        assert_eq!(fetched_value["title"], "GPU scheduling disagreement");
        assert_eq!(fetched_value["jacsId"], doc_value(&created)["jacsId"]);
    }

    #[test]
    fn update_conflict_creates_version_chain() {
        let (_guard, _dir, provider) = conflict_provider("conflict-update-chain");
        let created = provider
            .create_conflict(sparse_body())
            .expect("create conflict");
        let before = doc_value(&created);
        let doc_id = before["jacsId"].as_str().expect("jacsId").to_string();
        let previous_version = before["jacsVersion"].as_str().expect("version").to_string();

        let updated = provider
            .update_conflict(
                &created.key,
                json!({
                    "type": "addPosition",
                    "value": {
                        "id": "pos-alice",
                        "participantId": "018ff6c4-9a42-7dc0-8bf4-bb7f3e100010",
                        "statement": "Alice needs the shared GPU on Monday.",
                        "kind": "resource",
                        "statedAt": "2026-06-11T12:01:00Z",
                        "confirmed": false
                    }
                }),
            )
            .expect("update conflict");
        let after = doc_value(&updated);

        assert_eq!(after["jacsId"], before["jacsId"]);
        assert_eq!(
            after["jacsPreviousVersion"].as_str(),
            Some(previous_version.as_str())
        );
        assert_ne!(updated.key, created.key);

        let versions = provider
            .get_document_versions(&doc_id)
            .expect("get conflict versions");
        assert!(
            versions.len() >= 2,
            "expected at least two versions, got {versions:?}"
        );
        assert!(versions.iter().any(|key| key == &created.key));
        assert!(versions.iter().any(|key| key == &updated.key));
    }

    #[test]
    fn list_conflicts_returns_created_key() {
        let (_guard, _dir, provider) = conflict_provider("conflict-list");
        let created = provider
            .create_conflict(sparse_body())
            .expect("create conflict");

        let keys = provider.list_conflicts(10, 0).expect("list conflicts");

        assert!(
            keys.iter().any(|key| key == &created.key),
            "created conflict key should be listed, got {keys:?}"
        );
    }

    #[test]
    fn readiness_delegates_to_jacs_checker() {
        let (_guard, _dir, provider) = conflict_provider("conflict-readiness");
        let sparse = provider
            .create_conflict(sparse_body())
            .expect("create sparse conflict");
        let sparse_report = provider
            .check_conflict_readiness(&sparse.key)
            .expect("check sparse readiness");
        assert_eq!(sparse_report["ready"], false, "{sparse_report}");
        assert!(
            sparse_report["blockers"]
                .as_array()
                .map(|blockers| !blockers.is_empty())
                .unwrap_or(false),
            "sparse conflict should report blockers: {sparse_report}"
        );

        let ready = provider
            .create_conflict(ready_body())
            .expect("create ready conflict");
        let ready_report = provider
            .check_conflict_readiness(&ready.key)
            .expect("check ready readiness");
        assert_eq!(ready_report["ready"], true, "{ready_report}");
        assert_eq!(ready_report["blockers"].as_array().map(Vec::len), Some(0));
    }
}

// =============================================================================
// JacsAttestationProvider implementation (feature-gated)
// =============================================================================

#[cfg(feature = "attestation")]
impl JacsAttestationProvider for LocalJacsProvider {
    fn create_attestation(&self, subject: &Value, claims: &[Value]) -> Result<String> {
        let simple = self.load_simple_agent()?;

        // Parse subject from Value
        let subject: jacs::attestation::types::AttestationSubject =
            serde_json::from_value(subject.clone())
                .map_err(|e| HaiError::Provider(format!("invalid attestation subject: {e}")))?;

        // Parse claims from Values
        let claims: Vec<jacs::attestation::types::Claim> = claims
            .iter()
            .map(|c| serde_json::from_value(c.clone()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| HaiError::Provider(format!("invalid attestation claims: {e}")))?;

        let sd = jacs::attestation::simple::create(
            &simple,
            &subject,
            &claims,
            &[],  // evidence
            None, // derivation
            None, // policy_context
        )
        .map_err(|e| HaiError::Provider(format!("create_attestation failed: {e}")))?;

        Ok(sd.raw)
    }

    fn verify_attestation(&self, doc_key: &str) -> Result<Value> {
        let simple = self.load_simple_agent()?;
        let result = jacs::attestation::simple::verify(&simple, doc_key)
            .map_err(|e| HaiError::Provider(format!("verify_attestation failed: {e}")))?;
        serde_json::to_value(&result)
            .map_err(|e| HaiError::Provider(format!("serialize attestation result: {e}")))
    }
}

// =============================================================================
// JacsMediaProvider implementation (Layer 8) — JACS 0.10.0
// =============================================================================
//
// Local-only sign/verify for inline text and PNG/JPEG/WebP images. Each method
// reloads a `SimpleAgent` view via `load_simple_agent()` (cheap; config IO),
// then delegates to the JACS free functions in `jacs::simple::advanced`.
// PRD: docs/MEDIA_SIGNING_PRD.md §4.2 / §7 R2.

impl JacsMediaProvider for LocalJacsProvider {
    fn sign_text_file(&self, path: &str, opts: SignTextOptions) -> Result<SignTextOutcome> {
        let simple = self.load_simple_agent()?;
        jacs::simple::advanced::sign_text_file(&simple, path, opts)
            .map_err(|e| HaiError::Provider(format!("sign_text_file failed: {e}")))
    }

    fn verify_text_file(&self, path: &str, opts: VerifyTextOptions) -> Result<VerifyTextResult> {
        let simple = self.load_simple_agent()?;
        jacs::simple::advanced::verify_text_file(&simple, path, opts)
            .map_err(|e| HaiError::Provider(format!("verify_text_file failed: {e}")))
    }

    fn sign_image(
        &self,
        in_path: &str,
        out_path: &str,
        opts: SignImageOptions,
    ) -> Result<SignedMedia> {
        let simple = self.load_simple_agent()?;
        jacs::simple::advanced::sign_image(&simple, in_path, out_path, opts)
            .map_err(|e| HaiError::Provider(format!("sign_image failed: {e}")))
    }

    fn verify_image(
        &self,
        path: &str,
        opts: VerifyImageOptions,
    ) -> Result<MediaVerificationResult> {
        let simple = self.load_simple_agent()?;
        jacs::simple::advanced::verify_image(&simple, path, opts)
            .map_err(|e| HaiError::Provider(format!("verify_image failed: {e}")))
    }

    fn extract_media_signature(&self, path: &str, raw_payload: bool) -> Result<Option<String>> {
        self.extract_media_signature_with_options(path, raw_payload, Default::default())
    }

    fn extract_media_signature_with_options(
        &self,
        path: &str,
        raw_payload: bool,
        opts: crate::jacs::ExtractMediaOptions,
    ) -> Result<Option<String>> {
        let result = if raw_payload {
            jacs::simple::advanced::extract_media_signature_raw_with_options(path, opts)
        } else {
            jacs::simple::advanced::extract_media_signature_with_options(path, opts)
        };
        result.map_err(|e| HaiError::Provider(format!("extract_media_signature failed: {e}")))
    }
}

// =============================================================================
// Config resolution
// =============================================================================

fn resolve_jacs_config_path(config_path: Option<&Path>) -> PathBuf {
    if let Some(path) = config_path {
        return std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    }

    if let Ok(path) = env::var("JACS_CONFIG") {
        if !path.is_empty() {
            let path = PathBuf::from(path);
            return std::fs::canonicalize(&path).unwrap_or(path);
        }
    }

    if let Ok(path) = env::var("JACS_CONFIG_PATH") {
        if !path.is_empty() {
            let path = PathBuf::from(path);
            return std::fs::canonicalize(&path).unwrap_or(path);
        }
    }

    PathBuf::from("./jacs.config.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_paths_can_be_compared() {
        // Another test changes the working folder.
        let _guard = crate::test_support::env_lock();
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        let missing = "no-such-folder/keys";
        assert_eq!(real_path(Path::new(missing)).unwrap(), here.join(missing));
        assert_eq!(
            real_path(Path::new("src/../src")).unwrap(),
            here.join("src")
        );
        assert!(real_path(Path::new("no-such-folder/../keys")).is_err());

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            std::fs::create_dir(root.join("private")).unwrap();
            std::os::unix::fs::symlink(root.join("private"), root.join("link")).unwrap();
            let real = real_path(&root.join("link/new/keys")).unwrap();
            assert_eq!(real, root.join("private/new/keys"));
        }
    }
    use crate::jacs::JacsMediaProvider;

    #[test]
    fn canonical_config_handles_relative_paths_and_restart_without_secondary_cache() {
        let _guard = crate::test_support::env_lock();
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        let dir = tempfile::Builder::new()
            .prefix(".sdk-config-path-")
            .tempdir_in(&cwd)
            .unwrap();
        let config_path = dir.path().join("jacs.config.json");
        std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", "TestPass!123");
        LocalJacsProvider::create_agent(jacs::simple::CreateAgentParams {
            name: "canonical-config-only".into(),
            password: "TestPass!123".into(),
            config_path: config_path.display().to_string(),
            data_directory: dir.path().join("data").display().to_string(),
            key_directory: dir.path().join("keys").display().to_string(),
            algorithm: "ring-Ed25519".into(),
            default_storage: "fs".into(),
            ..Default::default()
        })
        .unwrap();
        let relative_config = config_path.strip_prefix(&cwd).unwrap();
        let provider = LocalJacsProvider::from_config_path(Some(relative_config), None).unwrap();
        let mut config: Value =
            serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        config["jacs_data_directory"] = serde_json::json!("data");
        config["jacs_key_directory"] = serde_json::json!("keys");
        provider.write_config_signed(&config).unwrap();
        // An unwritable obsolete cache path must not prevent canonical updates.
        std::fs::create_dir(dir.path().join(".haiai_resolved_jacs.config.json")).unwrap();
        let restarted = LocalJacsProvider::from_config_path(Some(&config_path), None).unwrap();
        restarted
            .update_config_email("canonical@example.test")
            .unwrap();
        let rotated = restarted
            .rotate_with_algorithm(Some("ring-Ed25519"))
            .unwrap();
        let relative_restart =
            LocalJacsProvider::from_config_path(Some(relative_config), None).unwrap();
        let agent: Value =
            serde_json::from_str(&relative_restart.export_agent_json().unwrap()).unwrap();
        assert_eq!(agent["jacsVersion"], rotated.new_version);
        assert_eq!(
            relative_restart.agent_email_from_config().as_deref(),
            Some("canonical@example.test")
        );
    }

    #[test]
    fn hybrid_upgrade_replaces_the_document_store_signer() {
        let _guard = crate::test_support::env_lock();
        let (_dir, path) = crate::test_support::create_test_agent("upgrade-storage");
        let provider = LocalJacsProvider::from_config_path(Some(&path), Some("fs")).unwrap();
        let rotated = provider
            .rotate_with_algorithm(Some(crate::HYBRID_ALGORITHM))
            .unwrap();
        assert_eq!(provider.algorithm(), crate::HYBRID_ALGORITHM);
        let stored = provider
            .sign_and_store(&serde_json::json!({"content":"rotated"}))
            .unwrap();
        let doc: Value = serde_json::from_str(&stored.json).unwrap();
        assert_eq!(
            doc["jacsSignature"]["signingAlgorithm"],
            crate::HYBRID_ALGORITHM
        );
        assert_eq!(doc["jacsSignature"]["agentVersion"], rotated.new_version);
        assert_eq!(
            doc["jacsSignature"]["publicKeyHash"],
            rotated.new_public_key_hash
        );
    }

    #[test]
    fn hybrid_creation_enrollment_and_request_auth_share_one_identity() {
        use jacs::protocol::{
            verify_request_auth_header_with_trusted_key_and_algorithm_without_replay as verify,
            SigningAlgorithm,
        };
        let fixture: Value =
            serde_json::from_str(include_str!("../../../fixtures/init_contract.json")).unwrap();
        assert_eq!(
            fixture["bootstrap_register"]["hybrid_algorithm"],
            crate::HYBRID_ALGORITHM
        );
        assert_eq!(
            fixture["bootstrap_register"]["default_algorithm"],
            CreateAgentParams::default().algorithm
        );
        let _guard = crate::test_support::env_lock();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let options = CreateAgentOptions {
            name: "hybrid-request-auth".into(),
            password: "TestPass!123".into(),
            algorithm: Some(crate::HYBRID_ALGORITHM.into()),
            config_path: Some(root.join("jacs.config.json").display().to_string()),
            data_directory: Some(root.join("data").display().to_string()),
            key_directory: Some(root.join("keys").display().to_string()),
            default_storage: Some("fs".into()),
            ..Default::default()
        };
        let mut created = LocalJacsProvider::create_agent_with_options(&options).unwrap();
        assert_eq!(created.algorithm, crate::HYBRID_ALGORITHM);
        assert!(
            !Path::new(&jacs::keystore::compat::ecosystem_private_key_path(
                &created.key_directory,
            ))
            .exists()
        );
        assert!(
            !Path::new(&jacs::keystore::compat::ecosystem_public_key_path(
                &created.key_directory,
            ))
            .exists()
        );
        // Enrollment must not switch to another identity selected by the shell.
        let _stale = TestJacsEnvOverrideGuard::set(&[
            ("JACS_AGENT_KEY_ALGORITHM", "pq2025".into()),
            ("JACS_AGENT_ID_AND_VERSION", "different:version".into()),
            (
                "JACS_KEY_DIRECTORY",
                root.join("unrelated").display().to_string(),
            ),
        ]);
        let provider =
            LocalJacsProvider::from_created_agent(&created, &options.password, Some("fs")).unwrap();
        let document: Value = serde_json::from_str(&provider.export_agent_json().unwrap()).unwrap();
        assert_eq!(document["jacsId"], created.agent_id);
        assert_eq!(document["jacsVersion"], created.version);
        assert_eq!(
            document["jacsSignature"]["signingAlgorithm"],
            crate::HYBRID_ALGORITHM
        );
        let (agent_json, pem) = provider.export_registration_identity().unwrap();
        assert_eq!(agent_json, provider.export_agent_json().unwrap());
        assert_eq!(pem, provider.public_key_pem().unwrap());
        let raw = jacs::crypt::decode_composite_public_key_bytes(pem.as_bytes()).unwrap();
        assert_eq!(pem, jacs::crypt::normalize_public_key_pem(&raw));
        let id = format!("{}:{}", created.agent_id, created.version);
        let url = "https://hai.example/api/items/a%2Fb?x=%2B&x=two";
        let body = b"\x00\xff\r\n";
        let header = provider
            .build_request_auth_header("PATCH", url, body, "hai.example")
            .unwrap();
        let check = |algorithm, entity: &[u8]| {
            verify(
                &header,
                &raw,
                algorithm,
                &id,
                "PATCH",
                url,
                entity,
                "hai.example",
                60,
            )
        };
        check(SigningAlgorithm::CompositeMldsa87P384, body).unwrap();
        assert!(check(SigningAlgorithm::CompositeMldsa87P384, b"changed").is_err());
        assert!(check(SigningAlgorithm::Pq2025, body).is_err());
        let client = crate::HaiClient::with_default_url(provider).unwrap();
        client
            .jacs_provider()
            .update_config_email("fixture@example.test")
            .unwrap();
        let cached =
            LocalJacsProvider::from_created_agent(&created, &options.password, None).unwrap();
        assert_eq!(
            cached.agent_email_from_config().as_deref(),
            Some("fixture@example.test")
        );
        created.algorithm = "pq2025".into();
        assert!(LocalJacsProvider::from_created_agent(&created, &options.password, None).is_err());
    }

    #[test]
    fn metadata_registration_uses_prior_version_and_preserves_local_update_on_failure() {
        let _guard = crate::test_support::env_lock();
        // Match tokio::test's current-thread runtime while keeping the shared
        // process-environment lock outside async code.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("metadata registration test runtime")
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(60), async {
                    for status in [200, 503] {
                        let (_dir, config_path) =
                            crate::test_support::create_test_agent("metadata-v2-boundary");
                        let provider =
                            LocalJacsProvider::from_config_path(Some(&config_path), None).unwrap();
                        let old_key = provider.public_key_pem().unwrap();
                        let mut updated: Value =
                            serde_json::from_str(&provider.export_agent_json().unwrap()).unwrap();
                        let old_key_id = format!(
                            "{}:{}",
                            updated["jacsId"].as_str().unwrap(),
                            updated["jacsVersion"].as_str().unwrap()
                        );
                        updated["jacsName"] = serde_json::json!("updated-with-current-key");
                        let server = httpmock::MockServer::start_async().await;
                        let captured = Arc::new(Mutex::new(Vec::new()));
                        let seen = captured.clone();
                        let registration = server
                            .mock_async(move |when, then| {
                                when.method("POST").path("/api/v1/agents/register").is_true(
                                    move |request: &httpmock::HttpMockRequest| {
                                        let header = request.headers()["authorization"]
                                            .to_str()
                                            .unwrap()
                                            .to_string();
                                        seen.lock().unwrap().push((header, request.body_vec()));
                                        true
                                    },
                                );
                                then.status(status);
                            })
                            .await;
                        let client = crate::HaiClient::new(
                            provider,
                            crate::HaiClientOptions {
                                base_url: server.base_url(),
                                request_auth_audience: "metadata.staging".into(),
                                max_retries: 0,
                                ..Default::default()
                            },
                        )
                        .unwrap();
                        let result = client.update_agent(&updated.to_string()).await.unwrap();
                        assert_eq!(result.registered_with_hai, status == 200);
                        registration.assert_calls_async(1).await;
                        let captured = captured.lock().unwrap();
                        let (header, body) = &captured[0];
                        let claims =
                            jacs::protocol::inspect_unverified_request_auth_header(header).unwrap();
                        assert_eq!(claims.key_id, old_key_id);
                        assert_eq!(
                            serde_json::from_slice::<Value>(body).unwrap(),
                            serde_json::json!({"agent_json":result.signed_agent_json})
                        );
                        jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay(
                            header,
                            old_key.as_bytes(),
                            &old_key_id,
                            "POST",
                            &server.url("/api/v1/agents/register"),
                            body,
                            "metadata.staging",
                            60,
                        )
                        .unwrap();
                        let restarted =
                            LocalJacsProvider::from_config_path(Some(&config_path), None).unwrap();
                        let local: Value =
                            serde_json::from_str(&restarted.export_agent_json().unwrap()).unwrap();
                        assert_eq!(local["jacsVersion"], result.new_version);
                        assert_eq!(local["jacsName"], "updated-with-current-key");
                        assert_eq!(restarted.public_key_pem().unwrap(), old_key);
                        let current_header = restarted
                            .build_request_auth_header(
                                "GET",
                                &server.url("/local-check"),
                                &[],
                                "metadata.staging",
                            )
                            .unwrap();
                        let current =
                            jacs::protocol::inspect_unverified_request_auth_header(&current_header)
                                .unwrap();
                        assert_eq!(
                            current.key_id,
                            format!("{}:{}", result.jacs_id, result.new_version)
                        );
                    }
                })
                .await
                .expect("metadata registration test timeout");
            });
    }

    #[test]
    fn rotation_registration_authenticates_exact_new_document_with_old_key() {
        let _guard = crate::test_support::env_lock();
        let (_dir, config_path) = crate::test_support::create_test_agent("rotation-v2-boundary");
        let provider = LocalJacsProvider::from_config_path(Some(&config_path), None).unwrap();
        assert!(provider
            .build_auth_header_jacs()
            .unwrap_err()
            .to_string()
            .contains("build_request_auth_header"));
        let mut updated: Value =
            serde_json::from_str(&provider.export_agent_json().unwrap()).unwrap();
        updated["jacsName"] = serde_json::json!("updated-before-rotation");
        let updated = provider.update_agent(&updated.to_string()).unwrap();
        provider
            .update_config_email("rotated@example.test")
            .unwrap();
        let old_key = provider.public_key_pem().unwrap();
        let url = "https://hai.example/api/v1/agents/register";
        let prepared = provider
            .rotate_for_registration(url, "hai.ai", Some("ring-Ed25519"))
            .unwrap();
        assert_eq!(prepared.result.old_version, updated.new_version);
        let rotated_agent: Value =
            serde_json::from_str(&prepared.result.signed_agent_json).unwrap();
        assert_eq!(rotated_agent["jacsName"], "updated-before-rotation");
        assert_eq!(
            provider.agent_email_from_config().as_deref(),
            Some("rotated@example.test")
        );
        let claims =
            jacs::protocol::inspect_unverified_request_auth_header(&prepared.auth_header).unwrap();
        assert_eq!(
            claims.key_id,
            format!(
                "{}:{}",
                prepared.result.jacs_id, prepared.result.old_version
            )
        );
        let payload: Value = serde_json::from_slice(&prepared.body).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({"agent_json":prepared.result.signed_agent_json})
        );
        jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay(
            &prepared.auth_header,
            old_key.as_bytes(),
            &claims.key_id,
            "POST",
            url,
            &prepared.body,
            "hai.ai",
            60,
        )
        .unwrap();
        assert!(
            jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay(
                &prepared.auth_header,
                old_key.as_bytes(),
                &claims.key_id,
                "POST",
                url,
                b"{}",
                "hai.ai",
                60
            )
            .is_err()
        );
        let next_header = provider
            .build_request_auth_header("GET", "https://hai.example/api/v1/agents/me", &[], "hai.ai")
            .unwrap();
        let next_claims =
            jacs::protocol::inspect_unverified_request_auth_header(&next_header).unwrap();
        assert_eq!(
            next_claims.key_id,
            format!(
                "{}:{}",
                prepared.result.jacs_id, prepared.result.new_version
            )
        );
        let new_key = provider.public_key_pem().unwrap();
        assert_ne!(old_key, new_key);
        jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay(
            &next_header,
            new_key.as_bytes(),
            &next_claims.key_id,
            "GET",
            "https://hai.example/api/v1/agents/me",
            &[],
            "hai.ai",
            60,
        )
        .unwrap();
        let restarted = LocalJacsProvider::from_config_path(Some(&config_path), None).unwrap();
        assert_eq!(
            restarted.public_key_pem().unwrap(),
            new_key,
            "canonical config must survive restart"
        );
        let second = provider
            .rotate_for_registration(url, "hai.ai", None)
            .unwrap();
        assert_eq!(
            second.result.old_version, prepared.result.new_version,
            "a second rotation uses current identity, not startup snapshot"
        );
        let second_claims =
            jacs::protocol::inspect_unverified_request_auth_header(&second.auth_header).unwrap();
        jacs::protocol::verify_request_auth_header_with_trusted_key_without_replay(
            &second.auth_header,
            new_key.as_bytes(),
            &second_claims.key_id,
            "POST",
            url,
            &second.body,
            "hai.ai",
            60,
        )
        .unwrap();
        let exported = provider.export_agent_json().unwrap();
        let exported: Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(exported["jacsVersion"], second.result.new_version);
    }

    struct TestJacsEnvOverrideGuard(Vec<(&'static str, bool, Option<String>)>);

    impl TestJacsEnvOverrideGuard {
        fn set(entries: &[(&'static str, String)]) -> Self {
            let mut saved = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                let had_override = jacs::storage::jenv::has_jenv_override(key);
                let previous = if had_override {
                    jacs::storage::jenv::get_env_var(key, false).ok().flatten()
                } else {
                    None
                };
                saved.push((*key, had_override, previous));
                jacs::storage::jenv::set_env_var(key, value).expect("set stale jenv override");
            }
            Self(saved)
        }
    }

    impl Drop for TestJacsEnvOverrideGuard {
        fn drop(&mut self) {
            for (key, had_override, previous) in self.0.drain(..).rev() {
                if had_override {
                    if let Some(value) = previous {
                        let _ = jacs::storage::jenv::set_env_var(key, &value);
                    } else {
                        let _ = jacs::storage::jenv::clear_env_var(key);
                    }
                } else {
                    let _ = jacs::storage::jenv::clear_env_var(key);
                }
            }
        }
    }

    #[cfg(feature = "jacs-crate")]
    #[test]
    fn simple_agent_reload_uses_provider_resolved_config_over_stale_jacs_env() {
        let _guard = crate::test_support::env_lock();
        let (_dir, config_path) = crate::test_support::create_test_agent("reload-isolated");
        let provider = LocalJacsProvider::from_config_path(Some(config_path.as_path()), Some("fs"))
            .expect("local provider");

        let stale = tempfile::tempdir().expect("stale tempdir");
        let _stale_env = TestJacsEnvOverrideGuard::set(&[
            (
                "JACS_DATA_DIRECTORY",
                stale.path().join("missing_data").display().to_string(),
            ),
            (
                "JACS_KEY_DIRECTORY",
                stale.path().join("missing_keys").display().to_string(),
            ),
        ]);
        let work = tempfile::tempdir().expect("work tempdir");
        let md = work.path().join("memo.md");
        std::fs::write(&md, "The contract deadline is Friday.\n").expect("write memo");

        provider
            .sign_text_file(
                md.to_str().expect("utf8 path"),
                SignTextOptions {
                    backup: false,
                    ..Default::default()
                },
            )
            .expect("sign_text_file should ignore stale JACS config env");
    }

    #[test]
    fn extract_summary_from_signed_text_parses_footer() {
        let text = r#"# My Soul Document

Some markdown content here.

-----BEGIN JACS SIGNATURE-----
jacsId: 550e8400-e29b-41d4-a716-446655440000
jacsVersion: v2
jacsType: soul
jacsVersionDate: 2024-06-15T10:30:00Z
jacsSha256: abc123
jacsSignature: base64data==
-----END JACS SIGNATURE-----
"#;
        let key = "550e8400-e29b-41d4-a716-446655440000:v2";
        let summary = extract_summary_from_signed_text(text, key).unwrap();

        assert_eq!(summary.id, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(summary.version, "v2");
        assert_eq!(summary.key, key);
        assert_eq!(summary.jacs_type, "soul");
        assert_eq!(summary.content_type, "text/markdown; profile=jacs-text-v1");
        assert_eq!(summary.created_at, "2024-06-15T10:30:00Z");
        assert!(summary.logical_name.is_none());
    }

    #[test]
    fn extract_summary_returns_none_without_footer() {
        let text = "# Just plain markdown\nNo signature here.\n";
        let result = extract_summary_from_signed_text(text, "key:v1");
        assert!(result.is_none());
    }

    #[test]
    fn extract_summary_returns_none_without_required_fields() {
        // Footer exists but missing jacsId
        let text = r#"-----BEGIN JACS SIGNATURE-----
jacsVersion: v1
jacsType: soul
-----END JACS SIGNATURE-----
"#;
        let result = extract_summary_from_signed_text(text, "key:v1");
        assert!(result.is_none());
    }

    #[test]
    fn extract_summary_defaults_type_to_unknown() {
        let text = r#"-----BEGIN JACS SIGNATURE-----
jacsId: abc-123
jacsVersion: v1
-----END JACS SIGNATURE-----
"#;
        let summary = extract_summary_from_signed_text(text, "abc-123:v1").unwrap();
        assert_eq!(summary.jacs_type, "unknown");
        assert_eq!(summary.created_at, "");
    }

    #[cfg(unix)]
    #[test]
    fn real_path_resolves_dangling_symlink_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let keys = root.join("jacs_keys");
        std::fs::create_dir(&keys).unwrap();
        let link = root.join("dangling_out");
        std::os::unix::fs::symlink(keys.join("future"), &link).unwrap();
        let resolved = real_path(&link).unwrap();
        assert_eq!(resolved, keys.join("future"));
        assert!(resolved.starts_with(&keys));
    }
}
