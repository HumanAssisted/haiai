//! Publish an agent's identity at its owner's domain, and check what is there.
//!
//! JACS writes the DNS record, the web identity (`did:wba`) and the A2A Agent
//! Card, and JACS judges them. This module puts the files where verifiers fetch
//! them, fetches them again for the check and explains the result.
//!
//! Everything here is public. [`PublicIdentity`] holds no private key, so
//! neither publishing without a card nor checking needs the key password.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use jacs::a2a::v1::verify_root_card;
use jacs::agent::Agent;
use jacs::dns::bootstrap::{record_matches_public_key, select_agent_txt_records};
use jacs::public_agent::PublicAgentProjection;
use jacs::simple::{advanced::get_setup_instructions, SetupInstructions, SimpleAgent};
use jacs::w3c::{generate_w3c_well_known_documents, W3cDidOptions};

use crate::a2a::A2A_JACS_EXTENSION_URI;
use crate::client::same_origin_redirect_policy;
use crate::dns::{cause_of, domain_name, DnsResolver, TxtAnswer};
use crate::email::{check_agent_records, txt_field, DnsRecordCheck};
use crate::error::{HaiError, Result};
use crate::jacs_local::{load_public_agent, real_path};
use crate::key_format::{canonical_public_key, extract_public_key_bytes, normalize_public_key_pem};
use crate::public_address::{NotPublic, PublicOnly};

const KEY_DOCUMENT_PATH: &str = "/.well-known/jacs-pubkey.json";
const AGENT_LIST_PATH: &str = "/.well-known/agent-descriptions";
const CARD_PATH: &str = "/.well-known/agent-card.json";
const JWKS_PATH: &str = "/.well-known/jwks.json";
const DESCRIPTOR_PATH: &str = "/.well-known/jacs-agent.json";
const EXTENSION_PATH: &str = "/.well-known/jacs-extension.json";

/// The only algorithm that JACS signs an A2A 1.0 Agent Card with directly.
const CARD_ALGORITHM: &str = "pq2025";

const DNS_TTL: u32 = 3600;

/// Time limit for each request of the check, with its redirects and body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest identity document that the check reads. JACS verifiers stop there.
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// Most redirects within the domain that JACS verifiers follow.
const MAX_REDIRECTS: usize = 2;

/// Largest Agent Card or key set that the check reads. A card grows with the
/// number of skills.
const MAX_CARD_BYTES: usize = 1024 * 1024;

/// Largest file in the output folder that is read to see whose it is.
const MAX_EXISTING_BYTES: u64 = 16 * 1024 * 1024;

/// What to do about a card, or a document beside it, that is not right.
const PUBLISH_CARD_AGAIN: &str =
    "Sign the card again with `haiai publish --a2a FILE` and upload the folder";

fn provider_error(error: impl std::fmt::Display) -> HaiError {
    HaiError::Provider(error.to_string())
}

/// The public half of the agent that a JACS configuration names, at a domain.
pub struct PublicIdentity {
    agent: Arc<Mutex<Agent>>,
    public: PublicAgentProjection,
    /// The bare name, as DNS records and URLs use it.
    domain: String,
    /// The domain that the agent was created for.
    configured_domain: Option<String>,
    /// The configuration file and the key and data folders. They stay out of
    /// the folder that the owner uploads.
    private_paths: Vec<PathBuf>,
}

/// The files and the DNS record that make an agent known at a domain.
#[derive(Debug, Clone, Serialize)]
pub struct Publication {
    pub domain: String,
    pub agent_id: String,
    pub agent_version: String,
    pub algorithm: String,
    /// The web identity, `did:wba:<domain>:agent:<id>`.
    pub did: String,
    /// The folder to upload.
    pub out: PathBuf,
    /// The files that were written, relative to `out`.
    pub files: Vec<String>,
    pub dns_record: DnsTxtRecord,
    pub agent_card: AgentCardState,
    /// What the owner should know about this publication.
    pub notes: Vec<String>,
    /// The commands that JACS writes for DNS providers.
    #[serde(skip)]
    pub provider_commands: std::collections::HashMap<String, String>,
}

/// A DNS record, field by field as a DNS console wants it.
#[derive(Debug, Clone, Serialize)]
pub struct DnsTxtRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: &'static str,
    pub value: String,
}

/// Whether the Agent Card was written, and if not, why.
#[derive(Debug, Clone, Serialize)]
pub struct AgentCardState {
    pub written: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What [`PublicIdentity::check`] found at a domain.
#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub domain: String,
    pub agent_id: String,
    pub agent_version: String,
    /// True only if every required part is ok and no optional part failed.
    pub ok: bool,
    /// Whether the resolver validated the DNS answer with DNSSEC. `None` if the
    /// lookup failed, or if the resolver of this machine did it: its word for
    /// this proves nothing. A DNS-over-HTTPS server tells.
    pub dnssec: Option<bool>,
    pub checks: Vec<PartCheck>,
}

/// The state of one published part.
#[derive(Debug, Clone, Serialize)]
pub struct PartCheck {
    pub part: &'static str,
    /// The DNS name or the URL that was looked up.
    pub target: String,
    pub required: bool,
    pub status: PartStatus,
    pub message: String,
    /// What to do about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PartStatus {
    Ok,
    Failed,
    NotPublished,
}

/// Why a part is not ok, and what to do about it.
struct Problem {
    status: PartStatus,
    message: String,
    next_step: String,
}

impl Problem {
    fn failed(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self {
            status: PartStatus::Failed,
            message: message.into(),
            next_step: next_step.into(),
        }
    }

    fn not_published(message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self {
            status: PartStatus::NotPublished,
            ..Self::failed(message, next_step)
        }
    }
}

/// Settings of [`PublicIdentity::check`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CheckOptions {
    /// Who answers the DNS lookup. Without one it is the resolver that
    /// [`DNS_RESOLVER_ENV`](crate::dns::DNS_RESOLVER_ENV) names, or else the one
    /// of this machine.
    pub dns_resolver: Option<DnsResolver>,
    /// Also connect to addresses that are not on the public Internet, and
    /// through the proxy that the environment names (`HTTPS_PROXY`). For domains
    /// of your own network. Without it the check refuses such addresses and uses
    /// no proxy, because a proxy chooses the address itself.
    pub allow_private_addresses: bool,
}

/// Where the check sends its requests.
struct Servers {
    dns_resolver: DnsResolver,
    /// Scheme and host of the web server. The report names the domain.
    web_origin: String,
    https_only: bool,
    allow_private_addresses: bool,
    timeout: Duration,
}

impl PublicIdentity {
    /// Load the agent that a JACS configuration names, without its private key.
    ///
    /// `config_path` and `storage_label` are those of
    /// [`LocalJacsProvider::from_config_path`](crate::LocalJacsProvider::from_config_path).
    /// `domain` defaults to the domain that the agent was created for. JACS
    /// checks that it is a bare DNS name.
    pub fn load(
        config_path: Option<&Path>,
        storage_label: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Self> {
        let (mut agent, private_paths) = load_public_agent(config_path, storage_label, None)?;
        let mut public = PublicAgentProjection::from_agent(&agent).map_err(provider_error)?;
        let configured_domain = public.domain.as_deref().map(|domain| {
            let bare = domain.strip_prefix("https://").unwrap_or(domain);
            bare.trim_end_matches('/').to_string()
        });
        let Some(domain) = domain.or(configured_domain.as_deref()) else {
            return Err(HaiError::Validation {
                field: "domain".into(),
                message: "the agent has no domain, so one must be given".into(),
            });
        };
        let domain = domain_name(domain)?;
        if configured_domain.as_ref() != Some(&domain) {
            // JACS writes the domain of the agent into its description.
            (agent, _) = load_public_agent(config_path, storage_label, Some(&domain))?;
            public = PublicAgentProjection::from_agent(&agent).map_err(provider_error)?;
        }
        Ok(Self {
            agent: Arc::new(Mutex::new(agent)),
            public,
            domain,
            configured_domain,
            private_paths,
        })
    }

    /// The domain in the form that DNS records and URLs use.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Why JACS cannot sign an Agent Card for this agent, or `None` if it can.
    pub fn card_refusal(&self) -> Option<String> {
        (self.public.key_algorithm != CARD_ALGORITHM).then(|| {
            format!(
                "JACS signs an Agent Card only with a {CARD_ALGORITHM} key, and this agent has a {} key",
                self.public.key_algorithm
            )
        })
    }

    /// Write the public files of this agent for its domain under `out`, and
    /// return them with the DNS record.
    ///
    /// `card_documents` come from
    /// [`LocalJacsProvider::a2a_documents`](crate::LocalJacsProvider::a2a_documents).
    /// An existing file is replaced only if it is an earlier version of the same
    /// file for the same agent. If one is not, nothing is written.
    pub fn publish(
        &self,
        out: &Path,
        card_documents: Option<Vec<(String, Value)>>,
    ) -> Result<Publication> {
        let domain = &self.domain;
        let setup = self.setup_instructions()?;
        let mut documents = self.documents()?;
        let did = documents.did.clone();
        let card_written = card_documents.is_some();
        for (path, document) in card_documents.unwrap_or_default() {
            if path == KEY_DOCUMENT_PATH {
                // The card and the other files must describe one agent version.
                let own = documents.get(KEY_DOCUMENT_PATH);
                if document["agentVersion"] != own["agentVersion"]
                    || document["publicKey"] != own["publicKey"]
                {
                    return Err(HaiError::Provider(
                        "the Agent Card was signed by another agent or version".into(),
                    ));
                }
            } else {
                documents.files.push((path, document));
            }
        }

        let root = self.output_root(out)?;
        write_documents(&root, &documents.files, &self.public.jacs_id)?;

        let mut notes = Vec::new();
        if let Some(configured) = &self.configured_domain {
            if !configured.eq_ignore_ascii_case(domain) {
                notes.push(format!(
                    "This agent was created for {configured}. These files and the DNS record are \
                     for {domain}. The web identity contains the domain, so {did} is another web \
                     identity than the one at {configured}."
                ));
            }
        }
        let reason = (!card_written).then(|| {
            self.card_refusal().unwrap_or_else(|| {
                "An Agent Card is for an A2A service. To add one, describe the service in a JSON \
                 file and pass --a2a FILE"
                    .into()
            })
        });
        if !card_written && root.join(CARD_PATH.trim_start_matches('/')).exists() {
            notes.push(
                "The folder already holds an Agent Card. It was left as it is. If your agent \
                 changed since then, sign it again with --a2a FILE."
                    .into(),
            );
        }
        Ok(Publication {
            did,
            agent_id: self.public.jacs_id.clone(),
            agent_version: self.public.jacs_version.clone(),
            algorithm: self.public.key_algorithm.clone(),
            out: root,
            files: documents
                .files
                .iter()
                .map(|(path, _)| path.trim_start_matches('/').to_string())
                .collect(),
            dns_record: DnsTxtRecord {
                name: setup.dns_owner,
                record_type: "TXT",
                value: setup.dns_record_value,
            },
            agent_card: AgentCardState {
                written: card_written,
                reason,
            },
            notes,
            provider_commands: setup.provider_commands,
            domain: domain.clone(),
        })
    }

    /// Check that the domain publishes this agent: the DNS record, the key
    /// document, the web identity and, if there is one, the Agent Card with the
    /// two JACS documents beside it.
    ///
    /// The requests go to the DNS resolver and to `https://{domain}` only, and
    /// to a public address unless the options allow others. They carry no
    /// credentials, follow no redirect to another host, and end after 10
    /// seconds. The answers are compared and never stored.
    ///
    /// Everything that is wrong or missing at the domain is in the report, not
    /// in an `Err`.
    pub async fn check(&self, options: &CheckOptions) -> Result<CheckReport> {
        let dns_resolver = match &options.dns_resolver {
            Some(resolver) => resolver.clone(),
            None => DnsResolver::from_env()?.unwrap_or(DnsResolver::system()),
        };
        self.check_at(&Servers {
            dns_resolver,
            web_origin: format!("https://{}", self.domain),
            https_only: true,
            allow_private_addresses: options.allow_private_addresses,
            timeout: REQUEST_TIMEOUT,
        })
        .await
    }

    /// [`check`](Self::check) against a stand-in on this machine, which answers
    /// DNS queries at `/resolve` and serves the files. For tests.
    #[doc(hidden)]
    pub async fn check_with_local_server(&self, port: u16) -> Result<CheckReport> {
        let web_origin = format!("http://127.0.0.1:{port}");
        self.check_at(&Servers {
            dns_resolver: format!("{web_origin}/resolve").parse()?,
            web_origin,
            https_only: false,
            allow_private_addresses: true,
            // Long enough for a busy test machine.
            timeout: Duration::from_secs(60),
        })
        .await
    }

    async fn check_at(&self, servers: &Servers) -> Result<CheckReport> {
        let domain = &self.domain;
        let mut client = reqwest::Client::builder()
            .https_only(servers.https_only)
            .redirect(same_origin_redirect_policy(MAX_REDIRECTS))
            .timeout(servers.timeout);
        if !servers.allow_private_addresses {
            client = client.no_proxy().dns_resolver(Arc::new(PublicOnly));
        }
        let web = Web {
            client: client.build()?,
            no_proxy: !servers.allow_private_addresses,
            origin: &servers.web_origin,
            timeout: servers.timeout,
        };
        let expected = self.documents()?;
        let setup = self.setup_instructions()?;
        let publish_again =
            format!("Run `haiai publish --domain {domain} --out DIR` again and upload the folder");

        let dns = async {
            let answer =
                tokio::time::timeout(servers.timeout, servers.dns_resolver.agent_records(domain));
            let answer = match answer.await {
                Ok(answer) => answer,
                Err(_) => Err(HaiError::Message("the lookup took too long".into())),
            };
            let dnssec = answer.as_ref().ok().and_then(|answer| answer.dnssec);
            (self.check_dns(answer, &setup), dnssec)
        };
        let key = async {
            let published = web.key_document().await?;
            self.check_key_document(&published)
                .map_err(|message| Problem::failed(message, &publish_again))
        };
        let same = |path: &str| {
            let (web, own) = (&web, expected.get(path));
            let (path, publish_again) = (path.to_string(), &publish_again);
            async move {
                let published = web.json(&path, MAX_DOCUMENT_BYTES).await?;
                let difference = if path == AGENT_LIST_PATH {
                    list_difference(&published, own)
                } else {
                    difference(&published, own)
                };
                match difference {
                    None => Ok("matches this agent".to_string()),
                    Some(difference) => Err(Problem::failed(difference, publish_again)),
                }
            }
        };
        let ((dns, dnssec), key, did, description, list, card) = tokio::join!(
            dns,
            key,
            same(&expected.did_path),
            same(&expected.description_path),
            same(AGENT_LIST_PATH),
            self.check_card(&web),
        );

        let url = |path: &str| format!("https://{domain}{path}");
        let mut checks = vec![
            PartCheck::new("DNS record", setup.dns_owner.clone(), true, dns),
            PartCheck::new("Key document", url(KEY_DOCUMENT_PATH), true, key),
            PartCheck::new("Web identity", url(&expected.did_path), true, did),
            PartCheck::new(
                "Agent description",
                url(&expected.description_path),
                true,
                description,
            ),
            PartCheck::new("Agent list", url(AGENT_LIST_PATH), true, list),
        ];
        let has_card = !matches!(&card, Err(problem) if problem.status == PartStatus::NotPublished);
        checks.push(PartCheck::new(
            "A2A Agent Card",
            url(CARD_PATH),
            false,
            card,
        ));
        // `publish` writes these two only together with a card.
        if has_card && self.card_refusal().is_none() {
            let (descriptor, extension) =
                tokio::join!(self.check_descriptor(&web), self.check_extension(&web));
            for (part, path, result) in [
                ("JACS agent descriptor", DESCRIPTOR_PATH, descriptor),
                ("JACS A2A extension", EXTENSION_PATH, extension),
            ] {
                checks.push(PartCheck::new(part, url(path), false, result));
            }
        }
        let ok = checks.iter().all(PartCheck::passes);
        if !ok {
            let parts = checks.iter().filter(|check| !check.passes());
            let parts: Vec<_> = parts.map(|check| check.part).collect();
            tracing::warn!(%domain, agent_id = %self.public.jacs_id, ?parts, "Published identity is not ok");
        }
        Ok(CheckReport {
            domain: domain.clone(),
            agent_id: self.public.jacs_id.clone(),
            agent_version: self.public.jacs_version.clone(),
            ok,
            dnssec,
            checks,
        })
    }

    fn check_dns(
        &self,
        answer: Result<TxtAnswer>,
        setup: &SetupInstructions,
    ) -> std::result::Result<String, Problem> {
        let domain = &self.domain;
        let add = format!(
            "Add a TXT record at {} with the value `{}`. A change can take an hour or more to \
             appear everywhere",
            setup.dns_owner, setup.dns_record_value
        );
        let replace = |what: &str| format!("{what}. {add}");
        let records = answer
            .map_err(|error| {
                let reason = match error {
                    HaiError::Provider(reason) => reason,
                    error => error.to_string(),
                };
                Problem::failed(
                    format!("cannot be looked up: {}", shown(&reason)),
                    "Check your connection. If it works, check the name servers and the DNSSEC \
                     setup of the domain. Then try again",
                )
            })?
            .records;
        let agent_id = &self.public.jacs_id;
        let public_key = &self.public.public_key;
        let check = check_agent_records(
            &records,
            domain,
            agent_id,
            &normalize_public_key_pem(public_key),
        )
        .map_err(|error| Problem::failed(error.to_string(), &add))?;
        match check {
            DnsRecordCheck::Verified => {}
            DnsRecordCheck::VerifiedOlderForm => {
                return Err(Problem::failed(
                    "only a record in the older haiai form names this key; JACS verifiers do not \
                     read it",
                    replace("Remove that record"),
                ))
            }
            DnsRecordCheck::NoRecord => {
                let named = records.iter();
                let named: Vec<_> = named
                    .filter_map(|record| txt_field(record, "jacs_agent_id"))
                    .collect();
                if named.contains(&agent_id.as_str()) {
                    return Err(Problem::failed(
                        "a record names this agent, but not with the value that JACS writes",
                        replace("Remove that record"),
                    ));
                }
                return Err(match named.first() {
                    Some(other) => Problem::failed(
                        format!("there is only a record for another agent, {}", shown(other)),
                        &add,
                    ),
                    None => Problem::not_published("there is no record for an agent", &add),
                });
            }
            DnsRecordCheck::OtherKey => {
                return Err(Problem::failed(
                    "the record names this agent with another key",
                    replace("Remove the old record of this agent"),
                ))
            }
            DnsRecordCheck::Refused(reason) => {
                return Err(Problem::failed(
                    format!("the record for this agent is broken: {}", shown(&reason)),
                    replace("Remove the broken record"),
                ))
            }
        }

        // Verifiers fetch the key where the record says, so the key document
        // that is checked next must be the one that they read.
        let standard = url::Url::parse(&format!("https://{domain}{KEY_DOCUMENT_PATH}")).ok();
        let own = select_agent_txt_records(&records, domain, agent_id)
            .map_err(|error| Problem::failed(error.to_string(), &add))?;
        let elsewhere = own
            .iter()
            .filter(|record| record_matches_public_key(record, public_key))
            .filter_map(|record| record.uri.as_deref())
            .find(|uri| url::Url::parse(uri).ok() != standard);
        match elsewhere {
            Some(uri) => Err(Problem::failed(
                format!(
                    "the record sends verifiers to {} for the key, which this check does not read",
                    shown(uri)
                ),
                replace("Remove that record"),
            )),
            None => Ok("names this agent and its key".into()),
        }
    }

    fn check_key_document(&self, published: &Value) -> std::result::Result<String, String> {
        let text = |field: &str| published[field].as_str().unwrap_or_default();
        for (field, own, what) in [
            ("agentId", &self.public.jacs_id, "agent"),
            ("agentVersion", &self.public.jacs_version, "agent version"),
            ("algorithm", &self.public.key_algorithm, "algorithm"),
        ] {
            if text(field) != own {
                return Err(format!(
                    "is for {what} {}, and yours is {own}",
                    shown(text(field))
                ));
            }
        }
        // JACS verifiers read base64 and PEM, both of the raw key and of its SPKI.
        let key = text("publicKey").trim();
        let key = if key.starts_with("-----BEGIN") {
            extract_public_key_bytes(key).ok()
        } else {
            let decoded = jacs::crypt::base64_decode(key).ok();
            decoded.and_then(|key| canonical_public_key(&key).ok())
        };
        if key.as_ref() != Some(&self.public.public_key) {
            return Err("holds another key than yours".into());
        }
        if text("publicKeyHash") != self.public.public_key_hash {
            return Err("holds a wrong publicKeyHash".into());
        }
        Ok("holds this agent's id, version, algorithm and key".into())
    }

    /// Verify the Agent Card with this agent's own key. The key that the domain
    /// publishes for the card counts only if it is the same.
    async fn check_card(&self, web: &Web<'_>) -> std::result::Result<String, Problem> {
        let card = match web.json(CARD_PATH, MAX_CARD_BYTES).await {
            Err(problem) if problem.status == PartStatus::NotPublished => {
                return Err(Problem::not_published(
                    "optional; other A2A agents look for it",
                    "Nothing, unless your agent offers an A2A service",
                ))
            }
            card => card?,
        };
        let sign_again = format!("{PUBLISH_CARD_AGAIN}, or remove the card");
        if let Some(refusal) = self.card_refusal() {
            return Err(Problem::failed(
                format!("a card is published that is not signed with this agent's key: {refusal}"),
                "Remove the card",
            ));
        }
        let jwks = web
            .json(JWKS_PATH, MAX_CARD_BYTES)
            .await
            .map_err(|problem| {
                Problem::failed(
                    format!(
                        "its key set at {JWKS_PATH} cannot be used: {}",
                        problem.message
                    ),
                    &sign_again,
                )
            })?;
        let mut reason = format!("{JWKS_PATH} holds no key");
        for key in jwks["keys"].as_array().into_iter().flatten() {
            let (id, version) = (&self.public.jacs_id, &self.public.jacs_version);
            match verify_root_card(&card, key, id, version, &self.public.public_key) {
                Ok(()) => return Ok("signed by this agent".into()),
                Err(error) => reason = error.to_string(),
            }
        }
        Err(Problem::failed(
            format!("is not a card that this agent signed: {}", shown(&reason)),
            sign_again,
        ))
    }

    /// The descriptor beside the card must name the same agent, version and key.
    async fn check_descriptor(&self, web: &Web<'_>) -> std::result::Result<String, Problem> {
        let mut published = self.beside_card(web, DESCRIPTOR_PATH).await?;
        let own = json!({
            "agentId": self.public.jacs_id,
            "agentVersion": self.public.jacs_version,
            "keyAlgorithm": self.public.key_algorithm,
            "publicKeyHash": self.public.public_key_hash,
        });
        if let Some(fields) = published.as_object_mut() {
            fields.retain(|field, _| own.get(field).is_some());
        }
        match difference(&published, &own) {
            None => Ok("names this agent's id, version, algorithm and key".into()),
            Some(difference) => Err(Problem::failed(difference, PUBLISH_CARD_AGAIN)),
        }
    }

    /// The extension document is the same for every agent and names none.
    async fn check_extension(&self, web: &Web<'_>) -> std::result::Result<String, Problem> {
        let published = self.beside_card(web, EXTENSION_PATH).await?;
        if published["uri"] != A2A_JACS_EXTENSION_URI {
            return Err(Problem::failed(
                "is not the JACS extension that the card names",
                PUBLISH_CARD_AGAIN,
            ));
        }
        Ok("describes the JACS extension that the card names".into())
    }

    /// A document that `publish` writes together with a card. Verifiers of the
    /// card do not need it.
    async fn beside_card(&self, web: &Web<'_>, path: &str) -> std::result::Result<Value, Problem> {
        web.json(path, MAX_CARD_BYTES).await.map_err(|problem| {
            if problem.status == PartStatus::NotPublished {
                Problem::not_published(
                    format!(
                        "{}; optional, the card is valid without it",
                        problem.message
                    ),
                    "Upload the whole folder that `haiai publish --a2a FILE` wrote",
                )
            } else {
                problem
            }
        })
    }

    fn setup_instructions(&self) -> Result<SetupInstructions> {
        let agent = SimpleAgent::from_shared_agent(self.agent.clone(), None, true);
        get_setup_instructions(&agent, &self.domain, DNS_TTL).map_err(provider_error)
    }

    /// The files that every agent publishes at its domain.
    fn documents(&self) -> Result<Documents> {
        let agent = self.agent.lock().map_err(provider_error)?;
        let options = W3cDidOptions {
            origin: Some(format!("https://{}", self.domain)),
        };
        let mut files =
            generate_w3c_well_known_documents(&agent, options).map_err(provider_error)?;
        let path_of = |name: &str| {
            let mut paths = files.iter().map(|(path, _)| path);
            paths.find(|path| path.ends_with(name)).cloned()
        };
        let (Some(did_path), Some(description_path)) =
            (path_of("/did.json"), path_of("/description.json"))
        else {
            return Err(HaiError::Provider("JACS wrote no web identity".into()));
        };
        // JACS writes this document only together with a signed card. Its fields
        // are what the JACS key resolver reads, for every algorithm.
        files.insert(
            0,
            (
                KEY_DOCUMENT_PATH.into(),
                json!({
                    "publicKey": self.public.public_key_base64,
                    "publicKeyHash": self.public.public_key_hash,
                    "algorithm": self.public.key_algorithm,
                    "agentId": self.public.jacs_id,
                    "agentVersion": self.public.jacs_version,
                    "timestamp": jacs::time_utils::now_rfc3339(),
                }),
            ),
        );
        let mut documents = Documents {
            files,
            did: String::new(),
            did_path,
            description_path,
        };
        documents.did = documents.get(&documents.did_path)["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        Ok(documents)
    }

    /// The real path of the folder to write to. It must not contain the keys,
    /// the data or the configuration of the agent, because the owner uploads it,
    /// and it must not lie in one of their folders.
    fn output_root(&self, out: &Path) -> Result<PathBuf> {
        let refuse = |message: String| HaiError::Validation {
            field: "out".into(),
            message,
        };
        let root = real_path(out).map_err(|error| refuse(error.to_string()))?;
        for private in &self.private_paths {
            if root.starts_with(private) || private.starts_with(&root) {
                return Err(refuse(format!(
                    "{} and {} must not contain each other, because you upload the first and the \
                     second is private. Choose a separate folder, such as ./public",
                    root.display(),
                    private.display()
                )));
            }
        }
        Ok(root)
    }
}

/// Paths and contents of the files that every agent publishes.
struct Documents {
    files: Vec<(String, Value)>,
    did: String,
    did_path: String,
    description_path: String,
}

impl Documents {
    fn get(&self, path: &str) -> &Value {
        let mut files = self.files.iter();
        let file = files.find(|(own, _)| own == path);
        file.map_or(&Value::Null, |(_, document)| document)
    }
}

impl PartCheck {
    fn new(
        part: &'static str,
        target: String,
        required: bool,
        result: std::result::Result<String, Problem>,
    ) -> Self {
        let (status, message, next_step) = match result {
            Ok(message) => (PartStatus::Ok, message, None),
            Err(problem) => (problem.status, problem.message, Some(problem.next_step)),
        };
        Self {
            part,
            target,
            required,
            status,
            message,
            next_step,
        }
    }

    fn passes(&self) -> bool {
        match self.status {
            PartStatus::Ok => true,
            PartStatus::NotPublished => !self.required,
            PartStatus::Failed => false,
        }
    }
}

/// The web server that is checked.
struct Web<'a> {
    client: reqwest::Client,
    /// The client does not use the proxy that the environment may name.
    no_proxy: bool,
    origin: &'a str,
    timeout: Duration,
}

impl Web<'_> {
    /// Fetch the key document under the rules of the JACS key resolver, which
    /// refuses other content types and compressed answers.
    async fn key_document(&self) -> std::result::Result<Value, Problem> {
        let (value, headers) = self.fetch(KEY_DOCUMENT_PATH, MAX_DOCUMENT_BYTES).await?;
        let header = |name: &str| {
            let mut values = headers.get_all(name).iter();
            (values.next().and_then(|v| v.to_str().ok()), values.next())
        };
        let content_type = match header("content-type") {
            (Some(content_type), None) => content_type,
            _ => "",
        };
        let mime = content_type.split(';').next().unwrap_or_default().trim();
        if !mime.eq_ignore_ascii_case("application/json") {
            return Err(Problem::failed(
                format!(
                    "is served with the content type {}, and JACS verifiers accept only \
                     application/json",
                    shown(content_type)
                ),
                "Set the content type of this file to application/json at your web host",
            ));
        }
        if let (Some(encoding), _) = header("content-encoding") {
            if !encoding.eq_ignore_ascii_case("identity") {
                return Err(Problem::failed(
                    "is served compressed to clients that did not ask for it, and JACS verifiers \
                     refuse that",
                    "Turn off forced compression for this file at your web host",
                ));
            }
        }
        Ok(value)
    }

    async fn json(&self, path: &str, limit: usize) -> std::result::Result<Value, Problem> {
        self.fetch(path, limit).await.map(|(value, _)| value)
    }

    async fn fetch(
        &self,
        path: &str,
        limit: usize,
    ) -> std::result::Result<(Value, reqwest::header::HeaderMap), Problem> {
        let upload = "Upload the folder that `haiai publish` wrote, with its hidden .well-known \
                      folder, to the root of the web site";
        let transport = |error: reqwest::Error| self.transport_problem(error);
        let request = self.client.get(format!("{}{path}", self.origin));
        let mut response = request
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .send()
            .await
            .map_err(transport)?;

        let status = response.status().as_u16();
        if matches!(status, 404 | 410) {
            return Err(Problem::not_published(
                format!("the server answers {status}"),
                upload,
            ));
        }
        if !response.status().is_success() {
            return Err(Problem::failed(
                format!("the server answers {status}"),
                "Make the file readable for everybody. For a file that does not exist, the server \
                 should answer 404",
            ));
        }
        let headers = response.headers().clone();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            body.extend_from_slice(&chunk);
            if body.len() > limit {
                return Err(Problem::failed(
                    format!("is larger than {} KiB, so it was not read", limit / 1024),
                    upload,
                ));
            }
        }
        let content_type = headers.get("content-type").and_then(|v| v.to_str().ok());
        let web_page = content_type.is_some_and(|value| value.trim().starts_with("text/html"));
        match jacs::strict_json::parse_strict_json_slice(&body) {
            Ok(value) => Ok((value, headers)),
            // Some sites answer with a page for every path that they do not know.
            Err(_) if web_page => Err(Problem::not_published(
                "the server answers with a web page",
                upload,
            )),
            Err(_) => Err(Problem::failed("is not valid JSON", upload)),
        }
    }

    fn transport_problem(&self, error: reqwest::Error) -> Problem {
        if error.is_timeout() {
            return Problem::failed(
                format!("no answer within {} seconds", self.timeout.as_secs_f32()),
                "Check that the web server is running and try again",
            );
        }
        if error.is_redirect() {
            return Problem::failed(
                "the server redirects to another host or too often, and verifiers do not follow",
                "Serve the file at this address, without a redirect",
            );
        }
        if let Some(refused) = find_cause::<NotPublic>(&error) {
            return Problem::failed(
                format!("was not fetched: {refused}"),
                "Let the domain lead to a public web server. If it is for your own network only, \
                 check it with --allow-private-addresses",
            );
        }
        let mut next_step = String::from(
            "Check that the domain points to your web server and that it has a valid certificate",
        );
        let proxies = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
        if self.no_proxy && proxies.iter().any(|name| std::env::var_os(name).is_some()) {
            next_step.push_str(
                ". This check did not use your proxy, because a proxy chooses the address itself. \
                 To use it, add --allow-private-addresses",
            );
        }
        Problem::failed(
            format!("cannot be fetched: {}", shown(&cause_of(&error))),
            next_step,
        )
    }
}

/// The first cause of this type behind an error.
fn find_cause<'a, T: std::error::Error + 'static>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    let causes = std::iter::successors(Some(error), |error| error.source());
    causes.into_iter().find_map(|error| error.downcast_ref())
}

/// Text from a server, safe to print on a terminal.
fn shown(text: &str) -> String {
    const LONGEST: usize = 120;
    if text.is_empty() {
        return "(none)".into();
    }
    let mut shown = String::new();
    for (index, c) in text.chars().enumerate() {
        match c {
            _ if index == LONGEST => {
                shown.push_str("...");
                break;
            }
            '\'' | '"' | '\\' => shown.push(c),
            _ => shown.extend(c.escape_debug()),
        }
    }
    shown
}

/// Which fields of a published document differ from the one that this agent
/// would publish.
fn difference(published: &Value, own: &Value) -> Option<String> {
    if published == own {
        return None;
    }
    let (Some(published), Some(own)) = (published.as_object(), own.as_object()) else {
        return Some("is not the document of this agent".into());
    };
    let mut fields: Vec<_> = own
        .iter()
        .filter(|(field, value)| published.get(*field) != Some(value))
        .map(|(field, _)| field.as_str())
        .collect();
    if published.keys().any(|field| !own.contains_key(field)) {
        fields.push("additional fields");
    }
    Some(format!("differs from this agent in: {}", fields.join(", ")))
}

/// Like [`difference`]; the list may also name other agents at the domain.
fn list_difference(published: &Value, own: &Value) -> Option<String> {
    let items = published["items"].as_array();
    if !items.is_some_and(|items| items.contains(&own["items"][0])) {
        return Some("does not list this agent as published here".into());
    }
    let mut published = published.clone();
    published["items"] = own["items"].clone();
    difference(&published, own)
}

/// Whether `existing` is an earlier version of the file that is about to be
/// written for this agent. Anything else belongs to somebody else.
fn is_own_file(path: &str, existing: &Value, agent_id: &str) -> bool {
    let text = |pointer: &str| existing.pointer(pointer).and_then(Value::as_str);
    let only = |list: &str| existing[list].as_array().is_some_and(|l| l.len() == 1);
    match path.rsplit('/').next().unwrap_or_default() {
        "jacs-pubkey.json" | "jacs-agent.json" => text("/agentId") == Some(agent_id),
        "did.json" | "description.json" => text("/jacs/jacsId") == Some(agent_id),
        "agent-descriptions" => {
            only("items")
                && text("/items/0/did").is_some_and(|did| did.ends_with(&format!(":{agent_id}")))
        }
        "agent-card.json" => {
            let mut extensions = existing["capabilities"]["extensions"]
                .as_array()
                .into_iter()
                .flatten();
            extensions.any(|extension| extension["params"]["jacsId"] == agent_id)
        }
        // These two name no agent. The caller looks at the card beside them.
        "jwks.json" => only("keys") && text("/keys/0/alg") == Some("ML-DSA-87"),
        "jacs-extension.json" => text("/uri") == Some(A2A_JACS_EXTENSION_URI),
        _ => false,
    }
}

/// Write all documents under `root`, each one completely or not at all. The old
/// files are replaced only when all new ones are on the disk.
fn write_documents(root: &Path, documents: &[(String, Value)], agent_id: &str) -> Result<()> {
    // Look at every path before the first file is written.
    let mut targets = Vec::with_capacity(documents.len());
    for (path, document) in documents {
        let target = inspect_target(root, path, document, agent_id)?;
        let serialized = serde_json::to_string_pretty(document)? + "\n";
        let max_bytes = match path.as_str() {
            CARD_PATH | JWKS_PATH | DESCRIPTOR_PATH | EXTENSION_PATH => MAX_CARD_BYTES,
            _ => MAX_DOCUMENT_BYTES,
        };
        if serialized.len() > max_bytes {
            return Err(HaiError::Message(format!(
                "{} is {} bytes, which exceeds the {}-byte limit that `haiai publish --check` accepts. Nothing was written",
                target.display(),
                serialized.len(),
                max_bytes
            )));
        }
        targets.push((target, serialized));
    }
    let failed = |target: &Path, error: std::io::Error| {
        HaiError::Message(format!("cannot write {}: {error}", target.display()))
    };
    let mut written = Vec::with_capacity(targets.len());
    for (target, text) in targets {
        let failed = |error| failed(&target, error);
        let folder = target.parent().unwrap_or(root);
        fs::create_dir_all(folder).map_err(failed)?;
        let mut file = tempfile::NamedTempFile::new_in(folder).map_err(failed)?;
        file.write_all(text.as_bytes()).map_err(failed)?;
        // Temporary files are private, but a web server reads these.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let everybody_reads = fs::Permissions::from_mode(0o644);
            file.as_file()
                .set_permissions(everybody_reads)
                .map_err(failed)?;
        }
        // Snapshot any existing regular file so we can roll back if a later rename fails.
        let backup = if target.exists() {
            let existing_bytes = fs::read(&target).map_err(failed)?;
            let mut backup_file = tempfile::NamedTempFile::new_in(folder).map_err(failed)?;
            backup_file.write_all(&existing_bytes).map_err(failed)?;
            #[cfg(unix)]
            {
                if let Ok(meta) = fs::metadata(&target) {
                    let _ = backup_file.as_file().set_permissions(meta.permissions());
                }
            }
            Some(backup_file)
        } else {
            None
        };
        written.push((file, target, backup));
    }
    let mut committed: Vec<(PathBuf, Option<tempfile::NamedTempFile>)> =
        Vec::with_capacity(written.len());
    for (file, target, backup) in written {
        if let Err(error) = file.persist(&target) {
            let mut rollback_issues = Vec::new();
            for (prev_target, prev_backup) in committed.into_iter().rev() {
                match prev_backup {
                    Some(backup_file) => {
                        if let Err(restore_err) = backup_file.persist(&prev_target) {
                            let kept = restore_err.file.keep();
                            let recovery_note = match kept {
                                Ok((_, path)) => {
                                    format!(" (recovery copy kept at {})", path.display())
                                }
                                Err(keep_err) => format!(
                                    " (could not preserve recovery copy: {})",
                                    keep_err.error
                                ),
                            };
                            rollback_issues.push(format!(
                                "failed to restore {}: {}{recovery_note}",
                                prev_target.display(),
                                restore_err.error
                            ));
                        }
                    }
                    None => {
                        if let Err(remove_err) = fs::remove_file(&prev_target) {
                            rollback_issues.push(format!(
                                "failed to remove newly written {}: {remove_err}",
                                prev_target.display()
                            ));
                        }
                    }
                }
            }
            if rollback_issues.is_empty() {
                return Err(failed(&target, error.error));
            }
            return Err(HaiError::Message(format!(
                "cannot write {}: {}; rollback was incomplete: {}",
                target.display(),
                error.error,
                rollback_issues.join("; ")
            )));
        }
        committed.push((target, backup));
    }
    Ok(())
}

/// A document that is already in the folder. Anything but a file of a usual size
/// is none, and is not read: a pipe would wait for ever.
fn read_document(file: &Path) -> Option<Value> {
    let regular = |metadata: fs::Metadata| {
        (metadata.is_file() && metadata.len() <= MAX_EXISTING_BYTES).then_some(())
    };
    regular(fs::symlink_metadata(file).ok()?)?;
    let mut text = Vec::new();
    let file = fs::File::open(file).ok()?;
    regular(file.metadata().ok()?)?;
    file.take(MAX_EXISTING_BYTES).read_to_end(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}

/// The place of a document under `root`, if this agent may write there.
fn inspect_target(root: &Path, path: &str, document: &Value, agent_id: &str) -> Result<PathBuf> {
    let refuse = |target: &Path, reason: &str| {
        Err(HaiError::Message(format!(
            "{} {reason}. Nothing was written",
            target.display()
        )))
    };
    let mut target = root.to_path_buf();
    for part in Path::new(path.trim_start_matches('/')).components() {
        let Component::Normal(name) = part else {
            return refuse(root, "cannot hold a file with an unsafe name");
        };
        target.push(name);
        match fs::symlink_metadata(&target) {
            Ok(found) if found.file_type().is_symlink() => {
                return refuse(
                    &target,
                    "is a symbolic link, which could lead out of the folder",
                )
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return refuse(&target, &format!("cannot be inspected: {error}")),
        }
    }
    if target.exists() {
        let read = |file: &Path| read_document(file).unwrap_or(Value::Null);
        let existing = read(&target);
        let own = is_own_file(path, &existing, agent_id)
            && match path {
                JWKS_PATH | EXTENSION_PATH => {
                    let card = read(&root.join(CARD_PATH.trim_start_matches('/')));
                    is_own_file(CARD_PATH, &card, agent_id)
                }
                _ => true,
            };
        if !own && existing != *document {
            return refuse(
                &target,
                "exists and was not written by `haiai publish` for this agent. Move it away or \
                 choose another folder",
            );
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use httpmock::MockServer;

    use crate::{CreateAgentOptions, CreateAgentResult, LocalJacsProvider, HYBRID_ALGORITHM};

    const DOMAIN: &str = "agent.example.com";
    const PASSWORD: &str = "TestPass!123";
    const SERVICE: &str = r#"{
        "protocolVersion": "1.0",
        "messagingUrl": "https://agent.example.com/a2a",
        "skills": [{"id": "echo", "name": "Echo", "description": "Repeats a message", "tags": ["test"]}],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"]
    }"#;

    struct TestAgent {
        root: PathBuf,
        created: CreateAgentResult,
        identity: PublicIdentity,
        _dir: tempfile::TempDir,
    }

    impl TestAgent {
        fn new(algorithm: &str) -> Self {
            Self::created_for(Some(DOMAIN), algorithm)
        }

        /// Create an agent, and load its public half without the password.
        fn created_for(domain: Option<&str>, algorithm: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let path = |name: &str| Some(root.join(name).display().to_string());
            let options = CreateAgentOptions {
                name: "publish-agent".into(),
                password: PASSWORD.into(),
                algorithm: Some(algorithm.into()),
                config_path: path("jacs.config.json"),
                data_directory: path("data"),
                key_directory: path("keys"),
                domain: domain.map(String::from),
                default_storage: Some("fs".into()),
                ..Default::default()
            };
            let _guard = crate::test_support::env_lock();
            let created = LocalJacsProvider::create_agent_with_options(&options).unwrap();
            let password = std::env::var_os("JACS_PRIVATE_KEY_PASSWORD");
            std::env::remove_var("JACS_PRIVATE_KEY_PASSWORD");
            let config = root.join("jacs.config.json");
            if domain.is_none() {
                assert!(PublicIdentity::load(Some(&config), None, None).is_err());
            }
            let missing = domain.is_none().then_some(DOMAIN);
            let identity = PublicIdentity::load(Some(&config), None, missing);
            if let Some(password) = password {
                std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", password);
            }
            Self {
                identity: identity.unwrap(),
                root,
                created,
                _dir: dir,
            }
        }

        fn provider(&self) -> LocalJacsProvider {
            let _guard = crate::test_support::env_lock();
            LocalJacsProvider::from_created_agent(&self.created, PASSWORD, None).unwrap()
        }

        fn publish(&self, with_card: bool) -> Publication {
            let card = with_card.then(|| self.provider().a2a_documents(SERVICE).unwrap());
            self.identity
                .publish(&self.root.join("public"), card)
                .unwrap()
        }

        fn at(&self, domain: &str) -> Result<PublicIdentity> {
            let _guard = crate::test_support::env_lock();
            PublicIdentity::load(
                Some(&self.root.join("jacs.config.json")),
                None,
                Some(domain),
            )
        }

        fn site(&self, with_card: bool) -> Site {
            Site::of(&self.publish(with_card))
        }

        async fn check(&self, site: &Site) -> CheckReport {
            self.check_within(site, Duration::from_secs(60)).await
        }

        async fn check_within(&self, site: &Site, timeout: Duration) -> CheckReport {
            let server = site.start();
            let servers = Servers {
                dns_resolver: server.url("/resolve").parse().unwrap(),
                web_origin: server.base_url(),
                https_only: false,
                allow_private_addresses: true,
                timeout,
            };
            self.identity.check_at(&servers).await.unwrap()
        }

        /// The path of a file below the agent's own folder.
        fn own_path(&self, name: &str) -> String {
            format!("/agent/{}/{name}", self.created.agent_id)
        }
    }

    /// What a domain serves: DNS records and the answers for its paths.
    #[derive(Clone)]
    struct Site {
        records: Vec<String>,
        answers: BTreeMap<String, Answer>,
    }

    #[derive(Clone)]
    struct Answer {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
        delay: Duration,
    }

    impl Answer {
        fn new(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status: 200,
                headers: vec![("Content-Type", content_type.into())],
                body: body.into(),
                delay: Duration::ZERO,
            }
        }

        fn json(document: &Value) -> Self {
            Self::new("application/json", document.to_string())
        }
    }

    impl Site {
        /// Serve what was written, and answer DNS queries with what was printed.
        fn of(publication: &Publication) -> Self {
            let answers = publication.files.iter().map(|file| {
                let body = fs::read(publication.out.join(file)).unwrap();
                (format!("/{file}"), Answer::new("application/json", body))
            });
            Self {
                records: vec![publication.dns_record.value.clone()],
                answers: answers.collect(),
            }
        }

        fn json(&self, path: &str) -> Value {
            serde_json::from_slice(&self.answers[path].body).unwrap()
        }

        /// The site with one document changed.
        fn edited(&self, path: &str, edit: impl FnOnce(&mut Value)) -> Self {
            let mut document = self.json(path);
            edit(&mut document);
            self.with(path, Answer::json(&document))
        }

        fn with(&self, path: &str, answer: Answer) -> Self {
            let mut site = self.clone();
            site.answers.insert(path.into(), answer);
            site
        }

        fn without(&self, path: &str) -> Self {
            let mut site = self.clone();
            site.answers.remove(path).unwrap();
            site
        }

        fn with_records(&self, records: &[&str]) -> Self {
            let mut site = self.clone();
            site.records = records.iter().map(|record| record.to_string()).collect();
            site
        }

        fn start(&self) -> MockServer {
            let server = MockServer::start();
            let records = self
                .records
                .iter()
                .map(|record| json!({"type": 16, "data": record}));
            let answer = json!({"Status": 0, "AD": true, "Answer": records.collect::<Vec<_>>()});
            server.mock(|when, then| {
                when.method("GET")
                    .path("/resolve")
                    .query_param("name", format!("_v1.agent.jacs.{DOMAIN}."))
                    .query_param("type", "TXT");
                then.status(200).json_body(answer);
            });
            for (path, answer) in &self.answers {
                server.mock(|when, then| {
                    when.method("GET")
                        .path(path)
                        .header_missing("authorization")
                        .header_missing("cookie");
                    let then = then.status(answer.status).delay(answer.delay);
                    let then = answer
                        .headers
                        .iter()
                        .fold(then, |then, (name, value)| then.header(*name, value));
                    then.body(&answer.body);
                });
            }
            server
        }
    }

    fn part<'a>(report: &'a CheckReport, name: &str) -> &'a PartCheck {
        let mut checks = report.checks.iter();
        checks.find(|check| check.part == name).expect(name)
    }

    /// The parts that are not ok, and the reason of the first one.
    fn not_ok(report: &CheckReport) -> (Vec<(&'static str, PartStatus)>, String) {
        let parts: Vec<_> = report
            .checks
            .iter()
            .filter(|check| check.status != PartStatus::Ok)
            .collect();
        for part in &parts {
            assert!(part.next_step.is_some(), "{part:?}");
        }
        let reason = parts.first().map(|part| part.message.clone());
        (
            parts.iter().map(|part| (part.part, part.status)).collect(),
            reason.unwrap_or_default(),
        )
    }

    const NO_CARD: (&str, PartStatus) = ("A2A Agent Card", PartStatus::NotPublished);
    const DESCRIPTOR: &str = "JACS agent descriptor";
    const EXTENSION: &str = "JACS A2A extension";

    #[tokio::test]
    async fn what_is_published_passes_the_check_for_every_algorithm() {
        for algorithm in ["pq2025", "ed25519", HYBRID_ALGORITHM] {
            let agent = TestAgent::new(algorithm);
            let publication = agent.publish(false);
            assert_eq!(
                publication.files,
                [
                    ".well-known/jacs-pubkey.json".to_string(),
                    ".well-known/agent-descriptions".to_string(),
                    agent.own_path("description.json")[1..].to_string(),
                    agent.own_path("did.json")[1..].to_string(),
                ]
            );
            assert_eq!(publication.dns_record.name, agent.created.dns_owner());
            assert_eq!(
                publication.dns_record.value,
                agent.created.dns_record_value()
            );
            assert!(!publication.agent_card.written);
            let reason = publication.agent_card.reason.as_deref().unwrap();
            let expected = if algorithm == "pq2025" {
                "--a2a FILE"
            } else {
                "only with a pq2025 key"
            };
            assert!(reason.contains(expected), "{reason}");
            assert!(publication.notes.is_empty(), "{:?}", publication.notes);

            let report = agent.check(&Site::of(&publication)).await;
            assert!(report.ok, "{algorithm}: {report:?}");
            assert_eq!(report.dnssec, Some(true));
            assert_eq!(not_ok(&report).0, [NO_CARD]);
        }
    }

    /// The domain can also come later. JACS must not ask for a DNS record then
    /// that only this command prints.
    #[tokio::test]
    async fn agent_without_a_domain_can_be_published() {
        let agent = TestAgent::created_for(None, "ed25519");
        let publication = agent.publish(false);
        assert_eq!(publication.domain, DOMAIN);
        assert!(publication.notes.is_empty(), "{:?}", publication.notes);
        for file in &publication.files {
            let text = fs::read_to_string(publication.out.join(file)).unwrap();
            assert!(!text.contains("localhost"), "{file}: {text}");
        }
        let report = agent.check(&Site::of(&publication)).await;
        assert!(report.ok, "{report:?}");
    }

    #[tokio::test]
    async fn files_from_before_a_rotation_do_not_pass() {
        use crate::JacsProvider as _;
        use PartStatus::Failed;
        let mut agent = TestAgent::new("pq2025");
        let before = agent.publish(true);
        let old_site = Site::of(&before);
        {
            let _guard = crate::test_support::env_lock();
            let provider = LocalJacsProvider::from_created_agent(&agent.created, PASSWORD, None);
            std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", PASSWORD);
            let rotated = provider.unwrap().rotate().unwrap();
            agent.created.version = rotated.new_version;
        }
        agent.identity = agent.at(DOMAIN).unwrap();

        let report = agent.check(&old_site).await;
        // These two name neither a version nor a key.
        let same = ["Agent list", EXTENSION];
        let mut old_parts = report.checks.iter().map(|check| (check.part, check.status));
        assert!(old_parts.all(|(part, status)| same.contains(&part) || status == Failed));
        assert!(part(&report, "DNS record").message.contains("another key"));
        assert!(part(&report, "Key document")
            .message
            .contains(&before.agent_version));
        assert!(!report.ok);

        // Publishing again replaces every file, also the ones of the card.
        let after = agent.publish(true);
        assert_eq!(after.files, before.files);
        let report = agent.check(&Site::of(&after)).await;
        assert!(report.ok, "{report:?}");
    }

    /// JACS writes the key document for a `pq2025` agent with a card. The one
    /// that haiai writes for every algorithm must stay the same.
    #[test]
    fn key_document_is_the_one_that_jacs_writes() {
        let agent = TestAgent::new("pq2025");
        let documents = agent.provider().a2a_documents(SERVICE).unwrap();
        let mut documents = documents.into_iter();
        let (_, mut theirs) = documents
            .find(|(path, _)| path == KEY_DOCUMENT_PATH)
            .unwrap();
        let own = agent.identity.documents().unwrap();
        let mut own = own.get(KEY_DOCUMENT_PATH).clone();
        assert!(own["timestamp"].is_string() && theirs["timestamp"].is_string());
        own["timestamp"] = Value::Null;
        theirs["timestamp"] = Value::Null;
        assert_eq!(own, theirs);
    }

    #[tokio::test]
    async fn every_broken_part_is_named() {
        let agent = TestAgent::new("pq2025");
        let other = TestAgent::new("ed25519");
        let site = agent.site(true);
        let other_site = other.site(false);
        let report = agent.check(&site).await;
        assert!(report.ok, "{report:?}");
        assert_eq!(part(&report, NO_CARD.0).status, PartStatus::Ok);

        let (id, other_id) = (&agent.created.agent_id, &other.created.agent_id);
        let own_record = site.records[0].as_str();
        let other_record = other_site.records[0].as_str();
        let other_key = other_record.replace(other_id, id);
        let elsewhere = format!("{own_record}; uri=https://{DOMAIN}/keys/other.json");
        let broken_record = own_record.replace("enc=base64; ", "");
        let older_record = format!(
            "v=hai.ai; jacs_agent_id={id}; jacs_public_key_hash={}",
            jacs::crypt::hash::hash_public_key(normalize_public_key_pem(
                &agent.identity.public.public_key
            ))
        );
        let zone_line = format!("{} 3600 IN TXT \"{own_record}\"", agent.created.dns_owner());
        let older_other_key = format!("v=hai.ai; jacs_agent_id={id}; jacs_public_key_hash=00");
        let (did, description) = (
            agent.own_path("did.json"),
            agent.own_path("description.json"),
        );
        let (key, list) = (KEY_DOCUMENT_PATH, AGENT_LIST_PATH);
        let page = Answer::new("text/html; charset=utf-8", "<!doctype html><p>Home</p>");
        let redirect = Answer {
            status: 302,
            headers: vec![("Location", "http://localhost:9/elsewhere.json".into())],
            ..page.clone()
        };
        let refused = Answer {
            status: 500,
            ..page.clone()
        };
        let mut compressed = site.answers[key].clone();
        compressed.headers.push(("Content-Encoding", "gzip".into()));
        use PartStatus::{Failed, NotPublished};

        let cases = [
            (
                site.with_records(&[]),
                "DNS record",
                NotPublished,
                "no record for an agent",
            ),
            (
                site.with_records(&["v=spf1 -all"]),
                "DNS record",
                NotPublished,
                "no record for an agent",
            ),
            (
                site.with_records(&[other_record]),
                "DNS record",
                Failed,
                other_id.as_str(),
            ),
            (
                site.with_records(&[&other_key]),
                "DNS record",
                Failed,
                "with another key",
            ),
            (
                site.with_records(&[&older_record]),
                "DNS record",
                Failed,
                "older haiai form",
            ),
            (
                site.with_records(&[other_record, &zone_line]),
                "DNS record",
                Failed,
                "a record names this agent, but",
            ),
            (
                site.with_records(&[&older_other_key]),
                "DNS record",
                Failed,
                "a record names this agent, but",
            ),
            (
                site.with_records(&[&broken_record]),
                "DNS record",
                Failed,
                "is broken",
            ),
            (
                site.with_records(&[&elsewhere]),
                "DNS record",
                Failed,
                "keys/other.json",
            ),
            (
                site.without(key),
                "Key document",
                NotPublished,
                "answers 404",
            ),
            (
                site.with(key, page.clone()),
                "Key document",
                NotPublished,
                "web page",
            ),
            (
                site.with(key, redirect),
                "Key document",
                Failed,
                "redirects to another host",
            ),
            (
                site.with(key, refused.clone()),
                "Key document",
                Failed,
                "answers 500",
            ),
            (
                site.with(key, Answer::new("application/json", "{")),
                "Key document",
                Failed,
                "not valid JSON",
            ),
            (
                site.with(
                    key,
                    Answer::new("application/json", vec![b' '; MAX_DOCUMENT_BYTES + 1]),
                ),
                "Key document",
                Failed,
                "larger than 64 KiB",
            ),
            (
                site.with(
                    key,
                    Answer::new("text/plain", site.answers[key].body.clone()),
                ),
                "Key document",
                Failed,
                "content type text/plain",
            ),
            (
                site.with(key, compressed),
                "Key document",
                Failed,
                "is served compressed",
            ),
            (
                site.with(key, other_site.answers[key].clone()),
                "Key document",
                Failed,
                "is for agent",
            ),
            (
                site.edited(key, |document| document["agentVersion"] = json!("1")),
                "Key document",
                Failed,
                "is for agent version 1",
            ),
            (
                site.edited(key, |document| document["algorithm"] = json!("ed25519")),
                "Key document",
                Failed,
                "is for algorithm ed25519",
            ),
            (
                site.edited(key, |document| {
                    document["publicKey"] = other_site.json(key)["publicKey"].clone()
                }),
                "Key document",
                Failed,
                "another key",
            ),
            (
                site.edited(key, |document| document["publicKeyHash"] = json!("00")),
                "Key document",
                Failed,
                "wrong publicKeyHash",
            ),
            (
                site.without(&did),
                "Web identity",
                NotPublished,
                "answers 404",
            ),
            (
                site.edited(&did, |document| document["verificationMethod"] = json!([])),
                "Web identity",
                Failed,
                "differs from this agent in: verificationMethod",
            ),
            (
                site.edited(&did, |document| document["added"] = json!(1)),
                "Web identity",
                Failed,
                "additional fields",
            ),
            (
                site.without(&description),
                "Agent description",
                NotPublished,
                "answers 404",
            ),
            (
                site.edited(&description, |document| document["name"] = json!("other")),
                "Agent description",
                Failed,
                "differs from this agent in: name",
            ),
            (
                site.without(list),
                "Agent list",
                NotPublished,
                "answers 404",
            ),
            (
                site.with(list, other_site.answers[list].clone()),
                "Agent list",
                Failed,
                "does not list this agent",
            ),
            (
                site.with(CARD_PATH, refused),
                "A2A Agent Card",
                Failed,
                "answers 500",
            ),
            (
                site.edited(CARD_PATH, |card| card["name"] = json!("other")),
                "A2A Agent Card",
                Failed,
                "not a card that this agent signed",
            ),
            (site.without(JWKS_PATH), "A2A Agent Card", Failed, "key set"),
            (
                site.edited(JWKS_PATH, |jwks| jwks["keys"] = json!([])),
                "A2A Agent Card",
                Failed,
                "holds no key",
            ),
            (
                site.edited(DESCRIPTOR_PATH, |document| {
                    document["agentVersion"] = json!("older");
                    document["agentType"] = json!("not compared");
                }),
                DESCRIPTOR,
                Failed,
                "differs from this agent in: agentVersion",
            ),
            (
                site.edited(EXTENSION_PATH, |document| document["uri"] = json!("other")),
                EXTENSION,
                Failed,
                "not the JACS extension",
            ),
        ];
        for (site, name, status, message) in cases {
            let report = agent.check(&site).await;
            let (parts, reason) = not_ok(&report);
            assert_eq!(parts, [(name, status)], "{message}: {report:?}");
            assert!(reason.contains(message), "{message}: {reason}");
            assert!(!report.ok, "{message}");
        }

        // These are fine: no card, a second agent in the list, a second record,
        // the key as PEM or as SPKI, and a redirect within the domain.
        let mut together = other_site.json(list)["items"].clone();
        let own_items = site.json(list)["items"].as_array().unwrap().clone();
        together.as_array_mut().unwrap().extend(own_items);
        let own_key = &agent.identity.public.public_key;
        let pem = normalize_public_key_pem(own_key);
        let vectors: Value =
            serde_json::from_str(include_str!("../../../fixtures/dns_record_vectors.json"))
                .unwrap();
        let spki = vectors["valid_spki"][0]["public_key_spki_der_base64"].as_str();
        let mut spki = jacs::crypt::base64_decode(spki.unwrap()).unwrap();
        spki.truncate(spki.len() - own_key.len());
        spki.extend(own_key);
        let moved = Answer {
            status: 302,
            headers: vec![("Location", "/moved.json".into())],
            ..page.clone()
        };
        let moved = site
            .with("/moved.json", site.answers[key].clone())
            .with(key, moved);
        for site in [
            site.without(CARD_PATH),
            site.with(CARD_PATH, page),
            site.edited(list, |document| document["items"] = together),
            site.with_records(&[other_record, own_record]),
            site.edited(key, |document| document["publicKey"] = json!(pem)),
            site.edited(key, |document| {
                document["publicKey"] = json!(jacs::crypt::base64_encode(&spki))
            }),
            moved,
        ] {
            let report = agent.check(&site).await;
            assert!(report.ok, "{report:?}");
        }

        // A card is not optional once it is there: another agent cannot use it.
        let mut with_card = other_site.clone();
        for path in [CARD_PATH, JWKS_PATH] {
            with_card
                .answers
                .insert(path.into(), site.answers[path].clone());
        }
        let report = other.check(&with_card).await;
        assert_eq!(not_ok(&report).0, [(NO_CARD.0, Failed)]);
        assert!(!report.ok);

        // The card counts without the two documents beside it, but the report
        // says that they are missing.
        let alone = site.without(DESCRIPTOR_PATH).without(EXTENSION_PATH);
        let report = agent.check(&alone).await;
        assert_eq!(
            not_ok(&report).0,
            [(DESCRIPTOR, NotPublished), (EXTENSION, NotPublished)]
        );
        assert!(report.ok, "{report:?}");
    }

    #[tokio::test]
    async fn slow_answer_and_failed_lookup_are_not_missing_parts() {
        let agent = TestAgent::new("ed25519");
        let site = agent.site(false);
        let slow = Answer {
            delay: Duration::from_secs(20),
            ..site.answers[KEY_DOCUMENT_PATH].clone()
        };
        let site = site.with(KEY_DOCUMENT_PATH, slow);
        let report = agent.check_within(&site, Duration::from_secs(5)).await;
        let key = part(&report, "Key document");
        assert_eq!(key.status, PartStatus::Failed);
        assert!(
            key.message.contains("no answer within 5 seconds"),
            "{key:?}"
        );
        assert!(!report.ok);

        // Nothing listens there.
        let servers = Servers {
            dns_resolver: "http://127.0.0.1:9/resolve".parse().unwrap(),
            web_origin: "http://127.0.0.1:9".into(),
            https_only: false,
            allow_private_addresses: true,
            timeout: Duration::from_secs(60),
        };
        let report = agent.identity.check_at(&servers).await.unwrap();
        assert!(!report.ok);
        assert_eq!(report.dnssec, None);
        for check in &report.checks {
            assert_eq!(check.status, PartStatus::Failed, "{check:?}");
        }

        // Users have no way around https.
        let servers = Servers {
            https_only: true,
            ..servers
        };
        let report = agent.identity.check_at(&servers).await.unwrap();
        assert!(!report.ok);
    }

    /// The address decides, not the name: `localhost` stands for any domain whose
    /// name servers point into the network of the user.
    #[tokio::test]
    async fn check_connects_to_public_addresses_only() {
        let agent = TestAgent::new("ed25519");
        let site = agent.site(false);
        for allowed in [false, true] {
            let server = site.start();
            let servers = Servers {
                dns_resolver: server.url("/resolve").parse().unwrap(),
                web_origin: format!("http://localhost:{}", server.port()),
                https_only: false,
                allow_private_addresses: allowed,
                timeout: Duration::from_secs(60),
            };
            let report = agent.identity.check_at(&servers).await.unwrap();
            assert_eq!(report.ok, allowed, "{report:?}");
            // The user chose the DNS resolver, so it may be anywhere.
            assert_eq!(part(&report, "DNS record").status, PartStatus::Ok);
            let key = part(&report, "Key document");
            if !allowed {
                assert_eq!(key.status, PartStatus::Failed);
                assert!(key
                    .message
                    .contains("not an address of the public Internet"));
                let next_step = key.next_step.as_deref().unwrap();
                assert!(next_step.contains("--allow-private-addresses"), "{key:?}");
            }
        }
    }

    #[tokio::test]
    async fn documents_beside_a_card_are_fetched_only_with_a_card() {
        let agent = TestAgent::new("pq2025");
        let server = agent.site(false).start();
        let fetched = [DESCRIPTOR_PATH, EXTENSION_PATH].map(|path| {
            server.mock(|when, then| {
                when.path(path);
                then.status(404);
            })
        });
        let servers = Servers {
            dns_resolver: server.url("/resolve").parse().unwrap(),
            web_origin: server.base_url(),
            https_only: false,
            allow_private_addresses: true,
            timeout: Duration::from_secs(60),
        };
        assert!(agent.identity.check_at(&servers).await.unwrap().ok);
        for document in fetched {
            document.assert_calls(0);
        }
    }

    #[test]
    fn publish_writes_only_its_own_public_files() {
        let agent = TestAgent::new("pq2025");
        let first = agent.publish(true);
        // A second run replaces its files, also for another domain.
        let out = first.out.clone();
        let elsewhere = agent.at("Other.Example.com.").unwrap();
        let again = elsewhere.publish(&out, None).unwrap();
        assert_eq!(again.domain, "other.example.com");
        assert!(
            again.did.starts_with("did:wba:other.example.com:"),
            "{}",
            again.did
        );
        assert!(again.notes[0].contains(DOMAIN), "{:?}", again.notes);
        assert!(
            again.notes[1].contains("already holds an Agent Card"),
            "{:?}",
            again.notes
        );

        for file in &again.files {
            let text = fs::read_to_string(out.join(file)).unwrap();
            assert!(!text.contains(DOMAIN), "{file}: {text}");
        }

        // Nothing else is there, and nothing is private.
        let mut found = Vec::new();
        let mut folders = vec![out.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let name = path.strip_prefix(&out).unwrap();
                    found.push(name.to_str().unwrap().to_string());
                    let text = fs::read_to_string(&path).unwrap().to_lowercase();
                    for word in ["private", "password", "encrypted"] {
                        assert!(!text.contains(word), "{word} in {}", path.display());
                    }
                }
            }
        }
        let mut written = first.files.clone();
        written.sort();
        found.sort();
        assert_eq!(found, written);

        // A key set that names no agent is ours only beside our card.
        let card = agent.provider().a2a_documents(SERVICE).unwrap();
        agent.identity.publish(&out, Some(card.clone())).unwrap();
        fs::remove_file(out.join(&CARD_PATH[1..])).unwrap();
        agent
            .identity
            .publish(&out, Some(card.clone()))
            .expect("the key set is still the same");
        fs::remove_file(out.join(&CARD_PATH[1..])).unwrap();
        let jwks = r#"{"keys": [{"alg": "ML-DSA-87", "kid": "other"}]}"#;
        fs::write(out.join(&JWKS_PATH[1..]), jwks).unwrap();
        let error = agent.identity.publish(&out, Some(card)).unwrap_err();
        assert!(error.to_string().contains("jwks.json exists"), "{error}");

        // A file of somebody else stays, and so does everything beside it.
        let other = TestAgent::new("ed25519");
        let key_document = out.join(&KEY_DOCUMENT_PATH[1..]);
        let list = out.join(&AGENT_LIST_PATH[1..]);
        let before = fs::read(&key_document).unwrap();
        for foreign in [
            r#"{"items": [{"did": "did:wba:example.com:agent:other"}]}"#,
            "mine",
        ] {
            fs::write(&list, foreign).unwrap();
            let error = agent.identity.publish(&out, None).unwrap_err();
            assert!(
                error.to_string().contains("agent-descriptions exists"),
                "{error}"
            );
            assert_eq!(fs::read_to_string(&list).unwrap(), foreign);
            assert_eq!(fs::read(&key_document).unwrap(), before);
        }
        assert!(other.identity.publish(&out, None).is_err());
    }

    /// The files belong together, so a folder that cannot be written to must not
    /// leave a mix of old and new ones.
    #[cfg(unix)]
    #[test]
    fn failed_write_replaces_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let agent = TestAgent::new("ed25519");
        let out = agent.publish(false).out;
        let key_document = out.join(&KEY_DOCUMENT_PATH[1..]);
        let id = &agent.created.agent_id;
        let before = format!(r#"{{"agentId": "{id}", "timestamp": "earlier"}}"#);
        fs::write(&key_document, &before).unwrap();
        let description = out.join(&agent.own_path("description.json")[1..]);
        let folder = description.parent().unwrap();

        fs::set_permissions(folder, fs::Permissions::from_mode(0o555)).unwrap();
        // The superuser may write everywhere.
        let writable = tempfile::NamedTempFile::new_in(folder).is_ok();
        let result = agent.identity.publish(&out, None);
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            return;
        }
        let error = result.unwrap_err().to_string();
        assert!(error.contains("cannot write"), "{error}");
        assert!(error.contains("description.json"), "{error}");
        assert_eq!(fs::read_to_string(&key_document).unwrap(), before);
        let entries = fs::read_dir(key_document.parent().unwrap()).unwrap();
        assert_eq!(entries.count(), 2, "a temporary file is left");
    }

    #[test]
    fn publish_stays_away_from_private_folders() {
        let agent = TestAgent::new("ed25519");
        let root = &agent.root;
        let refused = |out: PathBuf| {
            let error = agent.identity.publish(&out, None).unwrap_err();
            // Not just "private", which is in every temporary path on macOS.
            assert!(
                error.to_string().contains("the second is private"),
                "{error}"
            );
        };
        refused(root.clone());
        refused(root.join("keys"));
        refused(root.join("data/new/folder"));
        // No folder can be reached through a missing one, which is another reason.
        let through_missing = root.join("public/../keys");
        let error = agent.identity.publish(&through_missing, None).unwrap_err();
        assert!(error.to_string().contains("not a usable path"), "{error}");
        fs::create_dir(root.join("public")).unwrap();
        refused(root.join("public/../keys"));
        refused(root.join("public/../keys/new"));
        refused(root.parent().unwrap().to_path_buf());
        assert!(!root.join("keys/.well-known").exists());
        assert!(!root.join("data/new").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(root.join("keys"), root.join("link")).unwrap();
            refused(root.join("link"));
            symlink(root.join("keys"), root.join("public/.well-known")).unwrap();
            let out = root.join("public");
            let error = agent.identity.publish(&out, None).unwrap_err();
            assert!(error.to_string().contains("symbolic link"), "{error}");
            assert!(!root.join("keys/jacs-pubkey.json").exists());
            assert!(!out.join("agent").exists());
        }
    }

    #[test]
    fn existing_files_are_read_with_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let own = json!({"agentId": "agent-1"}).to_string();
        let target = root.join(KEY_DOCUMENT_PATH.trim_start_matches('/'));
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let inspect = {
            let root = root.clone();
            move || inspect_target(&root, KEY_DOCUMENT_PATH, &json!({}), "agent-1")
        };
        fs::write(&target, &own).unwrap();
        assert_eq!(inspect().unwrap(), target);
        let padding = " ".repeat(MAX_EXISTING_BYTES as usize);
        fs::write(&target, own + &padding).unwrap();
        let error = inspect().unwrap_err().to_string();
        assert!(error.contains("Nothing was written"), "{error}");

        #[cfg(unix)]
        {
            fs::remove_file(&target).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&target).status();
            assert!(made.unwrap().success());
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || done.send(inspect().is_err()));
            assert_eq!(result.recv_timeout(Duration::from_secs(30)), Ok(true));
        }
    }

    #[test]
    fn only_dns_names_are_domains() {
        assert_eq!(domain_name("Agent.Example.com.").unwrap(), DOMAIN);
        for domain in [
            "",
            "https://example.com",
            "example.com/x",
            "a@b",
            "127.0.0.1",
            "a..b",
        ] {
            assert!(domain_name(domain).is_err(), "{domain}");
        }
    }

    #[test]
    fn text_from_a_server_cannot_control_the_terminal() {
        assert_eq!(shown("it's \"fine\""), "it's \"fine\"");
        assert_eq!(shown("a\u{1b}[2J\n"), "a\\u{1b}[2J\\n");
        assert_eq!(shown(&"x".repeat(500)).len(), 123);
        assert_eq!(shown(""), "(none)");
    }
}
