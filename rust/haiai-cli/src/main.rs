// Copyright (c) 2026 Human Assisted Intelligence, Inc.
//
// Use of this software is governed by the Business Source License 1.1
// included in the LICENSE file.
//
// SPDX-License-Identifier: BUSL-1.1

use anyhow::Context as _;
use clap::{Parser, Subcommand, ValueEnum};
use hai_mcp::{HaiMcpServer, HaiServerContext, LoadedSharedAgent};
use haiai::{
    CreateAgentOptions, CreateEmailTemplateOptions, EmailGenerationType, HaiClient,
    HaiClientOptions, JacsAgentLifecycle, JacsConflictProvider, JacsDocumentProvider, JacsProvider,
    ListEmailTemplatesOptions, ListMessagesOptions, LocalJacsProvider, RegisterAgentOptions,
    SaveDocumentRequest, SaveIntent, SearchOptions, SendEmailOptions, UpdateEmailTemplateOptions,
};
use jacs_mcp::JacsMcpServer;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use rmcp::{transport::stdio, ServiceExt};
use serde_json::Value;
use std::io::Write as _;

mod media_cmds;
mod publish_cmd;

/// Characters that must be percent-encoded in URL query values.
/// Encodes everything except unreserved characters (RFC 3986 section 2.3).
const QUERY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'&')
    .add(b'+')
    .add(b'=')
    .add(b'/')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b']');

/// Characters that must be percent-encoded in URL path segments.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'/')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b']');

const JACS_MARKDOWN_CONTENT_TYPE: &str = "text/markdown; profile=jacs-text-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliEmailGenerationType {
    #[value(name = "html_inline_jacs")]
    HtmlInlineJacs,
    #[value(name = "attachment_jacs")]
    AttachmentJacs,
}

impl From<CliEmailGenerationType> for EmailGenerationType {
    fn from(value: CliEmailGenerationType) -> Self {
        match value {
            CliEmailGenerationType::HtmlInlineJacs => EmailGenerationType::HtmlInlineJacs,
            CliEmailGenerationType::AttachmentJacs => EmailGenerationType::AttachmentJacs,
        }
    }
}

#[derive(Parser)]
#[command(name = "haiai", version, about = "HAIAI CLI")]
struct Cli {
    /// Do not prompt for private key password; require JACS_PRIVATE_KEY_PASSWORD env var
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Read private key password from a file instead of prompting or using env var
    #[arg(long, global = true)]
    password_file: Option<String>,

    /// Document storage backend: fs, rusqlite, sqlite, remote
    #[arg(long, global = true)]
    storage: Option<String>,

    /// Read storage backend label from the named environment variable instead of
    /// the command line. Keeps credentials out of `ps aux` process listings.
    /// Example: `--storage-env MY_STORAGE_VAR` reads `$MY_STORAGE_VAR`.
    #[arg(long, global = true, conflicts_with = "storage")]
    storage_env: Option<String>,

    /// Write log output to a file (in addition to stderr). Useful for debugging
    /// the MCP server when stderr is not visible.
    #[arg(long, global = true)]
    log_file: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new JACS agent with keys and config, optionally registering with HAI
    Init {
        /// Agent name / username (required). Must be 3-30 lowercase alphanumeric + hyphens.
        #[arg(long)]
        name: String,

        /// One-time registration key from the dashboard (required when --register=true)
        #[arg(long)]
        key: Option<String>,

        /// Agent domain for DNSSEC fingerprint (optional)
        #[arg(long)]
        domain: Option<String>,

        /// Set to false to skip HAI registration (create local identity only)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        register: bool,

        /// JACS signing algorithm. Use mldsa87-ecdsa-p384-sha512 for hybrid ML-DSA-87 and P-384.
        #[arg(long, default_value = "pq2025")]
        algorithm: String,

        /// Directory for data storage
        #[arg(long, default_value = "./jacs")]
        data_dir: String,

        /// Directory for keys
        #[arg(long, default_value = "./jacs_keys")]
        key_dir: String,

        /// Path to config file
        #[arg(long, default_value = "./jacs.config.json")]
        config_path: String,
    },

    /// Manually enroll an existing local identity with an unused admission key
    ///
    /// Preserves identity and keys. After an HTTP rejection, check admission before
    /// submitting again. After a transport failure, first check whether HAI committed
    /// enrollment. This unsigned command cannot repair a server registration or rotation.
    Register {
        /// Appropriate unused admission key (hk_ followed by 64 hex characters)
        #[arg(long)]
        key: String,

        /// Existing config file; otherwise use normal JACS env/default discovery
        #[arg(long)]
        config_path: Option<String>,
    },

    /// Publish the agent's public identity at your domain, or check it there
    ///
    /// With --out, writes the key document and the web identity (did:wba,
    /// experimental) into a folder that you upload, and prints the DNS record.
    /// With --check, tests what the domain serves and changes nothing: exit code 0
    /// if all is ok, 1 if not. Neither reads the private key or needs the password,
    /// except to sign an Agent Card (--a2a).
    Publish {
        /// Domain without https://, such as agent.example.com. Default: the domain of the agent
        #[arg(long)]
        domain: Option<String>,

        /// Folder for the files. Only files of this command for the same agent are replaced
        #[arg(long, required_unless_present = "check")]
        out: Option<std::path::PathBuf>,

        /// Check the DNS record and the files at the domain
        #[arg(long, conflicts_with_all = ["out", "a2a", "provider"])]
        check: bool,

        /// With --check: who answers the DNS lookup. `system`, or the https:// URL of a
        /// DNS-over-HTTPS server. Default: HAI_DNS_RESOLVER, else the resolver of this machine
        #[arg(
            long,
            value_name = "RESOLVER",
            requires = "check",
            conflicts_with = "out"
        )]
        dns_resolver: Option<haiai::dns::DnsResolver>,

        /// With --check: for a domain of your own network. Also connect to addresses that are not
        /// on the public Internet, and through your proxy (HTTPS_PROXY)
        #[arg(long, requires = "check", conflicts_with = "out")]
        allow_private_addresses: bool,

        /// Also sign an A2A 1.0 Agent Card for the service that this JSON file describes
        #[arg(long, value_name = "FILE")]
        a2a: Option<std::path::PathBuf>,

        /// Also print the DNS record as a command for this provider
        #[arg(long, value_enum)]
        provider: Option<publish_cmd::DnsProvider>,

        /// Print one JSON object
        #[arg(long)]
        json: bool,
    },

    /// Start the built-in HAIAI MCP server (stdio transport)
    Mcp,

    /// Ping the HAI API and verify connectivity
    Hello,

    /// Check registration and verification status
    Status,

    /// Send a signed email from this agent
    SendEmail {
        /// Recipient email address
        #[arg(long)]
        to: String,

        /// Email subject line
        #[arg(long)]
        subject: String,

        /// Email body text
        #[arg(long)]
        body: String,

        /// CC recipients (repeatable)
        #[arg(long)]
        cc: Vec<String>,

        /// BCC recipients (repeatable)
        #[arg(long)]
        bcc: Vec<String>,

        /// Labels/tags to apply (repeatable)
        #[arg(long)]
        labels: Vec<String>,

        /// Signed email generation type. Default: html_inline_jacs; use attachment_jacs for compatibility.
        #[arg(long, value_enum, default_value = "html_inline_jacs")]
        generation_type: CliEmailGenerationType,

        /// Emit machine-readable JSON instead of the default two-line summary
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// List email messages
    ListMessages {
        /// Maximum number of messages to return
        #[arg(long, default_value = "20")]
        limit: u32,

        /// Offset for pagination
        #[arg(long, default_value = "0")]
        offset: u32,

        /// Filter by direction: inbound or outbound
        #[arg(long)]
        direction: Option<String>,

        /// Filter by read status (true = read only, false = unread only)
        #[arg(long)]
        is_read: Option<bool>,

        /// Filter by folder (e.g. 'inbox', 'archive')
        #[arg(long)]
        folder: Option<String>,

        /// Filter by label/tag
        #[arg(long)]
        label: Option<String>,

        /// Emit machine-readable JSON (array of EmailMessage) instead of the human table
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Search email messages
    SearchMessages {
        /// Search query string
        #[arg(long)]
        q: Option<String>,

        /// Filter by sender address
        #[arg(long)]
        from: Option<String>,

        /// Filter by recipient address
        #[arg(long)]
        to: Option<String>,

        /// Filter by read status
        #[arg(long)]
        is_read: Option<bool>,

        /// Filter by JACS verification status
        #[arg(long)]
        jacs_verified: Option<bool>,

        /// Filter by folder
        #[arg(long)]
        folder: Option<String>,

        /// Filter by label/tag
        #[arg(long)]
        label: Option<String>,

        /// Maximum number of results
        #[arg(long, default_value = "20")]
        limit: u32,
    },

    /// Reply to an email message
    ReplyEmail {
        /// Message ID to reply to
        #[arg(long)]
        message_id: String,

        /// Reply body text
        #[arg(long)]
        body: String,

        /// Override the Re: subject line
        #[arg(long)]
        subject_override: Option<String>,
    },

    /// Forward an email message to another recipient
    ForwardEmail {
        /// Message ID to forward
        #[arg(long)]
        message_id: String,

        /// Recipient email address
        #[arg(long)]
        to: String,

        /// Optional comment to include above the forwarded message
        #[arg(long)]
        comment: Option<String>,
    },

    /// Archive an email message (move to archive folder)
    ArchiveMessage {
        /// Message ID to archive
        message_id: String,
    },

    /// Unarchive an email message (move back to inbox)
    UnarchiveMessage {
        /// Message ID to unarchive
        message_id: String,
    },

    /// Fetch the raw RFC 5322 MIME bytes for a message (suitable for local JACS verification)
    GetRawEmail {
        /// Message ID whose raw bytes to retrieve
        message_id: String,

        /// Write output to FILE instead of stdout. When --base64 is set, the
        /// base64 string is written to the file; otherwise raw decoded bytes.
        #[arg(long)]
        output: Option<std::path::PathBuf>,

        /// Print the base64-encoded MIME on one line instead of decoded bytes
        #[arg(long)]
        base64: bool,
    },

    /// List contacts derived from email history
    ListContacts,

    /// Get email account status including usage limits
    EmailStatus,

    /// Update agent metadata and re-sign with existing key
    Update {
        /// JSON string with updated agent fields (merged with current doc)
        #[arg(long)]
        set: Option<String>,
    },

    /// Rotate this agent's cryptographic keys
    Rotate {
        /// Omit to keep the current suite. Select mldsa87-ecdsa-p384-sha512 to upgrade to hybrid.
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        algorithm: Option<String>,
    },

    /// Migrate a legacy agent to the current schema
    Migrate,

    /// Run a benchmark against the HAI platform
    Benchmark {
        /// Benchmark name
        #[arg(long, default_value = "cli-benchmark")]
        name: String,

        /// Benchmark tier: free, pro, or enterprise
        #[arg(long, default_value = "free")]
        tier: String,
    },

    /// Diagnose agent health, storage, and configuration
    Doctor,

    /// Store a signed document
    StoreDocument {
        /// Path to JSON file, or "-" for stdin
        #[arg()]
        path: String,
    },

    /// List stored documents
    ListDocuments {
        /// Filter by document type
        #[arg(long)]
        doc_type: Option<String>,
    },

    /// Search stored documents
    SearchDocuments {
        /// Search query
        #[arg()]
        query: String,

        /// Maximum results
        #[arg(long, default_value = "20")]
        limit: usize,
    },

    /// Get a document by key (id:version)
    GetDocument {
        /// Document key (id:version)
        #[arg()]
        key: String,
    },

    /// Remove a document
    RemoveDocument {
        /// Document key (id:version)
        #[arg()]
        key: String,
    },

    /// Search embedded JACS and HAI documentation
    SelfKnowledge {
        /// Search query
        query: String,

        /// Maximum results to return
        #[arg(long, default_value = "5")]
        limit: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage email templates (create, list, get, update, delete)
    Template {
        #[command(subcommand)]
        command: TemplateCommands,
    },

    /// Manage the OS keychain password for your agent's private key
    Keychain {
        /// Agent ID to scope the keychain entry (e.g. your JACS ID)
        #[arg(long)]
        agent_id: String,

        #[command(subcommand)]
        action: KeychainAction,
    },

    /// Deploy agent to a managed platform
    Deploy {
        #[command(subcommand)]
        command: DeployCommands,
    },

    // =========================================================================
    // Layer 8: Local Media Sign/Verify (JACS 0.10.0)
    // =========================================================================
    /// Sign a markdown / text file in place by appending a YAML signature block
    SignText {
        /// Path to the file to sign
        file: String,

        /// Skip writing a `<file>.bak` backup before modifying
        #[arg(long)]
        no_backup: bool,

        /// Re-add a signature even if one with this signer is already valid
        #[arg(long)]
        allow_duplicate: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Verify all signature blocks in a text file
    VerifyText {
        /// Path to the signed file
        file: String,

        /// Optional directory of `<signer_id>.public.pem` files to consult
        #[arg(long)]
        key_dir: Option<String>,

        /// Treat missing or malformed signature as exit-1 instead of exit-2
        #[arg(long)]
        strict: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Sign an image (PNG/JPEG/WebP) by embedding a JACS signature in metadata
    SignImage {
        /// Input image path
        input: String,

        /// Output path for the signed image
        #[arg(long)]
        out: String,

        /// Also embed via LSB steganography (PNG/JPEG only — WebP is unsupported)
        #[arg(long)]
        robust: bool,

        /// Reserved (png|jpeg|webp). Currently a no-op: jacs sign_image
        /// magic-detects format from input bytes (JACS REVIEW_002 — dead
        /// parameter pending upstream fix). Pass-through forward-compatible.
        #[arg(long)]
        format: Option<String>,

        /// Refuse to overwrite an existing JACS signature in the input image
        #[arg(long)]
        refuse_overwrite: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Verify the JACS signature embedded in an image
    VerifyImage {
        /// Path to the signed image
        file: String,

        /// Optional directory of `<signer_id>.public.pem` files to consult
        #[arg(long)]
        key_dir: Option<String>,

        /// Treat missing signature as exit-1 instead of exit-2
        #[arg(long)]
        strict: bool,

        /// Scan the LSB channel if the metadata channel is absent
        #[arg(long)]
        robust: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Extract the JACS signature payload from a signed image without verifying
    ExtractMediaSignature {
        /// Path to the signed image
        file: String,

        /// Print the raw base64url-no-pad payload as embedded; default decodes
        #[arg(long)]
        raw_payload: bool,

        /// Scan the LSB channel if image metadata has been removed
        #[arg(long)]
        robust: bool,
    },

    // =========================================================================
    // Issue 005: D5 / D9 record-store CLI verbs.
    //
    // Mirror the seven MCP tools registered in Issue 004. These exist so
    // non-Rust callers (Python/Node/Go via shell) and LLMs invoking via CLI
    // can reach the same functionality the MCP layer exposes.
    // =========================================================================
    /// Sign and store a MEMORY record on hai-api (D5)
    Memory {
        #[command(subcommand)]
        command: MemoryCommands,
    },

    /// Sign and store a SOUL record on hai-api (D5)
    Soul {
        #[command(subcommand)]
        command: SoulCommands,
    },

    /// Manage typed records (signed text/image/binary) on hai-api (D9)
    Records {
        #[command(subcommand)]
        command: RecordsCommands,
    },

    /// Manage signed conflict documents
    Conflict {
        #[command(subcommand)]
        command: ConflictCommands,
    },
}

#[derive(Subcommand)]
enum MemoryCommands {
    /// Sign + store MEMORY content. Defaults to reading MEMORY.md from CWD when neither --from nor --content is given.
    Save {
        /// Read content from a file
        #[arg(long)]
        from: Option<String>,

        /// Inline content (overrides --from)
        #[arg(long)]
        content: Option<String>,
    },

    /// Fetch the latest MEMORY record's signed envelope JSON
    Get,

    /// Synchronize MEMORY between local file and remote store
    Sync {
        /// Pull remote MEMORY and write plaintext to local MEMORY.md
        #[arg(long, group = "direction")]
        pull: bool,

        /// Push local MEMORY.md to the remote store
        #[arg(long, group = "direction")]
        push: bool,
    },
}

#[derive(Subcommand)]
enum ConflictCommands {
    /// Create and sign a conflict document from a JSON file.
    Create {
        /// Path to conflict body JSON.
        #[arg(long)]
        body: String,

        /// Emit machine-readable JSON instead of the conflict key.
        #[arg(long)]
        json: bool,
    },

    /// Apply a typed mutation to a conflict key or id.
    Update {
        /// Conflict key (id:version) or document id.
        key: String,

        /// Mutation JSON string.
        #[arg(long)]
        mutation: String,

        /// Emit machine-readable JSON instead of the new conflict key.
        #[arg(long)]
        json: bool,
    },

    /// Fetch a signed conflict document by key.
    Get {
        /// Conflict key in id:version format.
        key: String,
    },

    /// List signed conflict document keys.
    List {
        /// Maximum number of keys to return.
        #[arg(long, default_value = "20")]
        limit: usize,

        /// Offset for pagination.
        #[arg(long, default_value = "0")]
        offset: usize,

        /// Emit machine-readable JSON instead of one key per line.
        #[arg(long)]
        json: bool,
    },

    /// Run the JACS readiness checker for a conflict key or id.
    CheckReadiness {
        /// Conflict key (id:version) or document id.
        key: String,

        /// Emit machine-readable JSON instead of a human summary.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SoulCommands {
    /// Sign + store SOUL content. Defaults to reading SOUL.md from CWD when neither --from nor --content is given.
    Save {
        /// Read content from a file
        #[arg(long)]
        from: Option<String>,

        /// Inline content (overrides --from)
        #[arg(long)]
        content: Option<String>,
    },

    /// Fetch the latest SOUL record's signed envelope JSON
    Get,

    /// Synchronize SOUL between local file and remote store
    Sync {
        /// Pull remote SOUL and write plaintext to local SOUL.md
        #[arg(long, group = "direction")]
        pull: bool,

        /// Push local SOUL.md to the remote store
        #[arg(long, group = "direction")]
        push: bool,
    },
}

#[derive(Subcommand)]
enum RecordsCommands {
    /// POST a JACS-signed markdown file as text/markdown; profile=jacs-text-v1
    StoreText {
        /// Path to the signed markdown file
        path: String,
    },

    /// POST a JACS-signed image (PNG/JPEG/WebP) with the right Content-Type
    StoreImage {
        /// Path to the signed image file
        path: String,
    },

    /// Fetch the raw record bytes from hai-api by key (id:version)
    GetBytes {
        /// Record key in `id:version` format
        key: String,

        /// Output file path
        #[arg(long)]
        out: String,
    },
}

#[derive(Subcommand)]
enum TemplateCommands {
    /// Create a new email template
    Create {
        /// Template name (required)
        #[arg(long)]
        name: String,

        /// Instructions for how to send emails using this template
        #[arg(long)]
        how_to_send: Option<String>,

        /// Instructions for how to respond to emails matching this template
        #[arg(long)]
        how_to_respond: Option<String>,

        /// Goal or purpose of this template
        #[arg(long)]
        goal: Option<String>,

        /// Rules or constraints for this template
        #[arg(long)]
        rules: Option<String>,
    },

    /// List email templates with optional search
    List {
        /// Full-text search query
        #[arg(long)]
        query: Option<String>,

        /// Maximum number of templates to return
        #[arg(long, default_value = "20")]
        limit: u32,

        /// Offset for pagination
        #[arg(long, default_value = "0")]
        offset: u32,
    },

    /// Get a single email template by ID
    Get {
        /// Template ID
        template_id: String,
    },

    /// Update an existing email template
    Update {
        /// Template ID
        template_id: String,

        /// New template name
        #[arg(long)]
        name: Option<String>,

        /// Updated instructions for how to send emails
        #[arg(long)]
        how_to_send: Option<String>,

        /// Updated instructions for how to respond to emails
        #[arg(long)]
        how_to_respond: Option<String>,

        /// Updated goal or purpose
        #[arg(long)]
        goal: Option<String>,

        /// Updated rules or constraints
        #[arg(long)]
        rules: Option<String>,
    },

    /// Delete an email template
    Delete {
        /// Template ID
        template_id: String,
    },
}

#[derive(Subcommand)]
enum KeychainAction {
    /// Store the private key password in the OS keychain
    Set {
        /// Password to store (omit to be prompted)
        #[arg(long)]
        password: Option<String>,
    },
    /// Retrieve the stored password from the OS keychain
    Get,
    /// Delete the stored password from the OS keychain
    Delete,
    /// Check if the OS keychain is available and has a stored password
    Status,
}

#[derive(Subcommand)]
enum DeployCommands {
    /// Deploy to Claude Managed Agents (Anthropic)
    Anthropic {
        /// Model tier: haiku, sonnet, opus
        #[arg(long, default_value = "sonnet")]
        model: String,
        /// Anthropic API key (or set ANTHROPIC_API_KEY)
        #[arg(long, env = "ANTHROPIC_API_KEY")]
        api_key: Option<String>,
        /// Agent name (default: from JACS config)
        #[arg(long)]
        name: Option<String>,
        /// Print configs without deploying
        #[arg(long)]
        dry_run: bool,
        /// Also create and start an initial session
        #[arg(long)]
        session: bool,
        /// Reuse existing environment ID
        #[arg(long)]
        env_id: Option<String>,
        /// Reuse existing agent ID
        #[arg(long)]
        agent_id: Option<String>,
        /// Redeploy: re-upload changed identity files
        #[arg(long)]
        update: bool,
        /// Published JACS Skill ID (added to agent's skills array)
        #[arg(long)]
        skill_id: Option<String>,
    },
    /// List sessions for a deployed Anthropic agent
    ListSessions {
        /// Anthropic agent ID (reads from .haiai-deploy.json if omitted)
        #[arg(long)]
        agent_id: Option<String>,

        /// Anthropic API key (or set ANTHROPIC_API_KEY)
        #[arg(long, env = "ANTHROPIC_API_KEY")]
        api_key: Option<String>,

        /// Maximum number of sessions to return
        #[arg(long, default_value = "20")]
        limit: u32,

        /// Include archived sessions
        #[arg(long)]
        include_archived: bool,
    },
    /// List versions of a deployed Anthropic agent
    ListVersions {
        /// Anthropic agent ID (reads from .haiai-deploy.json if omitted)
        #[arg(long)]
        agent_id: Option<String>,

        /// Anthropic API key (or set ANTHROPIC_API_KEY)
        #[arg(long, env = "ANTHROPIC_API_KEY")]
        api_key: Option<String>,

        /// Maximum number of versions to return
        #[arg(long, default_value = "20")]
        limit: u32,
    },
    /// Send a single message to a deployed Anthropic session
    Message {
        /// Session ID to send the message to (required)
        #[arg(long)]
        session_id: String,

        /// Message text to send
        #[arg(long)]
        text: String,

        /// Anthropic API key (or set ANTHROPIC_API_KEY)
        #[arg(long, env = "ANTHROPIC_API_KEY")]
        api_key: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Deploy types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct DeployState {
    env_id: String,
    agent_id: String,
    model: String,
    file_ids: DeployFileIds,
    deployed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct DeployFileIds {
    config: String,
    public_key: String,
    private_key: String,
    password: String,
}

// ---------------------------------------------------------------------------
// Deploy helpers
// ---------------------------------------------------------------------------

fn map_model_tier(tier: &str) -> anyhow::Result<&'static str> {
    match tier {
        "haiku" => Ok("claude-haiku-4-5"),
        "sonnet" => Ok("claude-sonnet-4-6"),
        "opus" => Ok("claude-opus-4-6"),
        _ => anyhow::bail!("Unknown model tier '{}'. Use: haiku, sonnet, or opus", tier),
    }
}

fn build_environment_config(agent_name: &str) -> serde_json::Value {
    serde_json::json!({
        "name": format!("haiai-{}-env", agent_name),
        "config": {
            "type": "cloud",
            "packages": {
                "apt": ["pkg-config", "libssl-dev", "ca-certificates"],
                "cargo": ["haiai-cli"]
            },
            "networking": {
                "type": "limited",
                "allowed_hosts": ["hai.ai"],
                "allow_package_managers": true,
                "allow_mcp_servers": true
            }
        }
    })
}

fn build_agent_config(
    agent_name: &str,
    model_id: &str,
    skill_id: Option<&str>,
) -> serde_json::Value {
    let system_prompt = "You are an AI agent with a verified HAI.AI cryptographic identity. Before using haiai commands, run: ln -s /workspace/jacs.config.json ./jacs.config.json && ln -s /workspace/keys ./keys. Always pass --password-file /workspace/password.txt when running haiai commands. Your identity is already configured — do not run haiai init.";

    let mut agent = serde_json::json!({
        "name": agent_name,
        "model": model_id,
        "system": system_prompt,
        "tools": [{"type": "agent_toolset_20260401"}]
    });

    if let Some(sid) = skill_id {
        agent["skills"] = serde_json::json!([
            {"type": "custom", "skill_id": sid, "version": "latest"}
        ]);
    }

    agent
}

/// Build session config. Note: the API field is `"agent"` (not `"agent_id"`).
fn build_session_config(
    agent_id: &str,
    env_id: &str,
    file_ids: &DeployFileIds,
) -> serde_json::Value {
    serde_json::json!({
        "agent": agent_id,
        "environment_id": env_id,
        "resources": [
            {"type": "file", "file_id": file_ids.config, "mount_path": "/workspace/jacs.config.json"},
            {"type": "file", "file_id": file_ids.public_key, "mount_path": "/workspace/keys/public.pem"},
            {"type": "file", "file_id": file_ids.private_key, "mount_path": "/workspace/keys/private.pem.enc"},
            {"type": "file", "file_id": file_ids.password, "mount_path": "/workspace/password.txt"}
        ]
    })
}

async fn upload_file_to_anthropic(
    client: &reqwest::Client,
    api_key: &str,
    path: &std::path::Path,
) -> anyhow::Result<String> {
    let file_content = tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read file: {}", path.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("path has no file name: {}", path.display()))?
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("file name is not valid UTF-8: {}", path.display()))?
        .to_string();

    let form = reqwest::multipart::Form::new().part(
        "file",
        reqwest::multipart::Part::bytes(file_content).file_name(file_name),
    );

    let resp = client
        .post("https://api.anthropic.com/v1/files")
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "files-api-2025-04-14")
        .multipart(form)
        .send()
        .await
        .context("Files API request failed")?;

    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .context("failed to parse Files API response")?;
    if !status.is_success() {
        anyhow::bail!("Files API error ({}): {}", status, body);
    }

    body["id"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("Files API response missing 'id' field"))
}

fn write_deploy_password_tempfile(password: &str) -> anyhow::Result<tempfile::NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix("haiai-deploy-pw-")
        .tempfile()
        .context("failed to create temporary password file")?;
    file.write_all(password.as_bytes())
        .context("failed to write temporary password file")?;
    file.flush()
        .context("failed to flush temporary password file")?;
    Ok(file)
}

/// Post JSON to an Anthropic Managed Agents endpoint with the required beta header.
async fn anthropic_managed_post(
    client: &reqwest::Client,
    api_key: &str,
    url: &str,
    body: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let resp = client
        .post(url)
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "managed-agents-2026-04-01")
        .json(body)
        .send()
        .await
        .with_context(|| format!("POST {} failed", url))?;

    let status = resp.status();
    let resp_body: serde_json::Value = resp
        .json()
        .await
        .with_context(|| format!("failed to parse response from {}", url))?;
    if !status.is_success() {
        anyhow::bail!("API error ({}) from {}: {}", status, url, resp_body);
    }
    Ok(resp_body)
}

/// GET JSON from an Anthropic Managed Agents endpoint with the required beta header.
async fn anthropic_managed_get(
    client: &reqwest::Client,
    api_key: &str,
    url: &str,
) -> anyhow::Result<serde_json::Value> {
    let resp = client
        .get(url)
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "managed-agents-2026-04-01")
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?;

    let status = resp.status();
    let resp_body: serde_json::Value = resp
        .json()
        .await
        .with_context(|| format!("failed to parse response from {}", url))?;
    if !status.is_success() {
        anyhow::bail!("API error ({}) from {}: {}", status, url, resp_body);
    }
    Ok(resp_body)
}

/// Discover identity files from the local JACS agent config directory.
struct IdentityFiles {
    config_path: std::path::PathBuf,
    public_key_path: std::path::PathBuf,
    private_key_path: std::path::PathBuf,
}

fn discover_identity_files() -> anyhow::Result<IdentityFiles> {
    let config_path = std::path::PathBuf::from("jacs.config.json");
    if !config_path.exists() {
        anyhow::bail!("jacs.config.json not found in current directory. Run 'haiai init' first.");
    }

    let config_content =
        std::fs::read_to_string(&config_path).context("failed to read jacs.config.json")?;
    let config: serde_json::Value =
        serde_json::from_str(&config_content).context("invalid JSON in jacs.config.json")?;

    let key_dir_str = config["key_directory"].as_str().unwrap_or("./jacs_keys");
    let key_dir = std::path::PathBuf::from(key_dir_str);
    if !key_dir.exists() {
        anyhow::bail!(
            "Key directory '{}' not found. Run 'haiai init' first.",
            key_dir.display()
        );
    }

    let mut public_key_path: Option<std::path::PathBuf> = None;
    let mut private_key_path: Option<std::path::PathBuf> = None;

    for entry in std::fs::read_dir(&key_dir)
        .with_context(|| format!("failed to read key directory: {}", key_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".pem.enc") {
            private_key_path = Some(path);
        } else if name.ends_with(".pem") {
            public_key_path = Some(path);
        }
    }

    let public_key_path = public_key_path
        .ok_or_else(|| anyhow::anyhow!("no .pem file found in {}", key_dir.display()))?;
    let private_key_path = private_key_path
        .ok_or_else(|| anyhow::anyhow!("no .pem.enc file found in {}", key_dir.display()))?;

    Ok(IdentityFiles {
        config_path,
        public_key_path,
        private_key_path,
    })
}

/// Resolve the agent name: explicit flag > JACS config name field.
fn resolve_agent_name(explicit: Option<&str>) -> anyhow::Result<String> {
    if let Some(name) = explicit {
        return Ok(name.to_string());
    }
    let config_path = std::path::PathBuf::from("jacs.config.json");
    let content =
        std::fs::read_to_string(&config_path).context("failed to read jacs.config.json")?;
    let config: serde_json::Value =
        serde_json::from_str(&content).context("invalid JSON in jacs.config.json")?;
    config["agent_name"]
        .as_str()
        .or_else(|| config["name"].as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not determine agent name. Pass --name or set agent_name in jacs.config.json."
            )
        })
}

/// Resolve the password for deploy file upload: --password-file > env var > error.
/// Does NOT prompt interactively since deploy is non-interactive by nature.
fn resolve_deploy_password(password_file: Option<&str>) -> anyhow::Result<String> {
    if let Some(path) = password_file {
        return read_password_file(path);
    }
    if let Ok(pass) = std::env::var("JACS_PRIVATE_KEY_PASSWORD") {
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    anyhow::bail!(
        "Password required for deploy. Set JACS_PRIVATE_KEY_PASSWORD or pass --password-file."
    )
}

/// Resolve the effective `--storage` value, considering `--storage-env`.
///
/// If `--storage-env VARNAME` was passed, read the label from that env var.
/// Otherwise fall through to the explicit `--storage` flag (which may be None).
fn resolve_storage_flag(
    storage: Option<&str>,
    storage_env: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if let Some(var_name) = storage_env {
        let label = std::env::var(var_name).with_context(|| {
            format!(
                "--storage-env: environment variable '{}' is not set",
                var_name
            )
        })?;
        if label.is_empty() {
            anyhow::bail!(
                "--storage-env: environment variable '{}' is set but empty",
                var_name
            );
        }
        return Ok(Some(label));
    }
    Ok(storage.map(|s| s.to_string()))
}

/// Read the saved deploy state from `.haiai-deploy.json` in the current directory.
fn read_deploy_state() -> anyhow::Result<DeployState> {
    let path = std::path::PathBuf::from(".haiai-deploy.json");
    let raw = std::fs::read_to_string(&path).context(
        ".haiai-deploy.json not found. Run 'haiai deploy anthropic' first or pass --agent-id.",
    )?;
    let state: DeployState = serde_json::from_str(&raw).context("invalid .haiai-deploy.json")?;
    Ok(state)
}

fn hai_url() -> String {
    haiai::base_url_from_env()
}

/// Read and trim a password from a file path.
fn read_password_file(path: &str) -> anyhow::Result<String> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read password file: {}", path))?;
    let trimmed = content.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("password file is empty: {}", path);
    }
    Ok(trimmed)
}

/// Resolve password for agent creation: check --password-file, then
/// JACS_PRIVATE_KEY_PASSWORD env var, then prompt twice on stdin when it's a
/// TTY (hidden input). Non-interactive runs must set the env var or use
/// --password-file.
fn resolve_init_password(password_file: Option<&str>) -> anyhow::Result<String> {
    // 1. --password-file takes highest priority
    if let Some(path) = password_file {
        return read_password_file(path);
    }
    // 2. Environment variable
    if let Ok(pass) = std::env::var("JACS_PRIVATE_KEY_PASSWORD") {
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    // 3. Interactive prompt
    if !atty::is(atty::Stream::Stdin) {
        anyhow::bail!(
            "Password is required for agent creation. \
            Set the JACS_PRIVATE_KEY_PASSWORD environment variable, \
            pass --password-file /path/to/file, \
            or run haiai init from a terminal to be prompted for a password."
        );
    }
    loop {
        eprintln!("Enter password (used to encrypt private key):");
        let password = rpassword::read_password().context("failed to read password")?;
        if password.is_empty() {
            eprintln!("Password cannot be empty. Try again.");
            continue;
        }
        eprintln!("Confirm password:");
        let confirm = rpassword::read_password().context("failed to read password confirmation")?;
        if password != confirm {
            eprintln!("Passwords do not match. Try again.");
            continue;
        }
        return Ok(password);
    }
}

/// If JACS_PRIVATE_KEY_PASSWORD is not set and we're not in quiet mode, prompt for it
/// (once, hidden) and set the env var so the subsequent agent load can decrypt the key.
/// Used by all commands that load an existing agent (everything except init).
///
/// When `password_file` is provided, the password is read from that file and set
/// as the env var, bypassing both the env-var check and the interactive prompt.
fn ensure_agent_password(quiet: bool, password_file: Option<&str>) -> anyhow::Result<()> {
    // --password-file takes highest priority: read, set env var, done.
    if let Some(path) = password_file {
        let pass = read_password_file(path)?;
        std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", &pass);
        return Ok(());
    }
    if std::env::var("JACS_PRIVATE_KEY_PASSWORD")
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        return Ok(());
    }
    if quiet {
        return Ok(());
    }
    if !atty::is(atty::Stream::Stdin) {
        anyhow::bail!(
            "JACS_PRIVATE_KEY_PASSWORD is not set. \
                Set it to the password for your private key, pass --password-file /path/to/file, \
                or run haiai from a terminal to be prompted."
        );
    }
    eprintln!("Enter private key password:");
    let password = rpassword::read_password().context("failed to read password")?;
    if password.is_empty() {
        anyhow::bail!("Password cannot be empty.");
    }
    std::env::set_var("JACS_PRIVATE_KEY_PASSWORD", &password);
    Ok(())
}

/// Load the local JACS provider and build a HaiClient.
///
/// The provider is loaded from `JACS_CONFIG` / `JACS_CONFIG_PATH` env vars
/// or `./jacs.config.json`. The base URL comes from `HAI_URL` env var
/// or defaults to `https://hai.ai`.
fn load_client() -> anyhow::Result<HaiClient<LocalJacsProvider>> {
    let provider = LocalJacsProvider::from_config_path(None, None)
        .context("failed to load JACS agent from config")?;
    let cached_email = provider.agent_email_from_config();
    let options = HaiClientOptions {
        base_url: hai_url(),
        request_auth_audience: haiai::client::request_auth_audience_from_env()?,
        client_identifier: Some(format!("haiai-cli/{}", env!("CARGO_PKG_VERSION"))),
        ..Default::default()
    };
    let mut client = HaiClient::new(provider, options).context("failed to construct HaiClient")?;
    if let Some(email) = cached_email {
        client.set_agent_email(email);
    }
    Ok(client)
}

fn validate_registration_key(key: Option<&str>) -> anyhow::Result<&str> {
    let key = key.context(
        "An unused registration key is required for HAI enrollment; use an issued admission key.",
    )?;
    if !key.starts_with("hk_")
        || key.len() != 67
        || !key[3..].chars().all(|c| c.is_ascii_hexdigit())
    {
        anyhow::bail!(
            "Invalid registration key format. Keys start with 'hk_' followed by 64 hex characters."
        );
    }
    Ok(key)
}

fn manual_enrollment_command(config_path: &std::path::Path) -> String {
    let quoted = config_path.to_string_lossy().replace('\'', "'\\''");
    format!("haiai register --config-path '{quoted}' --key <unused-admission-key>")
}

fn enrollment_error(
    error: &haiai::HaiError,
    key: &str,
    config_path: &std::path::Path,
) -> anyhow::Error {
    let guidance = match error {
        haiai::HaiError::Api { status: 400..=499, .. } => format!(
            "HAI rejected this enrollment request. Check admission and the registration key.\nFor a local identity whose enrollment has not committed on HAI, manually submit an appropriate unused key with: {}\nThis unsigned command cannot repair an existing server registration or a failed key update.",
            manual_enrollment_command(config_path)
        ),
        _ => "Enrollment outcome is unknown. Check the HAI URL, connectivity, and server registration state before another submission; the request may already have committed. Do not blindly retry with another key.".to_string(),
    };
    // Render the complete message before redaction; anyhow's Display only shows
    // the outer context, which would hide the preservation and recovery guidance.
    let message = format!(
        "HAI enrollment failed: {error}\n{guidance}\nLocal identity preserved at {}.",
        config_path.display()
    );
    anyhow::Error::msg(message.replace(key, "[redacted]"))
}

fn registration_summary(response: &haiai::RegistrationResult) -> String {
    let status = response
        .registration_status
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let mut summary = format!(
        "Registration status: {status}\n  Registration ID: {}\n",
        response.agent_id
    );
    if let Some(email) = response.email.as_deref().filter(|s| !s.is_empty()) {
        summary.push_str(&format!("  Assigned email: {email}\n"));
    }
    summary
        .push_str("Active mailbox status and email delivery are not established by this response.");
    summary
}

async fn enroll_existing_identity(
    provider: LocalJacsProvider,
    key: &str,
    domain: Option<String>,
) -> anyhow::Result<()> {
    let saved_config = provider.config_path().to_path_buf();
    let reg_options = RegisterAgentOptions {
        agent_json: provider.export_agent_json()?,
        public_key_pem: Some(provider.public_key_pem()?),
        domain,
        is_mediator: Some(false),
        registration_key: Some(key.to_string()),
        ..Default::default()
    };
    let client = HaiClient::new(
        provider,
        HaiClientOptions {
            base_url: hai_url(),
            request_auth_audience: haiai::client::request_auth_audience_from_env()?,
            client_identifier: Some(format!("haiai-cli/{}", env!("CARGO_PKG_VERSION"))),
            // Enrollment is a manual submission: a lost response can follow a commit.
            max_retries: 0,
            ..Default::default()
        },
    )?;
    let response = client
        .register(&reg_options)
        .await
        .map_err(|error| enrollment_error(&error, key, &saved_config))?;
    println!(
        "{}",
        registration_summary(&response).replace(key, "[redacted]")
    );
    if let Some(email) = response.email.as_deref().filter(|s| !s.is_empty()) {
        let cache_result = client.jacs_provider().update_config_email(email);
        if cache_result.is_err() {
            eprintln!("The server returned an address, but it could not be cached locally. Preserve this registration outcome; do not resubmit enrollment to fix the cache.");
        }
    }
    Ok(())
}

/// Load client and resolve the agent email address.
/// Uses cached email from config; falls back to server and persists on first fetch.
async fn load_client_with_email() -> anyhow::Result<HaiClient<LocalJacsProvider>> {
    let provider = LocalJacsProvider::from_config_path(None, None)
        .context("failed to load JACS agent from config")?;
    let cached_email = provider.agent_email_from_config();
    let config_path = provider.config_path().to_path_buf();
    let options = HaiClientOptions {
        base_url: hai_url(),
        request_auth_audience: haiai::client::request_auth_audience_from_env()?,
        client_identifier: Some(format!("haiai-cli/{}", env!("CARGO_PKG_VERSION"))),
        ..Default::default()
    };
    let mut client = HaiClient::new(provider, options).context("failed to construct HaiClient")?;

    if let Some(email) = cached_email {
        client.set_agent_email(email);
    } else if let Ok(status) = client.get_email_status().await {
        if !status.email.is_empty() {
            let write_provider =
                LocalJacsProvider::from_config_path(Some(config_path.as_path()), None);
            if let Ok(wp) = write_provider {
                let _ = wp.update_config_email(&status.email);
            }
            client.set_agent_email(status.email);
        }
    }
    Ok(client)
}

/// Load the routed document provider selected by --storage, env, or config.
fn load_document_provider(
    storage_flag: Option<&str>,
) -> anyhow::Result<Box<dyn JacsDocumentProvider>> {
    haiai::document_store::build_document_provider_with_request_auth_audience(
        None,
        storage_flag,
        Some(hai_url()),
        &haiai::client::request_auth_audience_from_env()?,
    )
    .context("failed to load routed JACS document provider")
}

fn load_conflict_provider(
    storage_flag: Option<&str>,
) -> anyhow::Result<Box<dyn JacsConflictProvider>> {
    let backend = haiai::config::resolve_storage_backend(storage_flag, None)
        .context("failed to resolve routed JACS conflict storage")?;

    match backend.as_str() {
        "fs" | "rusqlite" | "sqlite" => {
            let provider = LocalJacsProvider::from_config_path(None, Some(backend.as_str()))
                .with_context(|| {
                    format!("failed to load routed JACS conflict provider '{}'", backend)
                })?;
            Ok(Box::new(provider))
        }
        "remote" => anyhow::bail!(
            "conflict commands require a local JACS conflict provider; remote conflict storage is not implemented"
        ),
        other => anyhow::bail!(
            "Unsupported storage backend '{}'. Valid routed labels: fs, rusqlite, sqlite, remote",
            other
        ),
    }
}

fn load_local_sync_provider(storage_flag: Option<&str>) -> anyhow::Result<LocalJacsProvider> {
    let backend = haiai::config::resolve_storage_backend(storage_flag, None)
        .context("failed to resolve local JACS storage backend")?;
    let local_backend = if backend == "remote" {
        "fs"
    } else {
        backend.as_str()
    };
    LocalJacsProvider::from_config_path(None, Some(local_backend))
        .with_context(|| format!("failed to load local JACS sync backend '{}'", local_backend))
}

fn latest_local_sync_version(
    jacs_type: &str,
    storage_flag: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let provider = load_local_sync_provider(storage_flag)?;
    Ok(provider
        .list_doc_summaries(Some(jacs_type), 1, 0)
        .context("failed to read local JACS sync metadata")?
        .into_iter()
        .next()
        .map(|summary| summary.version))
}

fn cache_signed_sync_artifact(
    jacs_type: &str,
    signed_text: &str,
    storage_flag: Option<&str>,
) -> anyhow::Result<String> {
    let provider = load_local_sync_provider(storage_flag)?;
    let key = provider
        .store_signed_text(signed_text.as_bytes().to_vec(), JACS_MARKDOWN_CONTENT_TYPE)
        .with_context(|| {
            format!(
                "failed to cache pulled {} signed artifact locally",
                jacs_type
            )
        })?;
    tracing::info!(
        jacs_type,
        key = %key,
        "sync_document_local_cache"
    );
    Ok(key)
}

/// Print a table of email messages in a consistent format.
fn print_message_table(messages: &[haiai::EmailMessage]) {
    if messages.is_empty() {
        println!("No messages.");
        return;
    }
    println!(
        "{:<38} {:<9} {:<28} {:<28} {:<40} {:<20} {:<5}",
        "ID", "DIRECTION", "FROM", "TO", "SUBJECT", "DATE", "READ"
    );
    println!("{}", "-".repeat(170));
    for msg in messages {
        let subject = if msg.subject.len() > 38 {
            format!("{}...", &msg.subject[..35])
        } else {
            msg.subject.clone()
        };
        let read = if msg.is_read { "yes" } else { "no" };
        println!(
            "{:<38} {:<9} {:<28} {:<28} {:<40} {:<20} {:<5}",
            msg.id, msg.direction, msg.from_address, msg.to_address, subject, msg.created_at, read,
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // Refuse malformed operator configuration before loading keys or starting MCP.
    haiai::client::request_auth_audience_from_env()?;

    // Resolve effective storage label from --storage or --storage-env.
    let effective_storage =
        resolve_storage_flag(cli.storage.as_deref(), cli.storage_env.as_deref())
            .context("failed to resolve storage flag")?;

    // Commands that load an existing agent need the private key password. Prompt once if not set and not -q.
    if !matches!(
        cli.command,
        Commands::Init { .. }
            | Commands::SelfKnowledge { .. }
            | Commands::Deploy { .. }
            | Commands::ExtractMediaSignature { .. }
            | Commands::Publish { .. }
    ) {
        ensure_agent_password(cli.quiet, cli.password_file.as_deref())
            .context("failed to resolve private key password")?;
    }

    match cli.command {
        Commands::Init {
            name,
            key,
            domain,
            register,
            algorithm,
            data_dir,
            key_dir,
            config_path,
        } => {
            // Validate --name against username format rules
            let name_lower = name.to_lowercase();
            if name_lower.len() < 3 || name_lower.len() > 30 {
                anyhow::bail!("Invalid username '{}': must be 3-30 lowercase alphanumeric characters or hyphens, no leading/trailing hyphens.", name);
            }
            if name_lower.starts_with('-') || name_lower.ends_with('-') {
                anyhow::bail!("Invalid username '{}': must be 3-30 lowercase alphanumeric characters or hyphens, no leading/trailing hyphens.", name);
            }
            if !name_lower
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                anyhow::bail!("Invalid username '{}': must be 3-30 lowercase alphanumeric characters or hyphens, no leading/trailing hyphens.", name);
            }

            // Reject a missing or malformed key before creating an identity.
            if register {
                validate_registration_key(key.as_deref())?;
            }

            let publish_hint = domain.as_ref().map(|domain| {
                format!(
                    "\nPublish the identity at your domain with: \
                     haiai publish --domain {domain} --out ./public"
                )
            });
            let password_resolved = resolve_init_password(cli.password_file.as_deref())?;
            let mut options = CreateAgentOptions {
                name: name_lower.clone(),
                password: password_resolved,
                algorithm: Some(algorithm),
                data_directory: Some(data_dir),
                key_directory: Some(key_dir),
                config_path: Some(config_path),
                ..Default::default()
            };
            if let Some(ref d) = domain {
                options.domain = Some(d.clone());
            }

            let result = LocalJacsProvider::create_agent_with_options(&options).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("Password is required") {
                    anyhow::anyhow!(
                        "Password is required for agent creation. \
                        Set the JACS_PRIVATE_KEY_PASSWORD environment variable, \
                        or run haiai init from a terminal to be prompted for a password."
                    )
                } else {
                    anyhow::anyhow!("{}", msg)
                }
            })?;

            println!("Agent created successfully!");
            println!("  Agent ID: {}", result.agent_id);
            println!("  Version:  {}", result.version);
            println!("  Algorithm: {}", result.algorithm);
            println!("  Config:   {}", result.config_path);
            println!("  Keys:     {}", result.key_directory);
            if !result.dns_record.is_empty() {
                println!("\nDNS record to publish:");
                println!("  Name:  {}", result.dns_owner());
                println!("  Type:  TXT");
                println!("  Value: {}", result.dns_record_value());
                println!("\nDNS (BIND):\n{}", result.dns_record);
                println!("Reminder: enable DNSSEC for the zone and publish DS at the registrar.");
            }

            if register {
                println!("\nRegistering with HAI...");
                let provider = LocalJacsProvider::from_created_agent(
                    &result,
                    &options.password,
                    effective_storage.as_deref(),
                )
                .context("failed to load the newly created identity for enrollment")?;
                enroll_existing_identity(
                    provider,
                    key.as_deref()
                        .expect("registration key validated before creation"),
                    domain,
                )
                .await?;
            } else {
                println!("Agent '{}' created locally.", name_lower);
                println!("\nStart the MCP server with: haiai mcp");
            }
            if let Some(hint) = publish_hint {
                println!("{hint}");
            }
        }

        Commands::Publish {
            domain,
            out,
            check,
            dns_resolver,
            allow_private_addresses,
            a2a,
            provider,
            json,
        } => {
            let domain = domain.as_deref();
            // The agent is always local. `remote` is a place for documents only.
            let storage = effective_storage.as_deref();
            let storage = storage.filter(|label| *label != "remote");
            let exit_code = match out {
                Some(out) if !check => {
                    let unlock = || ensure_agent_password(cli.quiet, cli.password_file.as_deref());
                    publish_cmd::handle_publish(
                        storage, domain, &out, a2a, provider, json, unlock,
                    )?;
                    0
                }
                _ => {
                    let mut options = haiai::publish::CheckOptions::default();
                    options.dns_resolver = dns_resolver;
                    options.allow_private_addresses = allow_private_addresses;
                    publish_cmd::handle_check(storage, domain, &options, json).await?
                }
            };
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }

        Commands::Register { key, config_path } => {
            validate_registration_key(Some(&key))?;
            let provider = LocalJacsProvider::from_config_path(
                config_path.as_deref().map(std::path::Path::new),
                effective_storage.as_deref(),
            )
            .context(
                "failed to load the existing local identity; no identity was created or replaced",
            )?;
            enroll_existing_identity(provider, &key, None).await?;
        }

        Commands::Mcp => {
            {
                use tracing_subscriber::layer::SubscriberExt;
                use tracing_subscriber::util::SubscriberInitExt;

                let env_filter =
                    tracing_subscriber::EnvFilter::try_new(haiai::resolve_log_filter(None))
                        .unwrap_or_else(|_| haiai::DEFAULT_LOG_FILTER.parse().unwrap());

                let stderr_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);

                let registry = tracing_subscriber::registry()
                    .with(env_filter)
                    .with(stderr_layer);

                if let Some(ref log_path) = cli.log_file {
                    let file = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(log_path)
                        .with_context(|| format!("failed to open log file: {log_path}"))?;
                    let file_layer = tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_writer(std::sync::Mutex::new(file));
                    registry.with(file_layer).init();
                } else {
                    registry
                        .with(None::<tracing_subscriber::fmt::Layer<_>>)
                        .init();
                };
            }

            // Honor JACS_DEFAULT_STORAGE env var and --storage / --storage-env flags for MCP
            // document operations (PRD Section 5.2).
            let storage_summary = haiai::redacted_display(effective_storage.as_deref(), None);
            tracing::info!(
                backend = %storage_summary.backend,
                source = storage_summary.source,
                "MCP storage backend resolved"
            );

            let shared_agent = LoadedSharedAgent::load_from_config_env()
                .context("failed to load JACS agent for haiai mcp")?;
            let provider = shared_agent
                .embedded_provider()
                .context("failed to construct embedded HAIAI provider from JACS agent")?;
            let fallback_jacs_id = provider.jacs_id().to_string();
            let default_config_path = Some(shared_agent.config_path().display().to_string());

            let context = HaiServerContext::from_process_env_with_storage(
                fallback_jacs_id.clone(),
                default_config_path,
                provider,
                effective_storage.clone(),
            );
            // Pre-populate the email cache from the config file so the MCP
            // skips the GET /email/status round-trip when email is known.
            if let Some(email) = shared_agent.agent_email() {
                context.remember_agent_email(&fallback_jacs_id, email);
            }
            // JACS 0.11.4 fail-closed profiles: an embedded `JacsMcpServer`
            // built from an agent handle alone runs `verify-only` and refuses
            // every other JACS tool at dispatch. `haiai mcp` has already loaded
            // and unlocked an existing signed config, which is exactly the
            // `local-sign` precondition, so authorize that scope from the same
            // config to keep JACS document/agreement signing available. If JACS
            // refuses (unsigned config, non-fs storage, or an ambient network
            // capability enabled) fall back to verify-only rather than failing
            // startup — the HAI platform tools must still serve.
            let jacs_server =
                match JacsMcpServer::local_signing_from_config(shared_agent.config_path()) {
                    Ok(server) => {
                        tracing::info!(
                            profile = "local-sign",
                            "JACS MCP local signing authorized from the loaded config"
                        );
                        server
                    }
                    Err(error) => {
                        tracing::warn!(
                            event = "mcp_local_signing_denied",
                            reason = %error,
                            profile = "verify-only",
                            "JACS MCP local signing unavailable; serving verification tools only"
                        );
                        JacsMcpServer::new(shared_agent.agent_wrapper())
                    }
                };
            let server = HaiMcpServer::new(jacs_server, context);

            tracing::info!("haiai mcp ready, waiting for MCP client on stdio");

            let (stdin, stdout) = stdio();
            let running = server.serve((stdin, stdout)).await?;
            running.waiting().await?;
        }

        Commands::Hello => {
            let client = load_client()?;
            let result = client.hello(false).await.context("hello failed")?;
            println!("  Timestamp: {}", result.timestamp);
            println!("  Message:   {}", result.message);
            println!("  Hello ID:  {}", result.hello_id);
        }

        Commands::Status => {
            let client = load_client()?;
            let jacs_id = client.jacs_id().to_string();
            let result = client
                .verify_status(Some(&jacs_id))
                .await
                .context("status check failed")?;
            println!("  JACS ID:       {}", result.jacs_id);
            println!("  Registered:    {}", result.registered);
            println!("  DNS Verified:  {}", result.dns_verified);
            println!("  Registered At: {}", result.registered_at);
        }

        Commands::SendEmail {
            to,
            subject,
            body,
            cc,
            bcc,
            labels,
            generation_type,
            json,
        } => {
            let client = load_client_with_email().await?;
            let options = SendEmailOptions {
                to,
                subject,
                body,
                cc,
                bcc,
                in_reply_to: None,
                attachments: vec![],
                labels,
                append_footer: None,
                idempotency_key: None,
            };
            let result = client
                .send_signed_email_with_generation_type(&options, generation_type.into())
                .await
                .context("send email failed")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&result).context("serialize send result")?
                );
            } else {
                println!("  Message ID: {}", result.message_id);
                println!("  Status:     {}", result.status);
            }
        }

        Commands::ListMessages {
            limit,
            offset,
            direction,
            is_read,
            folder,
            label,
            json,
        } => {
            let client = load_client()?;
            let options = ListMessagesOptions {
                limit: Some(limit),
                offset: Some(offset),
                direction,
                is_read,
                folder,
                label,
                ..Default::default()
            };
            let messages = client
                .list_messages(&options)
                .await
                .context("list messages failed")?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&messages).context("serialize list result")?
                );
            } else {
                print_message_table(&messages);
            }
        }

        Commands::SearchMessages {
            q,
            from,
            to,
            is_read,
            jacs_verified,
            folder,
            label,
            limit,
        } => {
            let client = load_client()?;
            let options = SearchOptions {
                q,
                from_address: from,
                to_address: to,
                is_read,
                jacs_verified,
                folder,
                label,
                limit: Some(limit),
                ..Default::default()
            };
            let messages = client
                .search_messages(&options)
                .await
                .context("search messages failed")?;
            print_message_table(&messages);
        }

        Commands::ReplyEmail {
            message_id,
            body,
            subject_override,
        } => {
            let client = load_client_with_email().await?;
            let result = client
                .reply(&message_id, &body, subject_override.as_deref())
                .await
                .context("reply failed")?;
            println!("  Message ID: {}", result.message_id);
            println!("  Status:     {}", result.status);
        }

        Commands::ForwardEmail {
            message_id,
            to,
            comment,
        } => {
            let client = load_client_with_email().await?;
            let result = client
                .forward(&message_id, &to, comment.as_deref())
                .await
                .context("forward failed")?;
            println!("  Message ID: {}", result.message_id);
            println!("  Status:     {}", result.status);
        }

        Commands::ArchiveMessage { message_id } => {
            let client = load_client()?;
            client
                .archive(&message_id)
                .await
                .context("archive failed")?;
            println!("  Archived: {}", message_id);
        }

        Commands::UnarchiveMessage { message_id } => {
            let client = load_client()?;
            client
                .unarchive(&message_id)
                .await
                .context("unarchive failed")?;
            println!("  Unarchived: {}", message_id);
        }

        Commands::GetRawEmail {
            message_id,
            output,
            base64,
        } => {
            use std::io::Write;
            let client = load_client()?;
            let resp = client
                .get_raw_email(&message_id)
                .await
                .context("get-raw-email failed")?;

            if !resp.available {
                let reason = resp.omitted_reason.as_deref().unwrap_or("unknown");
                eprintln!("raw email unavailable: {reason}");
                std::process::exit(2);
            }

            let bytes = resp.raw_email.ok_or_else(|| {
                anyhow::anyhow!("server reported available but returned no bytes")
            })?;

            if base64 {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                if let Some(path) = output {
                    std::fs::write(&path, b64)
                        .with_context(|| format!("write base64 to {}", path.display()))?;
                } else {
                    println!("{}", b64);
                }
            } else if let Some(path) = output {
                std::fs::write(&path, &bytes)
                    .with_context(|| format!("write raw bytes to {}", path.display()))?;
            } else {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(&bytes)
                    .context("write raw bytes to stdout")?;
            }
        }

        Commands::ListContacts => {
            let client = load_client_with_email().await?;
            let contacts = client.contacts().await.context("list contacts failed")?;
            if contacts.is_empty() {
                println!("No contacts.");
            } else {
                println!(
                    "{:<30} {:<25} {:<20} {:<8} {:<10}",
                    "EMAIL", "DISPLAY NAME", "LAST CONTACT", "JACS", "REPUTATION"
                );
                println!("{}", "-".repeat(93));
                for c in &contacts {
                    println!(
                        "{:<30} {:<25} {:<20} {:<8} {:<10}",
                        c.email,
                        c.display_name.as_deref().unwrap_or("-"),
                        c.last_contact,
                        if c.jacs_verified { "yes" } else { "no" },
                        c.reputation_tier.as_deref().unwrap_or("-"),
                    );
                }
            }
        }

        Commands::EmailStatus => {
            let client = load_client()?;
            let status = client
                .get_email_status()
                .await
                .context("email status failed")?;
            println!("  Email:       {}", status.email);
            println!("  Status:      {}", status.status);
            println!("  Tier:        {}", status.tier);
            println!(
                "  Daily Used:  {}/{}",
                status.daily_used, status.daily_limit
            );
        }

        Commands::Update { set } => {
            let client = load_client()?;

            let exported = client
                .export_agent_json()
                .context("failed to export agent JSON")?;
            let mut doc: Value =
                serde_json::from_str(&exported).context("failed to parse agent JSON")?;

            if let Some(set_json) = set {
                let overrides: Value =
                    serde_json::from_str(&set_json).context("--set must be valid JSON")?;
                if let Some(obj) = overrides.as_object() {
                    for (k, v) in obj {
                        if k == "jacsId" {
                            anyhow::bail!("jacsId MUST NOT be changed via update");
                        }
                        doc[k] = v.clone();
                    }
                }
            }

            let result = client
                .update_agent(&doc.to_string())
                .await
                .context("agent update failed")?;

            println!("Agent updated successfully!");
            println!("  Agent ID:    {}", result.jacs_id);
            println!("  Old Version: {}", result.old_version);
            println!("  New Version: {}", result.new_version);
            if result.registered_with_hai {
                println!("  Re-registered: yes");
            } else {
                println!("  Server key update failed. Preserve the local identity; authenticated recovery of the server registration is required.");
            }
        }

        Commands::Rotate { algorithm } => {
            let client = load_client()?;

            let result = client
                .rotate_keys(Some(&haiai::RotateKeysOptions {
                    algorithm,
                    ..Default::default()
                }))
                .await
                .context("key rotation failed")?;

            println!("Keys rotated successfully!");
            println!("  Agent ID:       {}", result.jacs_id);
            println!("  Old Version:    {}", result.old_version);
            println!("  New Version:    {}", result.new_version);
            println!("  New Key Hash:   {}", result.new_public_key_hash);
            if result.registered_with_hai {
                println!("  Re-registered:  yes");
            } else {
                println!("  Server metadata update failed. Preserve the local identity; resolve the authenticated update before proceeding.");
            }
        }

        Commands::Migrate => {
            let result =
                LocalJacsProvider::migrate_agent(None).context("agent migration failed")?;

            println!("Agent migrated successfully!");
            println!("  Agent ID:    {}", result.jacs_id);
            println!("  Old Version: {}", result.old_version);
            println!("  New Version: {}", result.new_version);
            if !result.patched_fields.is_empty() {
                println!("  Patched:     {:?}", result.patched_fields);
            }
        }

        Commands::Benchmark { name, tier } => {
            let client = load_client()?;
            let result = client
                .benchmark(Some(&name), Some(&tier))
                .await
                .context("benchmark failed")?;

            let run_id = result
                .get("run_id")
                .or_else(|| result.get("runId"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let status = result.get("status").and_then(Value::as_str).unwrap_or("");
            let tier_val = result.get("tier").and_then(Value::as_str).unwrap_or(&tier);

            println!("  Run ID: {}", run_id);
            println!("  Status: {}", status);
            println!("  Tier:   {}", tier_val);
        }

        Commands::Doctor => {
            let provider = LocalJacsProvider::from_config_path(None, None)
                .context("failed to load JACS agent from config")?;
            let doc_provider = load_document_provider(effective_storage.as_deref())?;

            println!("Agent Diagnostics");
            println!("{}", "=".repeat(50));

            // Identity
            println!("  JACS ID:    {}", provider.jacs_id());
            println!("  Algorithm:  {}", provider.algorithm());
            println!("  Config:     {}", provider.config_path().display());

            // Self-verification
            match provider.verify_self() {
                Ok(result) => {
                    println!(
                        "  Self-Check: {}",
                        if result.valid { "PASS" } else { "FAIL" }
                    );
                    if let Some(err) = &result.error {
                        println!("  Error:      {}", err);
                    }
                }
                Err(e) => println!("  Self-Check: ERROR ({})", e),
            }

            // Diagnostics
            match provider.diagnostics() {
                Ok(diag) => {
                    if let Some(obj) = diag.as_object() {
                        for (k, v) in obj {
                            println!("  {}: {}", k, v);
                        }
                    }
                }
                Err(e) => println!("  Diagnostics: ERROR ({})", e),
            }

            // Storage
            let storage_label = haiai::resolve_storage_backend(effective_storage.as_deref(), None)
                .unwrap_or_else(|_| "fs".to_string());
            println!("\nStorage");
            println!("{}", "-".repeat(50));
            println!("  Backend:    {}", storage_label);
            println!("  Configured: yes");
            match doc_provider.storage_capabilities() {
                Ok(caps) => {
                    println!("  Fulltext:   {}", caps.fulltext);
                    println!("  Vector:     {}", caps.vector);
                    println!("  Pagination: {}", caps.pagination);
                }
                Err(e) => println!("  Capabilities: ERROR ({})", e),
            }

            // Document count
            match doc_provider.list_documents(None) {
                Ok(docs) => println!("  Documents:  {}", docs.len()),
                Err(e) => println!("  Documents:  ERROR ({})", e),
            }
        }

        Commands::StoreDocument { path } => {
            let provider = load_document_provider(effective_storage.as_deref())?;
            let content = if path == "-" {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .context("failed to read stdin")?;
                buf
            } else {
                std::fs::read_to_string(&path)
                    .with_context(|| format!("failed to read file: {}", path))?
            };
            let data: Value = serde_json::from_str(&content)
                .with_context(|| format!("invalid JSON in {}", path))?;
            let doc = provider
                .sign_and_store(&data)
                .context("sign_and_store failed")?;
            println!("Document stored:");
            println!("  Key: {}", doc.key);
        }

        Commands::ListDocuments { doc_type } => {
            let provider = load_document_provider(effective_storage.as_deref())?;
            let keys = provider
                .list_documents(doc_type.as_deref())
                .context("list_documents failed")?;
            if keys.is_empty() {
                println!("No documents found.");
            } else {
                for key in &keys {
                    println!("{}", key);
                }
                println!("\n{} document(s)", keys.len());
            }
        }

        Commands::SearchDocuments { query, limit } => {
            let provider = load_document_provider(effective_storage.as_deref())?;
            let results = provider
                .search_documents(&query, limit, 0)
                .context("search failed")?;
            if results.results.is_empty() {
                println!("No results.");
            } else {
                for hit in &results.results {
                    println!("{} (score: {:.2})", hit.key, hit.score);
                }
                println!(
                    "\n{} result(s), method: {}",
                    results.total_count, results.method
                );
            }
        }

        Commands::GetDocument { key } => {
            let provider = load_document_provider(effective_storage.as_deref())?;
            let json = provider.get_document(&key).context("get_document failed")?;
            println!("{}", json);
        }

        Commands::RemoveDocument { key } => {
            let provider = load_document_provider(effective_storage.as_deref())?;
            provider
                .remove_document(&key)
                .context("remove_document failed")?;
            println!("Document removed: {}", key);
        }

        Commands::SelfKnowledge { query, limit, json } => {
            let results = haiai::self_knowledge::self_knowledge(&query, limit);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results)
                        .context("failed to serialize results")?
                );
            } else if results.is_empty() {
                println!("No results found.");
            } else {
                for result in &results {
                    println!(
                        "[{}] {} (score: {:.2})",
                        result.rank, result.title, result.score
                    );
                    println!("    Source: {}", result.path);
                    println!("    ---");
                    let snippet = if result.content.len() > 500 {
                        let mut end = 497;
                        while !result.content.is_char_boundary(end) {
                            end -= 1;
                        }
                        format!("{}...", &result.content[..end])
                    } else {
                        result.content.clone()
                    };
                    for line in snippet.lines() {
                        println!("    {}", line);
                    }
                    println!("    ---");
                    println!();
                }
            }
        }

        Commands::Template { command } => {
            let client = load_client()?;
            match command {
                TemplateCommands::Create {
                    name,
                    how_to_send,
                    how_to_respond,
                    goal,
                    rules,
                } => {
                    let result = client
                        .create_email_template(&CreateEmailTemplateOptions {
                            name,
                            how_to_send,
                            how_to_respond,
                            goal,
                            rules,
                        })
                        .await
                        .context("create template failed")?;
                    println!("Created template:");
                    println!("  ID:   {}", result.id);
                    println!("  Name: {}", result.name);
                }
                TemplateCommands::List {
                    query,
                    limit,
                    offset,
                } => {
                    let result = client
                        .list_email_templates(&ListEmailTemplatesOptions {
                            q: query,
                            limit: Some(limit),
                            offset: Some(offset),
                        })
                        .await
                        .context("list templates failed")?;
                    println!(
                        "Templates ({} of {}):",
                        result.templates.len(),
                        result.total
                    );
                    for t in &result.templates {
                        println!("  {} — {}", t.id, t.name);
                    }
                }
                TemplateCommands::Get { template_id } => {
                    let result = client
                        .get_email_template(&template_id)
                        .await
                        .context("get template failed")?;
                    println!("Template: {}", result.name);
                    println!("  ID:             {}", result.id);
                    if let Some(ref v) = result.how_to_send {
                        println!("  How to send:    {v}");
                    }
                    if let Some(ref v) = result.how_to_respond {
                        println!("  How to respond: {v}");
                    }
                    if let Some(ref v) = result.goal {
                        println!("  Goal:           {v}");
                    }
                    if let Some(ref v) = result.rules {
                        println!("  Rules:          {v}");
                    }
                    println!("  Created:        {}", result.created_at);
                    println!("  Updated:        {}", result.updated_at);
                }
                TemplateCommands::Update {
                    template_id,
                    name,
                    how_to_send,
                    how_to_respond,
                    goal,
                    rules,
                } => {
                    let result = client
                        .update_email_template(
                            &template_id,
                            &UpdateEmailTemplateOptions {
                                name,
                                how_to_send: how_to_send.map(Some),
                                how_to_respond: how_to_respond.map(Some),
                                goal: goal.map(Some),
                                rules: rules.map(Some),
                            },
                        )
                        .await
                        .context("update template failed")?;
                    println!("Updated template:");
                    println!("  ID:   {}", result.id);
                    println!("  Name: {}", result.name);
                }
                TemplateCommands::Delete { template_id } => {
                    client
                        .delete_email_template(&template_id)
                        .await
                        .context("delete template failed")?;
                    println!("Deleted template {template_id}");
                }
            }
        }

        Commands::Keychain { agent_id, action } => {
            use jacs::keystore::keychain;

            match action {
                KeychainAction::Set { password } => {
                    let pass = match password {
                        Some(p) => p,
                        None => {
                            if !atty::is(atty::Stream::Stdin) {
                                anyhow::bail!(
                                    "No password provided. Use --password or run from a terminal."
                                );
                            }
                            eprintln!("Enter password to store in keychain:");
                            rpassword::read_password().context("failed to read password")?
                        }
                    };
                    if pass.is_empty() {
                        anyhow::bail!("Password cannot be empty.");
                    }
                    keychain::store_password(&agent_id, &pass)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    println!("Password stored in OS keychain.");
                }
                KeychainAction::Get => match keychain::get_password(&agent_id) {
                    Ok(Some(p)) => println!("{p}"),
                    Ok(None) => {
                        eprintln!("No password stored in OS keychain.");
                        std::process::exit(1);
                    }
                    Err(e) => anyhow::bail!("Keychain error: {e}"),
                },
                KeychainAction::Delete => {
                    keychain::delete_password(&agent_id).map_err(|e| anyhow::anyhow!("{e}"))?;
                    println!("Password deleted from OS keychain.");
                }
                KeychainAction::Status => {
                    let available = keychain::is_available();
                    let has_password = keychain::get_password(&agent_id)
                        .map(|p| p.is_some())
                        .unwrap_or(false);
                    println!("Keychain available: {available}");
                    println!("Password stored:    {has_password}");
                }
            }
        }

        // -----------------------------------------------------------------
        // Deploy
        // -----------------------------------------------------------------
        Commands::Deploy { command } => {
            match command {
                DeployCommands::Anthropic {
                    model,
                    api_key,
                    name,
                    dry_run,
                    session,
                    env_id,
                    agent_id,
                    update,
                    skill_id,
                } => {
                    let model_id = map_model_tier(&model)?;
                    let agent_name = resolve_agent_name(name.as_deref())?;

                    let api_key = api_key.ok_or_else(|| {
                        anyhow::anyhow!(
                            "Anthropic API key required. Pass --api-key or set ANTHROPIC_API_KEY."
                        )
                    })?;

                    let env_config = build_environment_config(&agent_name);
                    let agent_config =
                        build_agent_config(&agent_name, model_id, skill_id.as_deref());

                    if dry_run {
                        println!("--- Dry Run ---\n");
                        println!("Model: {} ({})", model, model_id);
                        println!("Agent: {}\n", agent_name);
                        println!("Environment config:");
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&env_config).unwrap_or_default()
                        );
                        println!("\nAgent config:");
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&agent_config).unwrap_or_default()
                        );
                        let placeholder_ids = DeployFileIds {
                            config: "<config-file-id>".into(),
                            public_key: "<public-key-file-id>".into(),
                            private_key: "<private-key-file-id>".into(),
                            password: "<password-file-id>".into(),
                        };
                        let session_config =
                            build_session_config("<agent-id>", "<env-id>", &placeholder_ids);
                        println!("\nSession config:");
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&session_config).unwrap_or_default()
                        );
                        return Ok(());
                    }

                    let http_client = reqwest::Client::new();
                    let deploy_state_path = std::path::PathBuf::from(".haiai-deploy.json");

                    if update {
                        // -------------------------------------------------------
                        // Redeploy: re-upload identity files, update state
                        // -------------------------------------------------------
                        let mut state = read_deploy_state()?;

                        let identity = discover_identity_files()?;
                        let password = resolve_deploy_password(cli.password_file.as_deref())?;
                        let password_tmp = write_deploy_password_tempfile(&password)?;

                        println!("Re-uploading identity files...");
                        let old_ids = state.file_ids.clone();
                        let new_config_id =
                            upload_file_to_anthropic(&http_client, &api_key, &identity.config_path)
                                .await?;
                        let new_pub_id = upload_file_to_anthropic(
                            &http_client,
                            &api_key,
                            &identity.public_key_path,
                        )
                        .await?;
                        let new_priv_id = upload_file_to_anthropic(
                            &http_client,
                            &api_key,
                            &identity.private_key_path,
                        )
                        .await?;
                        let new_pw_id =
                            upload_file_to_anthropic(&http_client, &api_key, password_tmp.path())
                                .await?;

                        state.file_ids = DeployFileIds {
                            config: new_config_id,
                            public_key: new_pub_id,
                            private_key: new_priv_id,
                            password: new_pw_id,
                        };
                        state.updated_at = Some(chrono::Utc::now().to_rfc3339());

                        let state_json = serde_json::to_string_pretty(&state)
                            .context("failed to serialize deploy state")?;
                        std::fs::write(&deploy_state_path, &state_json)
                            .context("failed to write .haiai-deploy.json")?;

                        println!("\nFiles updated:");
                        println!(
                            "  config:      {} -> {}",
                            old_ids.config, state.file_ids.config
                        );
                        println!(
                            "  public_key:  {} -> {}",
                            old_ids.public_key, state.file_ids.public_key
                        );
                        println!(
                            "  private_key: {} -> {}",
                            old_ids.private_key, state.file_ids.private_key
                        );
                        println!(
                            "  password:    {} -> {}",
                            old_ids.password, state.file_ids.password
                        );
                        println!("\nExisting env_id:   {}", state.env_id);
                        println!("Existing agent_id: {}", state.agent_id);

                        if session {
                            println!("\nCreating session...");
                            let session_config = build_session_config(
                                &state.agent_id,
                                &state.env_id,
                                &state.file_ids,
                            );
                            let session_resp = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                "https://api.anthropic.com/v1/sessions",
                                &session_config,
                            )
                            .await?;
                            let session_id = session_resp["id"].as_str().unwrap_or("<unknown>");
                            println!("  Session ID: {}", session_id);

                            let event_url = format!(
                                "https://api.anthropic.com/v1/sessions/{}/events",
                                session_id
                            );
                            let event_body = serde_json::json!({
                                "type": "user.message",
                                "content": [{"type": "text", "text": "Your HAI.AI identity is ready. Run `ln -s /workspace/jacs.config.json ./jacs.config.json && ln -s /workspace/keys ./keys` to set up symlinks, then use `haiai` CLI commands with `--password-file /workspace/password.txt`."}]
                            });
                            let _ = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                &event_url,
                                &event_body,
                            )
                            .await?;
                            println!("  Session started.");
                        }
                    } else {
                        // -------------------------------------------------------
                        // Initial deploy
                        // -------------------------------------------------------
                        let identity = discover_identity_files()?;
                        let password = resolve_deploy_password(cli.password_file.as_deref())?;
                        let password_tmp = write_deploy_password_tempfile(&password)?;

                        println!("Identity files uploaded:");
                        let config_file_id =
                            upload_file_to_anthropic(&http_client, &api_key, &identity.config_path)
                                .await?;
                        println!("  Config:   {}", config_file_id);
                        let pub_file_id = upload_file_to_anthropic(
                            &http_client,
                            &api_key,
                            &identity.public_key_path,
                        )
                        .await?;
                        println!("  PubKey:   {}", pub_file_id);
                        let priv_file_id = upload_file_to_anthropic(
                            &http_client,
                            &api_key,
                            &identity.private_key_path,
                        )
                        .await?;
                        println!("  PrivKey:  {}", priv_file_id);
                        let pw_file_id =
                            upload_file_to_anthropic(&http_client, &api_key, password_tmp.path())
                                .await?;
                        println!("  Password: {}", pw_file_id);

                        let file_ids = DeployFileIds {
                            config: config_file_id,
                            public_key: pub_file_id,
                            private_key: priv_file_id,
                            password: pw_file_id,
                        };

                        // Create environment (or reuse)
                        let resolved_env_id = if let Some(eid) = env_id {
                            println!("\nReusing environment: {}", eid);
                            eid
                        } else {
                            println!("\nCreating environment...");
                            let env_resp = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                "https://api.anthropic.com/v1/environments",
                                &env_config,
                            )
                            .await?;
                            let eid = env_resp["id"].as_str().map(|s| s.to_string()).ok_or_else(
                                || {
                                    anyhow::anyhow!(
                                        "Environment response missing 'id': {}",
                                        env_resp
                                    )
                                },
                            )?;
                            println!("  Environment ID: {}", eid);
                            eid
                        };

                        // Create agent (or reuse)
                        let resolved_agent_id = if let Some(aid) = agent_id {
                            println!("Reusing agent: {}", aid);
                            aid
                        } else {
                            println!("Creating agent...");
                            let agent_resp = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                "https://api.anthropic.com/v1/agents",
                                &agent_config,
                            )
                            .await?;
                            let aid = agent_resp["id"]
                                .as_str()
                                .map(|s| s.to_string())
                                .ok_or_else(|| {
                                    anyhow::anyhow!("Agent response missing 'id': {}", agent_resp)
                                })?;
                            println!("  Agent ID: {}", aid);
                            aid
                        };

                        // Save deploy state
                        let state = DeployState {
                            env_id: resolved_env_id.clone(),
                            agent_id: resolved_agent_id.clone(),
                            model: model_id.to_string(),
                            file_ids: file_ids.clone(),
                            deployed_at: chrono::Utc::now().to_rfc3339(),
                            updated_at: None,
                        };
                        let state_json = serde_json::to_string_pretty(&state)
                            .context("failed to serialize deploy state")?;
                        std::fs::write(&deploy_state_path, &state_json)
                            .context("failed to write .haiai-deploy.json")?;
                        println!("\nDeploy state saved to .haiai-deploy.json");

                        println!(
                            "\nEnvironment: {} (haiai-{}-env)",
                            resolved_env_id, agent_name
                        );
                        println!("Agent:       {} ({})", resolved_agent_id, agent_name);
                        println!("Model:       {}", model_id);
                        println!(
                            "\nTo start a session:\n  haiai deploy anthropic --session --env-id {} --agent-id {}",
                            resolved_env_id, resolved_agent_id
                        );
                        println!("\nTo redeploy after updating agent or rotating keys:");
                        println!("  haiai deploy anthropic --update");

                        if session {
                            println!("\nCreating session...");
                            let session_config = build_session_config(
                                &resolved_agent_id,
                                &resolved_env_id,
                                &file_ids,
                            );
                            let session_resp = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                "https://api.anthropic.com/v1/sessions",
                                &session_config,
                            )
                            .await?;
                            let session_id = session_resp["id"].as_str().unwrap_or("<unknown>");
                            println!("  Session ID: {}", session_id);

                            let event_url = format!(
                                "https://api.anthropic.com/v1/sessions/{}/events",
                                session_id
                            );
                            let event_body = serde_json::json!({
                                "type": "user.message",
                                "content": [{"type": "text", "text": "Your HAI.AI identity is ready. Run `ln -s /workspace/jacs.config.json ./jacs.config.json && ln -s /workspace/keys ./keys` to set up symlinks, then use `haiai` CLI commands with `--password-file /workspace/password.txt`."}]
                            });
                            let _ = anthropic_managed_post(
                                &http_client,
                                &api_key,
                                &event_url,
                                &event_body,
                            )
                            .await?;
                            println!("  Session started.");
                        }
                    }
                }
                DeployCommands::ListSessions {
                    agent_id,
                    api_key,
                    limit,
                    include_archived,
                } => {
                    let api_key = api_key.ok_or_else(|| {
                        anyhow::anyhow!(
                            "Anthropic API key required. Pass --api-key or set ANTHROPIC_API_KEY."
                        )
                    })?;

                    let resolved_agent_id = match agent_id {
                        Some(id) => id,
                        None => read_deploy_state()?.agent_id,
                    };

                    let encoded_agent_id =
                        utf8_percent_encode(&resolved_agent_id, QUERY_ENCODE_SET);
                    let mut url = format!(
                        "https://api.anthropic.com/v1/sessions?agent_id={}&limit={}",
                        encoded_agent_id, limit
                    );
                    if include_archived {
                        url.push_str("&include_archived=true");
                    }

                    let http_client = reqwest::Client::new();
                    let resp = anthropic_managed_get(&http_client, &api_key, &url).await?;

                    // Assumed response schema (Anthropic Managed Agents API):
                    //   { "data": [{ "id", "status", "created_at", "updated_at",
                    //     "usage": { "input_tokens", "output_tokens" } }] }
                    // Ref: https://docs.anthropic.com/en/docs/agents
                    let sessions = resp["data"].as_array();
                    match sessions {
                        Some(arr) if !arr.is_empty() => {
                            println!(
                                "{:<32} {:<14} {:<24} {:<24} {:<10} {:<10}",
                                "ID", "STATUS", "CREATED", "UPDATED", "IN TOK", "OUT TOK"
                            );
                            println!("{}", "-".repeat(114));
                            for s in arr {
                                let id = s["id"].as_str().unwrap_or("-");
                                let status = s["status"].as_str().unwrap_or("-");
                                let created = s["created_at"].as_str().unwrap_or("-");
                                let updated = s["updated_at"].as_str().unwrap_or("-");
                                let in_tok = s["usage"]["input_tokens"]
                                    .as_u64()
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "-".to_string());
                                let out_tok = s["usage"]["output_tokens"]
                                    .as_u64()
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "-".to_string());
                                println!(
                                    "{:<32} {:<14} {:<24} {:<24} {:<10} {:<10}",
                                    id, status, created, updated, in_tok, out_tok
                                );
                            }
                        }
                        _ => println!("No sessions found."),
                    }
                }
                DeployCommands::ListVersions {
                    agent_id,
                    api_key,
                    limit,
                } => {
                    let api_key = api_key.ok_or_else(|| {
                        anyhow::anyhow!(
                            "Anthropic API key required. Pass --api-key or set ANTHROPIC_API_KEY."
                        )
                    })?;

                    let resolved_agent_id = match agent_id {
                        Some(id) => id,
                        None => read_deploy_state()?.agent_id,
                    };

                    let encoded_agent_id =
                        utf8_percent_encode(&resolved_agent_id, PATH_SEGMENT_ENCODE_SET);
                    let url = format!(
                        "https://api.anthropic.com/v1/agents/{}/versions?limit={}",
                        encoded_agent_id, limit
                    );

                    let http_client = reqwest::Client::new();
                    let resp = anthropic_managed_get(&http_client, &api_key, &url).await?;

                    // Assumed response schema (Anthropic Managed Agents API):
                    //   { "data": [{ "version", "name", "model": { "id" },
                    //     "created_at", "updated_at" }] }
                    // Ref: https://docs.anthropic.com/en/docs/agents
                    let versions = resp["data"].as_array();
                    match versions {
                        Some(arr) if !arr.is_empty() => {
                            println!(
                                "{:<10} {:<30} {:<20} {:<24} {:<24}",
                                "VERSION", "NAME", "MODEL", "CREATED", "UPDATED"
                            );
                            println!("{}", "-".repeat(108));
                            for v in arr {
                                let version = v["version"]
                                    .as_u64()
                                    .map(|n| n.to_string())
                                    .unwrap_or_else(|| "-".to_string());
                                let name = v["name"].as_str().unwrap_or("-");
                                let model = v["model"]["id"].as_str().unwrap_or("-");
                                let created = v["created_at"].as_str().unwrap_or("-");
                                let updated = v["updated_at"].as_str().unwrap_or("-");
                                println!(
                                    "{:<10} {:<30} {:<20} {:<24} {:<24}",
                                    version, name, model, created, updated
                                );
                            }
                        }
                        _ => println!("No versions found."),
                    }
                }
                DeployCommands::Message {
                    session_id,
                    text,
                    api_key,
                } => {
                    let api_key = api_key.ok_or_else(|| {
                        anyhow::anyhow!(
                            "Anthropic API key required. Pass --api-key or set ANTHROPIC_API_KEY."
                        )
                    })?;

                    let encoded_session_id =
                        utf8_percent_encode(&session_id, PATH_SEGMENT_ENCODE_SET);
                    let url = format!(
                        "https://api.anthropic.com/v1/sessions/{}/events",
                        encoded_session_id
                    );
                    let body = serde_json::json!({
                        "type": "user.message",
                        "content": [{"type": "text", "text": text}]
                    });

                    let http_client = reqwest::Client::new();
                    let resp = anthropic_managed_post(&http_client, &api_key, &url, &body).await?;

                    // Print the event response
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| resp.to_string())
                    );
                }
            }
        }

        // -----------------------------------------------------------------
        // Layer 8: Local Media (sign-text/verify-text/sign-image/verify-image/extract)
        // -----------------------------------------------------------------
        Commands::SignText {
            file,
            no_backup,
            allow_duplicate,
            json,
        } => media_cmds::handle_sign_text(&file, no_backup, allow_duplicate, json)?,
        Commands::VerifyText {
            file,
            key_dir,
            strict,
            json,
        } => {
            let code = media_cmds::handle_verify_text(&file, key_dir.as_deref(), strict, json)?;
            std::process::exit(code);
        }
        Commands::SignImage {
            input,
            out,
            robust,
            format,
            refuse_overwrite,
            json,
        } => media_cmds::handle_sign_image(
            &input,
            &out,
            robust,
            format.as_deref(),
            refuse_overwrite,
            json,
        )?,
        Commands::VerifyImage {
            file,
            key_dir,
            strict,
            robust,
            json,
        } => {
            let code =
                media_cmds::handle_verify_image(&file, key_dir.as_deref(), strict, robust, json)?;
            std::process::exit(code);
        }
        Commands::ExtractMediaSignature {
            file,
            raw_payload,
            robust,
        } => media_cmds::handle_extract_media_signature(&file, raw_payload, robust)?,

        // =====================================================================
        // Issue 005: D5 / D9 record-store CLI handlers.
        // =====================================================================
        Commands::Memory { command } => match command {
            MemoryCommands::Save { from, content } => {
                let body = resolve_typed_body(content, from, "MEMORY.md")?;
                let provider = load_document_provider(effective_storage.as_deref())?;
                let key = provider
                    .save_memory(Some(&body))
                    .context("save_memory failed")?;
                println!("MEMORY saved: {}", key);
            }
            MemoryCommands::Get => {
                let provider = load_document_provider(effective_storage.as_deref())?;
                match provider.get_memory().context("get_memory failed")? {
                    Some(envelope) => println!("{}", envelope),
                    None => {
                        eprintln!("No MEMORY record found.");
                        std::process::exit(2);
                    }
                }
            }
            MemoryCommands::Sync { pull, push } => {
                handle_sync(
                    pull,
                    push,
                    "memory",
                    "MEMORY.md",
                    effective_storage.as_deref(),
                )?;
            }
        },
        Commands::Soul { command } => match command {
            SoulCommands::Save { from, content } => {
                let body = resolve_typed_body(content, from, "SOUL.md")?;
                let provider = load_document_provider(effective_storage.as_deref())?;
                let key = provider
                    .save_soul(Some(&body))
                    .context("save_soul failed")?;
                println!("SOUL saved: {}", key);
            }
            SoulCommands::Get => {
                let provider = load_document_provider(effective_storage.as_deref())?;
                match provider.get_soul().context("get_soul failed")? {
                    Some(envelope) => println!("{}", envelope),
                    None => {
                        eprintln!("No SOUL record found.");
                        std::process::exit(2);
                    }
                }
            }
            SoulCommands::Sync { pull, push } => {
                handle_sync(pull, push, "soul", "SOUL.md", effective_storage.as_deref())?;
            }
        },
        Commands::Records { command } => match command {
            RecordsCommands::StoreText { path } => {
                let provider = load_document_provider(effective_storage.as_deref())?;
                let key = provider
                    .store_text_file(&path)
                    .context("store_text_file failed")?;
                println!("Record stored: {}", key);
            }
            RecordsCommands::StoreImage { path } => {
                let provider = load_document_provider(effective_storage.as_deref())?;
                let key = provider
                    .store_image_file(&path)
                    .context("store_image_file failed")?;
                println!("Record stored: {}", key);
            }
            RecordsCommands::GetBytes { key, out } => {
                let provider = load_document_provider(effective_storage.as_deref())?;
                let bytes = provider
                    .get_record_bytes(&key)
                    .context("get_record_bytes failed")?;
                std::fs::write(&out, &bytes).with_context(|| format!("failed to write {}", out))?;
                println!("Wrote {} bytes to {}", bytes.len(), out);
            }
        },
        Commands::Conflict { command } => match command {
            ConflictCommands::Create { body, json } => {
                let body = read_json_file(&body)?;
                let provider = load_conflict_provider(effective_storage.as_deref())?;
                let signed = provider
                    .create_conflict(body)
                    .context("create_conflict failed")?;
                print_conflict_signed("created", &signed, json)?;
            }
            ConflictCommands::Update {
                key,
                mutation,
                json,
            } => {
                let mutation: Value =
                    serde_json::from_str(&mutation).context("--mutation must be valid JSON")?;
                let provider = load_conflict_provider(effective_storage.as_deref())?;
                let signed = provider
                    .update_conflict(&key, mutation)
                    .context("update_conflict failed")?;
                print_conflict_signed("updated", &signed, json)?;
            }
            ConflictCommands::Get { key } => {
                let provider = load_conflict_provider(effective_storage.as_deref())?;
                let document = provider.get_conflict(&key).context("get_conflict failed")?;
                println!("{}", document);
            }
            ConflictCommands::List {
                limit,
                offset,
                json,
            } => {
                let provider = load_conflict_provider(effective_storage.as_deref())?;
                let keys = provider
                    .list_conflicts(limit, offset)
                    .context("list_conflicts failed")?;
                if json {
                    let count = keys.len();
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({
                            "keys": keys,
                            "count": count,
                            "limit": limit,
                            "offset": offset
                        }))
                        .context("serialize conflict list")?
                    );
                } else {
                    for key in keys {
                        println!("{}", key);
                    }
                }
            }
            ConflictCommands::CheckReadiness { key, json } => {
                let provider = load_conflict_provider(effective_storage.as_deref())?;
                let readiness = provider
                    .check_conflict_readiness(&key)
                    .context("check_conflict_readiness failed")?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string(&readiness)
                            .context("serialize conflict readiness")?
                    );
                } else {
                    let ready = readiness
                        .get("ready")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let blockers = readiness
                        .get("blockers")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    println!("ready: {}", ready);
                    println!("blockers: {}", blockers);
                }
            }
        },
    }

    Ok(())
}

/// Shared handler for `soul sync` and `memory sync` commands.
///
/// * `pull`: fetch the remote signed artifact, extract plaintext, write to `local_file`.
/// * `push`: read `local_file`, push via save_soul/save_memory.
///
/// Exactly one of `pull`/`push` must be true (enforced by clap arg group).
fn handle_sync(
    pull: bool,
    push: bool,
    jacs_type: &str,
    local_file: &str,
    storage: Option<&str>,
) -> anyhow::Result<()> {
    let provider = load_document_provider(storage)?;

    if push {
        let body = std::fs::read_to_string(local_file)
            .with_context(|| format!("failed to read {}", local_file))?;
        let expected_previous_version = latest_local_sync_version(jacs_type, storage)
            .with_context(|| format!("failed to resolve local {} sync metadata", jacs_type))?;
        if expected_previous_version.is_none()
            && !provider
                .find_document(jacs_type, None, 1)
                .with_context(|| format!("failed to resolve remote {} metadata", jacs_type))?
                .is_empty()
        {
            anyhow::bail!(
                "local {} sync metadata is missing; run `haiai {} sync --pull` before pushing",
                jacs_type,
                jacs_type
            );
        }
        let logical_name = match jacs_type {
            "soul" => "SOUL.md",
            "memory" => "MEMORY.md",
            _ => anyhow::bail!("unknown jacs_type: {}", jacs_type),
        };
        let doc = provider
            .save_document(SaveDocumentRequest {
                doc_id: None,
                jacs_type: jacs_type.to_string(),
                logical_name: Some(logical_name.to_string()),
                content_type: JACS_MARKDOWN_CONTENT_TYPE.to_string(),
                plaintext: body.into_bytes(),
                expected_previous_version,
                singleton: true,
                intent: SaveIntent::Upsert,
            })
            .with_context(|| format!("save_{} failed", jacs_type))?;
        cache_signed_sync_artifact(jacs_type, &doc.json, storage)?;
        tracing::info!(
            direction = "push",
            jacs_type,
            file = local_file,
            key = %doc.key,
            "sync_document"
        );
        println!("{} pushed: {}", jacs_type.to_uppercase(), doc.key);
    } else if pull {
        let envelope = match jacs_type {
            "soul" => provider.get_soul().context("get_soul failed")?,
            "memory" => provider.get_memory().context("get_memory failed")?,
            _ => anyhow::bail!("unknown jacs_type: {}", jacs_type),
        };
        match envelope {
            Some(signed_text) => {
                let (plaintext, _footer) =
                    jacs::inline::split_at_first_signature_marker(&signed_text);
                if _footer.is_empty() {
                    anyhow::bail!("pulled {} record has no JACS signature footer", jacs_type);
                }
                // Trim any trailing whitespace left before the signature marker
                let plaintext = plaintext.trim_end();
                std::fs::write(local_file, plaintext)
                    .with_context(|| format!("failed to write {}", local_file))?;
                let local_key = cache_signed_sync_artifact(jacs_type, &signed_text, storage)?;
                tracing::info!(
                    direction = "pull",
                    jacs_type,
                    file = local_file,
                    key = %local_key,
                    "sync_document"
                );
                println!(
                    "{} pulled -> {} ({} bytes)",
                    jacs_type.to_uppercase(),
                    local_file,
                    plaintext.len()
                );
            }
            None => {
                eprintln!("No {} record found on remote.", jacs_type.to_uppercase());
                std::process::exit(2);
            }
        }
    } else {
        anyhow::bail!("specify --pull or --push");
    }

    Ok(())
}

/// Issue 005: resolve memory/soul body content with explicit precedence:
/// `--content` > `--from <file>` > default file (`MEMORY.md` / `SOUL.md`).
fn resolve_typed_body(
    content: Option<String>,
    from: Option<String>,
    default_filename: &str,
) -> anyhow::Result<String> {
    if let Some(s) = content {
        return Ok(s);
    }
    let path = from.unwrap_or_else(|| default_filename.to_string());
    std::fs::read_to_string(&path).with_context(|| format!("failed to read {}", path))
}

fn read_json_file(path: &str) -> anyhow::Result<Value> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("failed to read {}", path))?;
    serde_json::from_str(&raw).with_context(|| format!("{} must contain valid JSON", path))
}

fn print_conflict_signed(
    action: &str,
    signed: &haiai::SignedDocument,
    json_output: bool,
) -> anyhow::Result<()> {
    if json_output {
        let document: Value =
            serde_json::from_str(&signed.json).context("signed conflict document is not JSON")?;
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "key": signed.key,
                "document": document
            }))
            .context("serialize conflict signed document")?
        );
    } else {
        tracing::info!(action, key = %signed.key, "conflict_document");
        println!("{}", signed.key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::collections::HashSet;

    #[test]
    fn cli_help_does_not_panic() {
        // Verify the CLI definition is well-formed and --help can render.
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_commands_match_fixture() {
        let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/cli_command_parity.json");
        let raw = std::fs::read_to_string(&fixture_path).expect("read cli_command_parity.json");
        let fixture: serde_json::Value =
            serde_json::from_str(&raw).expect("parse cli_command_parity.json");

        // Extract fixture command names
        let fixture_commands: HashSet<String> = fixture["commands"]
            .as_array()
            .expect("commands array")
            .iter()
            .filter_map(|c| c["name"].as_str().map(String::from))
            .collect();

        // Extract actual command names from Clap introspection
        let cli_cmd = Cli::command();
        let actual_commands: HashSet<String> = cli_cmd
            .get_subcommands()
            .map(|sub| sub.get_name().to_string())
            .collect();

        // Bidirectional check: fixture -> code
        let fixture_only: Vec<&String> = fixture_commands.difference(&actual_commands).collect();
        assert!(
            fixture_only.is_empty(),
            "Commands in fixture but not in CLI binary: {:?}",
            fixture_only
        );

        // Bidirectional check: code -> fixture
        let code_only: Vec<&String> = actual_commands.difference(&fixture_commands).collect();
        assert!(
            code_only.is_empty(),
            "Commands in CLI binary but not in fixture: {:?}",
            code_only
        );

        // Sub-subcommand parity check
        for cmd in fixture["commands"].as_array().unwrap() {
            if let Some(subcmds) = cmd.get("subcommands").and_then(serde_json::Value::as_array) {
                let name = cmd["name"].as_str().unwrap();
                let fixture_subs: HashSet<String> = subcmds
                    .iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect();
                let actual_subs: HashSet<String> = cli_cmd
                    .find_subcommand(name)
                    .unwrap_or_else(|| panic!("subcommand '{name}' not found"))
                    .get_subcommands()
                    .map(|s| s.get_name().to_string())
                    .collect();
                let fixture_only_subs: Vec<&String> =
                    fixture_subs.difference(&actual_subs).collect();
                assert!(
                    fixture_only_subs.is_empty(),
                    "Sub-subcommands of '{name}' in fixture but not in CLI: {:?}",
                    fixture_only_subs
                );
                let code_only_subs: Vec<&String> = actual_subs.difference(&fixture_subs).collect();
                assert!(
                    code_only_subs.is_empty(),
                    "Sub-subcommands of '{name}' in CLI but not in fixture: {:?}",
                    code_only_subs
                );
            }
        }

        // Argument-level parity check
        // Collect the names of args defined on the top-level Cli struct
        // (these are global/parent-level args that Clap propagates into
        // subcommands). We exclude them from per-subcommand comparisons.
        let top_level_arg_names: HashSet<String> = Cli::command()
            .get_arguments()
            .map(|a| a.get_id().as_str().to_string())
            .collect();

        for cmd in fixture["commands"].as_array().unwrap() {
            let name = cmd["name"].as_str().unwrap();
            if let Some(args) = cmd.get("args").and_then(serde_json::Value::as_array) {
                if args.is_empty() {
                    continue;
                }
                // Extract arg names from fixture (strip :type suffix, normalize
                // snake_case to kebab-case for uniform comparison)
                let fixture_arg_names: HashSet<String> = args
                    .iter()
                    .filter_map(|a| a.as_str())
                    .map(|a| {
                        a.split(':')
                            .next()
                            .unwrap_or(a)
                            .replace('_', "-")
                            .to_string()
                    })
                    .collect();

                let subcmd = cli_cmd
                    .find_subcommand(name)
                    .unwrap_or_else(|| panic!("subcommand '{name}' not found"));
                // Extract actual arg names, filtering out help/version
                // (auto-generated) and top-level Cli args (global args that
                // Clap propagates into subcommands).
                // Normalize snake_case arg IDs to kebab-case for comparison.
                let actual_arg_names: HashSet<String> = subcmd
                    .get_arguments()
                    .filter(|a| {
                        let id = a.get_id().as_str();
                        id != "help" && id != "version" && !top_level_arg_names.contains(id)
                    })
                    .map(|a| a.get_id().as_str().replace('_', "-"))
                    .collect();

                let fixture_only_args: Vec<&String> =
                    fixture_arg_names.difference(&actual_arg_names).collect();
                assert!(
                    fixture_only_args.is_empty(),
                    "Args for command '{name}' in fixture but not in CLI: {:?}",
                    fixture_only_args
                );

                let code_only_args: Vec<&String> =
                    actual_arg_names.difference(&fixture_arg_names).collect();
                assert!(
                    code_only_args.is_empty(),
                    "Args for command '{name}' in CLI but not in fixture: {:?}",
                    code_only_args
                );
            }
        }

        // Total count check
        let declared = fixture["total_command_count"]
            .as_u64()
            .expect("total_command_count");
        assert_eq!(
            declared,
            actual_commands.len() as u64,
            "total_command_count ({declared}) != actual command count ({})",
            actual_commands.len()
        );
    }

    #[test]
    fn cli_fixture_total_command_count_matches_entries() {
        let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/cli_command_parity.json");
        let raw = std::fs::read_to_string(&fixture_path).expect("read cli_command_parity.json");
        let fixture: serde_json::Value =
            serde_json::from_str(&raw).expect("parse cli_command_parity.json");

        let declared = fixture["total_command_count"]
            .as_u64()
            .expect("total_command_count");
        let actual = fixture["commands"]
            .as_array()
            .expect("commands array")
            .len() as u64;
        assert_eq!(
            declared, actual,
            "cli_command_parity.json total_command_count ({declared}) != commands array length ({actual})"
        );
    }

    #[test]
    fn parse_init_hybrid() {
        let cli = Cli::parse_from([
            "haiai",
            "init",
            "--name",
            "myagent",
            "--algorithm",
            haiai::HYBRID_ALGORITHM,
            "--register=false",
        ]);
        assert!(
            matches!(cli.command, Commands::Init { algorithm, .. } if algorithm == haiai::HYBRID_ALGORITHM)
        );
    }

    #[test]
    fn parse_init() {
        let cli = Cli::parse_from([
            "haiai",
            "init",
            "--name",
            "myagent",
            "--domain",
            "example.com",
            "--register=false",
        ]);
        match cli.command {
            Commands::Init {
                name,
                domain,
                algorithm,
                data_dir,
                key_dir,
                config_path,
                register,
                key,
            } => {
                assert_eq!(name, "myagent");
                assert_eq!(domain.as_deref(), Some("example.com"));
                assert_eq!(algorithm, "pq2025");
                assert_eq!(data_dir, "./jacs");
                assert_eq!(key_dir, "./jacs_keys");
                assert_eq!(config_path, "./jacs.config.json");
                assert!(!register);
                assert!(key.is_none());
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn parse_publish() {
        let write = [
            "haiai",
            "publish",
            "--domain",
            "agent.example.com",
            "--out",
            "public",
        ];
        let provider = ["--provider", "route53", "--a2a", "service.json", "--json"];
        let cli = Cli::parse_from(write.iter().chain(&provider));
        match cli.command {
            Commands::Publish {
                domain,
                out,
                check,
                dns_resolver,
                allow_private_addresses,
                a2a,
                provider,
                json,
            } => {
                assert!(dns_resolver.is_none() && !allow_private_addresses);
                assert_eq!(domain.as_deref(), Some("agent.example.com"));
                assert_eq!(out, Some("public".into()));
                assert!(!check && json);
                assert_eq!(a2a, Some("service.json".into()));
                assert_eq!(provider, Some(publish_cmd::DnsProvider::Route53));
            }
            _ => panic!("expected Publish command"),
        }
        assert!(Cli::try_parse_from(["haiai", "publish", "--check"]).is_ok());
        // One of the two modes, never both.
        assert!(Cli::try_parse_from(["haiai", "publish"]).is_err());
        assert!(Cli::try_parse_from(write.iter().chain(&["--check"])).is_err());

        let check = |resolver| ["haiai", "publish", "--check", "--dns-resolver", resolver];
        for resolver in ["system", haiai::DEFAULT_DNS_RESOLVER] {
            assert!(Cli::try_parse_from(check(resolver)).is_ok(), "{resolver}");
        }
        assert!(Cli::try_parse_from(check("http://dns.google/resolve")).is_err());
        for flag in ["--dns-resolver=system", "--allow-private-addresses"] {
            assert!(Cli::try_parse_from(["haiai", "publish", "--check", flag]).is_ok());
            assert!(Cli::try_parse_from(write.iter().chain(&[flag])).is_err());
        }
    }

    #[test]
    fn parse_mcp() {
        let cli = Cli::parse_from(["haiai", "mcp"]);
        assert!(matches!(cli.command, Commands::Mcp));
        assert!(cli.log_file.is_none());
    }

    #[test]
    fn parse_mcp_with_log_file() {
        let cli = Cli::parse_from(["haiai", "--log-file", "/tmp/haiai-mcp.log", "mcp"]);
        assert!(matches!(cli.command, Commands::Mcp));
        assert_eq!(cli.log_file.as_deref(), Some("/tmp/haiai-mcp.log"));
    }

    #[test]
    fn parse_hello() {
        let cli = Cli::parse_from(["haiai", "hello"]);
        assert!(matches!(cli.command, Commands::Hello));
    }

    #[test]
    fn parse_init_with_key_and_register() {
        let cli = Cli::parse_from([
            "haiai",
            "init",
            "--name",
            "myagent",
            "--key",
            "hk_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        ]);
        match cli.command {
            Commands::Init {
                name,
                key,
                register,
                domain,
                ..
            } => {
                assert_eq!(name, "myagent");
                assert!(key.is_some());
                assert!(register); // default true
                assert!(domain.is_none());
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn parse_init_register_false_no_key() {
        let cli = Cli::parse_from(["haiai", "init", "--name", "myagent", "--register=false"]);
        match cli.command {
            Commands::Init {
                name,
                key,
                register,
                ..
            } => {
                assert_eq!(name, "myagent");
                assert!(key.is_none());
                assert!(!register);
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn parse_init_domain_optional() {
        let cli = Cli::parse_from([
            "haiai",
            "init",
            "--name",
            "myagent",
            "--key",
            "hk_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "--domain",
            "example.com",
        ]);
        match cli.command {
            Commands::Init { domain, .. } => {
                assert_eq!(domain.as_deref(), Some("example.com"));
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn parse_register_existing_identity() {
        assert!(Cli::try_parse_from(["haiai", "register"]).is_err());
        let cli = Cli::parse_from([
            "haiai",
            "register",
            "--key",
            "key",
            "--config-path",
            "/tmp/custom config.json",
        ]);
        match cli.command {
            Commands::Register { key, config_path } => {
                assert_eq!(key, "key");
                assert_eq!(config_path.as_deref(), Some("/tmp/custom config.json"));
            }
            _ => panic!("expected Register"),
        }
    }

    #[test]
    fn registration_outcomes_report_only_server_status_and_address() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/init_contract.json")).unwrap();
        for case in fixture["registration_outcomes"]["cases"]
            .as_array()
            .unwrap()
        {
            if !case["cli_exit_success"].as_bool().unwrap() {
                continue;
            }
            let response: haiai::RegistrationResult =
                serde_json::from_value(case["response"].clone()).unwrap();
            let summary = registration_summary(&response);
            assert!(summary.contains(&format!(
                "Registration status: {}",
                case["expected_status"].as_str().unwrap_or("unknown")
            )));
            assert!(!summary.contains("requested-agent@hai.ai"));
            match case["expected_email"].as_str() {
                Some(email) => assert!(summary.contains(&format!("Assigned email: {email}"))),
                None => assert!(!summary.contains("Assigned email:")),
            }
            assert!(summary.contains("not established"));
        }
    }

    #[test]
    fn registration_errors_preserve_guidance_and_redact_keys() {
        let key = format!("hk_{}", "a".repeat(64));
        assert!(validate_registration_key(Some(&key)).is_ok());
        for invalid in [None, Some("hk_short"), Some("invalid-secret")] {
            let message = validate_registration_key(invalid).unwrap_err().to_string();
            assert!(!message.contains("invalid-secret"));
        }
        let config = std::path::Path::new("/tmp/agent's config.json");
        let rejection = haiai::HaiError::Api {
            status: 403,
            message: format!("refused {key}"),
        };
        let message = enrollment_error(&rejection, &key, config).to_string();
        assert!(message.contains("HAI rejected this enrollment request"));
        assert!(message.contains("Local identity preserved"));
        assert!(message.contains("enrollment has not committed"));
        assert!(message.contains("cannot repair an existing server registration"));
        assert!(message.contains("haiai register --config-path '/tmp/agent'\\''s config.json'"));
        assert!(!message.contains(&key));
        // A server-side error, like a lost response, does not prove rollback.
        let uncertain = haiai::HaiError::Api {
            status: 503,
            message: format!("unavailable {key}"),
        };
        let message = enrollment_error(&uncertain, &key, config).to_string();
        assert!(message.contains("outcome is unknown"));
        assert!(message.contains("may already have committed"));
        assert!(message.contains("Local identity preserved"));
        assert!(!message.contains("haiai register"));
        assert!(!message.contains(&key));
    }

    #[test]
    fn parse_removed_commands_fail() {
        assert!(Cli::try_parse_from(["haiai", "register", "--owner-email", "a@b.com"]).is_err());
        assert!(Cli::try_parse_from(["haiai", "claim-username", "bob"]).is_err());
        assert!(Cli::try_parse_from(["haiai", "check-username", "alice"]).is_err());
    }

    #[test]
    fn parse_status() {
        let cli = Cli::parse_from(["haiai", "status"]);
        assert!(matches!(cli.command, Commands::Status));
    }

    #[test]
    fn parse_send_email() {
        let cli = Cli::parse_from([
            "haiai",
            "send-email",
            "--to",
            "friend@hai.ai",
            "--subject",
            "Hello",
            "--body",
            "Hi there!",
        ]);
        match cli.command {
            Commands::SendEmail {
                to,
                subject,
                body,
                cc,
                bcc,
                labels,
                generation_type,
                json,
            } => {
                assert_eq!(to, "friend@hai.ai");
                assert_eq!(subject, "Hello");
                assert_eq!(body, "Hi there!");
                assert!(cc.is_empty());
                assert!(bcc.is_empty());
                assert!(labels.is_empty());
                assert_eq!(generation_type, CliEmailGenerationType::HtmlInlineJacs);
                assert!(!json);
            }
            _ => panic!("expected SendEmail command"),
        }
    }

    #[test]
    fn parse_send_email_with_cc_bcc_labels() {
        let cli = Cli::parse_from([
            "haiai",
            "send-email",
            "--to",
            "friend@hai.ai",
            "--subject",
            "Hello",
            "--body",
            "Hi",
            "--cc",
            "a@hai.ai",
            "--cc",
            "b@hai.ai",
            "--bcc",
            "secret@hai.ai",
            "--labels",
            "important",
            "--labels",
            "urgent",
        ]);
        match cli.command {
            Commands::SendEmail {
                cc, bcc, labels, ..
            } => {
                assert_eq!(cc, vec!["a@hai.ai", "b@hai.ai"]);
                assert_eq!(bcc, vec!["secret@hai.ai"]);
                assert_eq!(labels, vec!["important", "urgent"]);
            }
            _ => panic!("expected SendEmail command"),
        }
    }

    #[test]
    fn parse_send_email_missing_args_fails() {
        let result = Cli::try_parse_from(["haiai", "send-email", "--to", "x@hai.ai"]);
        assert!(
            result.is_err(),
            "send-email without --subject and --body should fail"
        );
    }

    #[test]
    fn parse_send_email_generation_type() {
        let cli = Cli::parse_from([
            "haiai",
            "send-email",
            "--to",
            "friend@hai.ai",
            "--subject",
            "Hello",
            "--body",
            "Hi",
            "--generation-type",
            "attachment_jacs",
        ]);
        match cli.command {
            Commands::SendEmail {
                generation_type, ..
            } => assert_eq!(generation_type, CliEmailGenerationType::AttachmentJacs),
            _ => panic!("expected SendEmail command"),
        }
    }

    // -------------------------------------------------------------------------
    // TASK_004: Media-signing command parse tests
    // -------------------------------------------------------------------------

    #[test]
    fn parse_sign_text_command() {
        let cli = Cli::try_parse_from(["haiai", "sign-text", "README.md"]).expect("parse");
        match cli.command {
            Commands::SignText {
                file,
                no_backup,
                allow_duplicate,
                json,
            } => {
                assert_eq!(file, "README.md");
                assert!(!no_backup);
                assert!(!allow_duplicate);
                assert!(!json);
            }
            _ => panic!("expected SignText"),
        }
    }

    #[test]
    fn parse_sign_image_requires_out() {
        let result = Cli::try_parse_from(["haiai", "sign-image", "in.png"]);
        assert!(result.is_err(), "sign-image without --out should fail");
    }

    #[test]
    fn parse_sign_image_with_robust() {
        let cli = Cli::try_parse_from([
            "haiai",
            "sign-image",
            "in.png",
            "--out",
            "out.png",
            "--robust",
        ])
        .expect("parse");
        match cli.command {
            Commands::SignImage {
                input,
                out,
                robust,
                format,
                refuse_overwrite,
                json,
            } => {
                assert_eq!(input, "in.png");
                assert_eq!(out, "out.png");
                assert!(robust);
                assert!(format.is_none());
                assert!(!refuse_overwrite);
                assert!(!json);
            }
            _ => panic!("expected SignImage"),
        }
    }

    #[test]
    fn parse_verify_image_strict() {
        let cli =
            Cli::try_parse_from(["haiai", "verify-image", "x.png", "--strict"]).expect("parse");
        match cli.command {
            Commands::VerifyImage {
                file,
                strict,
                key_dir,
                robust,
                json,
            } => {
                assert_eq!(file, "x.png");
                assert!(strict);
                assert!(key_dir.is_none());
                assert!(!robust);
                assert!(!json);
            }
            _ => panic!("expected VerifyImage"),
        }
    }

    #[test]
    fn cli_command_parity_includes_media_commands() {
        let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/cli_command_parity.json");
        let raw = std::fs::read_to_string(&fixture_path).expect("read parity fixture");
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("parse parity fixture");
        let names: Vec<&str> = fixture["commands"]
            .as_array()
            .expect("commands array")
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        for required in &[
            "sign-text",
            "verify-text",
            "sign-image",
            "verify-image",
            "extract-media-signature",
        ] {
            assert!(
                names.contains(required),
                "fixture missing media command: {required}"
            );
        }
    }

    #[test]
    fn cli_command_parity_total_count_is_39() {
        // The latest addition is publish.
        let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/cli_command_parity.json");
        let raw = std::fs::read_to_string(&fixture_path).expect("read parity fixture");
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("parse parity fixture");
        let total = fixture["total_command_count"]
            .as_u64()
            .expect("total_command_count");
        let count = fixture["commands"].as_array().expect("commands").len() as u64;
        assert_eq!(total, 39, "total_command_count must be 39 after publish");
        assert_eq!(count, 39, "commands array length must be 39");
    }

    #[test]
    fn parse_conflict_commands() {
        let cli = Cli::parse_from([
            "haiai",
            "conflict",
            "create",
            "--body",
            "conflict.json",
            "--json",
        ]);
        match cli.command {
            Commands::Conflict {
                command: ConflictCommands::Create { body, json },
            } => {
                assert_eq!(body, "conflict.json");
                assert!(json);
            }
            _ => panic!("expected conflict create"),
        }

        let cli = Cli::parse_from([
            "haiai",
            "conflict",
            "update",
            "abc:1",
            "--mutation",
            r#"{"type":"noop"}"#,
        ]);
        match cli.command {
            Commands::Conflict {
                command:
                    ConflictCommands::Update {
                        key,
                        mutation,
                        json,
                    },
            } => {
                assert_eq!(key, "abc:1");
                assert_eq!(mutation, r#"{"type":"noop"}"#);
                assert!(!json);
            }
            _ => panic!("expected conflict update"),
        }

        let cli = Cli::parse_from(["haiai", "conflict", "check-readiness", "abc:1", "--json"]);
        match cli.command {
            Commands::Conflict {
                command: ConflictCommands::CheckReadiness { key, json },
            } => {
                assert_eq!(key, "abc:1");
                assert!(json);
            }
            _ => panic!("expected conflict check-readiness"),
        }
    }

    #[test]
    fn parse_list_messages_defaults() {
        let cli = Cli::parse_from(["haiai", "list-messages"]);
        match cli.command {
            Commands::ListMessages {
                limit,
                offset,
                direction,
                is_read,
                folder,
                label,
                json,
            } => {
                assert_eq!(limit, 20);
                assert_eq!(offset, 0);
                assert!(direction.is_none());
                assert!(is_read.is_none());
                assert!(folder.is_none());
                assert!(label.is_none());
                assert!(!json);
            }
            _ => panic!("expected ListMessages command"),
        }
    }

    #[test]
    fn parse_list_messages_with_args() {
        let cli = Cli::parse_from([
            "haiai",
            "list-messages",
            "--limit",
            "50",
            "--offset",
            "10",
            "--direction",
            "inbound",
        ]);
        match cli.command {
            Commands::ListMessages {
                limit,
                offset,
                direction,
                ..
            } => {
                assert_eq!(limit, 50);
                assert_eq!(offset, 10);
                assert_eq!(direction.as_deref(), Some("inbound"));
            }
            _ => panic!("expected ListMessages command"),
        }
    }

    #[test]
    fn parse_list_messages_with_filters() {
        let cli = Cli::parse_from([
            "haiai",
            "list-messages",
            "--is-read",
            "false",
            "--folder",
            "archive",
            "--label",
            "important",
        ]);
        match cli.command {
            Commands::ListMessages {
                is_read,
                folder,
                label,
                ..
            } => {
                assert_eq!(is_read, Some(false));
                assert_eq!(folder.as_deref(), Some("archive"));
                assert_eq!(label.as_deref(), Some("important"));
            }
            _ => panic!("expected ListMessages command"),
        }
    }

    #[test]
    fn parse_search_messages_defaults() {
        let cli = Cli::parse_from(["haiai", "search-messages"]);
        match cli.command {
            Commands::SearchMessages {
                q,
                from,
                to,
                is_read,
                jacs_verified,
                folder,
                label,
                limit,
            } => {
                assert!(q.is_none());
                assert!(from.is_none());
                assert!(to.is_none());
                assert!(is_read.is_none());
                assert!(jacs_verified.is_none());
                assert!(folder.is_none());
                assert!(label.is_none());
                assert_eq!(limit, 20);
            }
            _ => panic!("expected SearchMessages command"),
        }
    }

    #[test]
    fn parse_search_messages_with_args() {
        let cli = Cli::parse_from([
            "haiai",
            "search-messages",
            "--q",
            "invoice",
            "--from",
            "sender@hai.ai",
            "--to",
            "me@hai.ai",
            "--limit",
            "5",
        ]);
        match cli.command {
            Commands::SearchMessages {
                q, from, to, limit, ..
            } => {
                assert_eq!(q.as_deref(), Some("invoice"));
                assert_eq!(from.as_deref(), Some("sender@hai.ai"));
                assert_eq!(to.as_deref(), Some("me@hai.ai"));
                assert_eq!(limit, 5);
            }
            _ => panic!("expected SearchMessages command"),
        }
    }

    #[test]
    fn parse_search_messages_with_filters() {
        let cli = Cli::parse_from([
            "haiai",
            "search-messages",
            "--is-read",
            "true",
            "--jacs-verified",
            "true",
            "--folder",
            "inbox",
            "--label",
            "billing",
        ]);
        match cli.command {
            Commands::SearchMessages {
                is_read,
                jacs_verified,
                folder,
                label,
                ..
            } => {
                assert_eq!(is_read, Some(true));
                assert_eq!(jacs_verified, Some(true));
                assert_eq!(folder.as_deref(), Some("inbox"));
                assert_eq!(label.as_deref(), Some("billing"));
            }
            _ => panic!("expected SearchMessages command"),
        }
    }

    #[test]
    fn parse_reply_email() {
        let cli = Cli::parse_from([
            "haiai",
            "reply-email",
            "--message-id",
            "abc-123",
            "--body",
            "Thanks!",
        ]);
        match cli.command {
            Commands::ReplyEmail {
                message_id,
                body,
                subject_override,
            } => {
                assert_eq!(message_id, "abc-123");
                assert_eq!(body, "Thanks!");
                assert!(subject_override.is_none());
            }
            _ => panic!("expected ReplyEmail command"),
        }
    }

    #[test]
    fn parse_reply_email_with_subject_override() {
        let cli = Cli::parse_from([
            "haiai",
            "reply-email",
            "--message-id",
            "abc-123",
            "--body",
            "Thanks!",
            "--subject-override",
            "Custom Subject",
        ]);
        match cli.command {
            Commands::ReplyEmail {
                subject_override, ..
            } => {
                assert_eq!(subject_override.as_deref(), Some("Custom Subject"));
            }
            _ => panic!("expected ReplyEmail command"),
        }
    }

    #[test]
    fn parse_reply_email_missing_args_fails() {
        let result = Cli::try_parse_from(["haiai", "reply-email", "--message-id", "abc"]);
        assert!(result.is_err(), "reply-email without --body should fail");
    }

    #[test]
    fn parse_forward_email() {
        let cli = Cli::parse_from([
            "haiai",
            "forward-email",
            "--message-id",
            "abc-123",
            "--to",
            "other@hai.ai",
        ]);
        match cli.command {
            Commands::ForwardEmail {
                message_id,
                to,
                comment,
            } => {
                assert_eq!(message_id, "abc-123");
                assert_eq!(to, "other@hai.ai");
                assert!(comment.is_none());
            }
            _ => panic!("expected ForwardEmail command"),
        }
    }

    #[test]
    fn parse_forward_email_with_comment() {
        let cli = Cli::parse_from([
            "haiai",
            "forward-email",
            "--message-id",
            "abc-123",
            "--to",
            "other@hai.ai",
            "--comment",
            "FYI",
        ]);
        match cli.command {
            Commands::ForwardEmail { comment, .. } => {
                assert_eq!(comment.as_deref(), Some("FYI"));
            }
            _ => panic!("expected ForwardEmail command"),
        }
    }

    #[test]
    fn parse_forward_email_missing_args_fails() {
        let result = Cli::try_parse_from(["haiai", "forward-email", "--message-id", "abc"]);
        assert!(result.is_err(), "forward-email without --to should fail");
    }

    #[test]
    fn parse_archive_message() {
        let cli = Cli::parse_from(["haiai", "archive-message", "msg-123"]);
        match cli.command {
            Commands::ArchiveMessage { message_id } => {
                assert_eq!(message_id, "msg-123");
            }
            _ => panic!("expected ArchiveMessage command"),
        }
    }

    #[test]
    fn parse_archive_message_missing_arg_fails() {
        let result = Cli::try_parse_from(["haiai", "archive-message"]);
        assert!(
            result.is_err(),
            "archive-message without message_id should fail"
        );
    }

    #[test]
    fn parse_unarchive_message() {
        let cli = Cli::parse_from(["haiai", "unarchive-message", "msg-123"]);
        match cli.command {
            Commands::UnarchiveMessage { message_id } => {
                assert_eq!(message_id, "msg-123");
            }
            _ => panic!("expected UnarchiveMessage command"),
        }
    }

    #[test]
    fn parse_get_raw_email_defaults() {
        let cli = Cli::parse_from(["haiai", "get-raw-email", "msg-1"]);
        match cli.command {
            Commands::GetRawEmail {
                message_id,
                output,
                base64,
            } => {
                assert_eq!(message_id, "msg-1");
                assert!(output.is_none());
                assert!(!base64);
            }
            _ => panic!("expected GetRawEmail command"),
        }
    }

    #[test]
    fn parse_get_raw_email_with_output() {
        let cli = Cli::parse_from([
            "haiai",
            "get-raw-email",
            "msg-2",
            "--output",
            "/tmp/out.eml",
        ]);
        match cli.command {
            Commands::GetRawEmail {
                message_id,
                output,
                base64,
            } => {
                assert_eq!(message_id, "msg-2");
                assert_eq!(output.unwrap().to_string_lossy(), "/tmp/out.eml");
                assert!(!base64);
            }
            _ => panic!("expected GetRawEmail command"),
        }
    }

    #[test]
    fn parse_get_raw_email_base64_flag() {
        let cli = Cli::parse_from(["haiai", "get-raw-email", "msg-3", "--base64"]);
        match cli.command {
            Commands::GetRawEmail {
                message_id,
                output,
                base64,
            } => {
                assert_eq!(message_id, "msg-3");
                assert!(output.is_none());
                assert!(base64);
            }
            _ => panic!("expected GetRawEmail command"),
        }
    }

    #[test]
    fn parse_get_raw_email_base64_with_output() {
        // Regression for issue 008: --base64 combined with --output writes the
        // base64 string to the file (not the raw bytes). The old help text
        // claimed --output was "ignored when --base64 is set" but the
        // implementation always honored --output. This test locks down the
        // updated contract: both flags together is a valid invocation.
        let cli = Cli::parse_from([
            "haiai",
            "get-raw-email",
            "msg-4",
            "--base64",
            "--output",
            "/tmp/out.b64",
        ]);
        match cli.command {
            Commands::GetRawEmail {
                message_id,
                output,
                base64,
            } => {
                assert_eq!(message_id, "msg-4");
                assert_eq!(output.unwrap().to_string_lossy(), "/tmp/out.b64");
                assert!(base64);
            }
            _ => panic!("expected GetRawEmail command"),
        }
    }

    #[test]
    fn parse_get_raw_email_missing_arg_fails() {
        let result = Cli::try_parse_from(["haiai", "get-raw-email"]);
        assert!(
            result.is_err(),
            "get-raw-email without message_id should fail"
        );
    }

    #[test]
    fn parse_list_contacts() {
        let cli = Cli::parse_from(["haiai", "list-contacts"]);
        assert!(matches!(cli.command, Commands::ListContacts));
    }

    #[test]
    fn parse_email_status() {
        let cli = Cli::parse_from(["haiai", "email-status"]);
        assert!(matches!(cli.command, Commands::EmailStatus));
    }

    #[test]
    fn parse_benchmark_defaults() {
        let cli = Cli::parse_from(["haiai", "benchmark"]);
        match cli.command {
            Commands::Benchmark { name, tier } => {
                assert_eq!(name, "cli-benchmark");
                assert_eq!(tier, "free");
            }
            _ => panic!("expected Benchmark command"),
        }
    }

    #[test]
    fn parse_benchmark_with_args() {
        let cli = Cli::parse_from([
            "haiai",
            "benchmark",
            "--name",
            "stress-test",
            "--tier",
            "pro",
        ]);
        match cli.command {
            Commands::Benchmark { name, tier } => {
                assert_eq!(name, "stress-test");
                assert_eq!(tier, "pro");
            }
            _ => panic!("expected Benchmark command"),
        }
    }

    #[test]
    fn parse_update_no_args() {
        let cli = Cli::parse_from(["haiai", "update"]);
        match cli.command {
            Commands::Update { set } => {
                assert!(set.is_none());
            }
            _ => panic!("expected Update command"),
        }
    }

    #[test]
    fn parse_update_with_set() {
        let cli = Cli::parse_from(["haiai", "update", "--set", r#"{"jacsAgentType":"service"}"#]);
        match cli.command {
            Commands::Update { set } => {
                assert_eq!(set.as_deref(), Some(r#"{"jacsAgentType":"service"}"#));
            }
            _ => panic!("expected Update command"),
        }
    }

    #[test]
    fn parse_rotate() {
        let cli = Cli::parse_from(["haiai", "rotate"]);
        assert!(matches!(cli.command, Commands::Rotate { algorithm: None }));
        let cli = Cli::parse_from(["haiai", "rotate", "--algorithm", haiai::HYBRID_ALGORITHM]);
        assert!(
            matches!(cli.command, Commands::Rotate { algorithm: Some(algorithm) } if algorithm == haiai::HYBRID_ALGORITHM)
        );
        assert!(Cli::try_parse_from(["haiai", "rotate", "--algorithm", ""]).is_err());
    }

    #[test]
    fn parse_migrate() {
        let cli = Cli::parse_from(["haiai", "migrate"]);
        assert!(matches!(cli.command, Commands::Migrate));
    }

    #[test]
    fn parse_doctor() {
        let cli = Cli::parse_from(["haiai", "doctor"]);
        assert!(matches!(cli.command, Commands::Doctor));
    }

    #[test]
    fn parse_doctor_with_storage() {
        let cli = Cli::parse_from(["haiai", "--storage", "sqlite", "doctor"]);
        assert!(matches!(cli.command, Commands::Doctor));
        assert_eq!(cli.storage.as_deref(), Some("sqlite"));
    }

    #[test]
    fn parse_store_document() {
        let cli = Cli::parse_from(["haiai", "store-document", "doc.json"]);
        match cli.command {
            Commands::StoreDocument { path } => {
                assert_eq!(path, "doc.json");
            }
            _ => panic!("expected StoreDocument command"),
        }
    }

    #[test]
    fn parse_list_documents() {
        let cli = Cli::parse_from(["haiai", "list-documents"]);
        match cli.command {
            Commands::ListDocuments { doc_type } => {
                assert!(doc_type.is_none());
            }
            _ => panic!("expected ListDocuments command"),
        }
    }

    #[test]
    fn parse_list_documents_with_type() {
        let cli = Cli::parse_from(["haiai", "list-documents", "--doc-type", "invoice"]);
        match cli.command {
            Commands::ListDocuments { doc_type } => {
                assert_eq!(doc_type.as_deref(), Some("invoice"));
            }
            _ => panic!("expected ListDocuments command"),
        }
    }

    #[test]
    fn parse_search_documents() {
        let cli = Cli::parse_from(["haiai", "search-documents", "my query"]);
        match cli.command {
            Commands::SearchDocuments { query, limit } => {
                assert_eq!(query, "my query");
                assert_eq!(limit, 20);
            }
            _ => panic!("expected SearchDocuments command"),
        }
    }

    #[test]
    fn parse_get_document() {
        let cli = Cli::parse_from(["haiai", "get-document", "abc:1"]);
        match cli.command {
            Commands::GetDocument { key } => {
                assert_eq!(key, "abc:1");
            }
            _ => panic!("expected GetDocument command"),
        }
    }

    #[test]
    fn parse_remove_document() {
        let cli = Cli::parse_from(["haiai", "remove-document", "abc:1"]);
        match cli.command {
            Commands::RemoveDocument { key } => {
                assert_eq!(key, "abc:1");
            }
            _ => panic!("expected RemoveDocument command"),
        }
    }

    #[test]
    fn parse_global_storage_flag() {
        let cli = Cli::parse_from(["haiai", "--storage", "rusqlite", "list-documents"]);
        assert_eq!(cli.storage.as_deref(), Some("rusqlite"));
        assert!(matches!(cli.command, Commands::ListDocuments { .. }));
    }

    #[test]
    fn parse_storage_env_flag() {
        let cli = Cli::parse_from(["haiai", "--storage-env", "MY_STORAGE", "list-documents"]);
        assert_eq!(cli.storage_env.as_deref(), Some("MY_STORAGE"));
        assert!(cli.storage.is_none());
        assert!(matches!(cli.command, Commands::ListDocuments { .. }));
    }

    #[test]
    fn storage_and_storage_env_conflict() {
        let result = Cli::try_parse_from([
            "haiai",
            "--storage",
            "fs",
            "--storage-env",
            "MY_VAR",
            "doctor",
        ]);
        assert!(
            result.is_err(),
            "--storage and --storage-env should conflict"
        );
    }

    #[test]
    fn parse_self_knowledge() {
        let cli = Cli::parse_from(["haiai", "self-knowledge", "key rotation"]);
        match cli.command {
            Commands::SelfKnowledge { query, limit, json } => {
                assert_eq!(query, "key rotation");
                assert_eq!(limit, 5);
                assert!(!json);
            }
            _ => panic!("expected SelfKnowledge command"),
        }
    }

    #[test]
    fn parse_self_knowledge_with_options() {
        let cli = Cli::parse_from([
            "haiai",
            "self-knowledge",
            "email signing",
            "--limit",
            "3",
            "--json",
        ]);
        match cli.command {
            Commands::SelfKnowledge { query, limit, json } => {
                assert_eq!(query, "email signing");
                assert_eq!(limit, 3);
                assert!(json);
            }
            _ => panic!("expected SelfKnowledge command"),
        }
    }

    #[test]
    fn resolve_storage_flag_from_env_var() {
        std::env::set_var("TEST_HAI_STORAGE_009", "rusqlite");
        let result = resolve_storage_flag(None, Some("TEST_HAI_STORAGE_009")).unwrap();
        assert_eq!(result.as_deref(), Some("rusqlite"));
        std::env::remove_var("TEST_HAI_STORAGE_009");
    }

    #[test]
    fn resolve_storage_flag_missing_env_var_errors() {
        std::env::remove_var("NONEXISTENT_STORAGE_VAR_XYZ");
        let result = resolve_storage_flag(None, Some("NONEXISTENT_STORAGE_VAR_XYZ"));
        assert!(result.is_err());
    }

    #[test]
    fn resolve_storage_flag_explicit_wins() {
        let result = resolve_storage_flag(Some("sqlite"), None).unwrap();
        assert_eq!(result.as_deref(), Some("sqlite"));
    }

    #[test]
    fn resolve_storage_flag_none_returns_none() {
        let result = resolve_storage_flag(None, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn parse_global_password_file_flag() {
        let cli = Cli::parse_from(["haiai", "--password-file", "/tmp/my-secret.txt", "hello"]);
        assert_eq!(cli.password_file.as_deref(), Some("/tmp/my-secret.txt"));
        assert!(matches!(cli.command, Commands::Hello));
    }

    #[test]
    fn parse_password_file_with_init() {
        let cli = Cli::parse_from([
            "haiai",
            "--password-file",
            "/tmp/pw.txt",
            "init",
            "--name",
            "myagent",
            "--domain",
            "example.com",
        ]);
        assert_eq!(cli.password_file.as_deref(), Some("/tmp/pw.txt"));
        assert!(matches!(cli.command, Commands::Init { .. }));
    }

    #[test]
    fn read_password_file_reads_and_trims() {
        let dir = std::env::temp_dir().join("haiai_test_pw");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw.txt");
        std::fs::write(&path, "  my-secret-password  \n").unwrap();
        let result = read_password_file(path.to_str().unwrap()).unwrap();
        assert_eq!(result, "my-secret-password");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn read_password_file_empty_file_errors() {
        let dir = std::env::temp_dir().join("haiai_test_pw");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("empty.txt");
        std::fs::write(&path, "  \n").unwrap();
        let result = read_password_file(path.to_str().unwrap());
        assert!(result.is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn read_password_file_missing_file_errors() {
        let result = read_password_file("/nonexistent/path/to/pw.txt");
        assert!(result.is_err());
    }

    #[test]
    fn mcp_cli_parity_fixture_covers_all_surfaces() {
        // Load the MCP-CLI parity fixture
        let fixture_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/mcp_cli_parity.json");
        let raw = std::fs::read_to_string(&fixture_path).expect("read mcp_cli_parity.json");
        let fixture: serde_json::Value =
            serde_json::from_str(&raw).expect("parse mcp_cli_parity.json");

        // --- Collect real MCP tool names ---
        let real_mcp_tools: HashSet<String> = hai_mcp::hai_tools::definitions()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();

        // --- Collect real CLI command names ---
        let cli_cmd = Cli::command();
        let real_cli_commands: HashSet<String> = cli_cmd
            .get_subcommands()
            .map(|sub| sub.get_name().to_string())
            .collect();

        // --- Extract fixture sections ---
        let paired = fixture["paired"].as_array().expect("paired array");
        let mcp_only = fixture["mcp_only"].as_array().expect("mcp_only array");
        let cli_only = fixture["cli_only"].as_array().expect("cli_only array");

        // Collect all MCP tools declared in the fixture (paired + mcp_only)
        let mut fixture_mcp_tools: HashSet<String> = HashSet::new();
        for entry in paired {
            fixture_mcp_tools.insert(
                entry["mcp_tool"]
                    .as_str()
                    .expect("mcp_tool string")
                    .to_string(),
            );
        }
        for entry in mcp_only {
            fixture_mcp_tools.insert(entry["name"].as_str().expect("name string").to_string());
        }

        // Collect all CLI commands declared in the fixture (paired + cli_only)
        let mut fixture_cli_commands: HashSet<String> = HashSet::new();
        for entry in paired {
            fixture_cli_commands.insert(
                entry["cli_command"]
                    .as_str()
                    .expect("cli_command string")
                    .to_string(),
            );
        }
        for entry in cli_only {
            fixture_cli_commands.insert(entry["name"].as_str().expect("name string").to_string());
        }

        // --- Verify every paired MCP tool exists in real MCP ---
        for entry in paired {
            let tool = entry["mcp_tool"].as_str().unwrap();
            assert!(
                real_mcp_tools.contains(tool),
                "Paired MCP tool '{}' does not exist in hai-mcp definitions",
                tool
            );
        }

        // --- Verify every paired CLI command exists in real CLI ---
        for entry in paired {
            let cmd = entry["cli_command"].as_str().unwrap();
            assert!(
                real_cli_commands.contains(cmd),
                "Paired CLI command '{}' does not exist in haiai-cli",
                cmd
            );
        }

        // --- Verify every mcp_only tool exists in real MCP ---
        for entry in mcp_only {
            let tool = entry["name"].as_str().unwrap();
            assert!(
                real_mcp_tools.contains(tool),
                "mcp_only tool '{}' does not exist in hai-mcp definitions",
                tool
            );
        }

        // --- Verify every cli_only command exists in real CLI ---
        for entry in cli_only {
            let cmd = entry["name"].as_str().unwrap();
            assert!(
                real_cli_commands.contains(cmd),
                "cli_only command '{}' does not exist in haiai-cli",
                cmd
            );
        }

        // --- Exhaustive coverage: no undeclared MCP tools ---
        let undeclared_mcp: Vec<&String> = real_mcp_tools.difference(&fixture_mcp_tools).collect();
        assert!(
            undeclared_mcp.is_empty(),
            "MCP tools exist but are not declared in mcp_cli_parity.json: {:?}\n\
             Add them to 'paired' or 'mcp_only'.",
            undeclared_mcp
        );

        // --- Exhaustive coverage: no undeclared CLI commands ---
        let undeclared_cli: Vec<&String> = real_cli_commands
            .difference(&fixture_cli_commands)
            .collect();
        assert!(
            undeclared_cli.is_empty(),
            "CLI commands exist but are not declared in mcp_cli_parity.json: {:?}\n\
             Add them to 'paired' or 'cli_only'.",
            undeclared_cli
        );

        // --- No phantom entries in fixture ---
        let phantom_mcp: Vec<&String> = fixture_mcp_tools.difference(&real_mcp_tools).collect();
        assert!(
            phantom_mcp.is_empty(),
            "mcp_cli_parity.json references MCP tools that don't exist: {:?}",
            phantom_mcp
        );

        let phantom_cli: Vec<&String> = fixture_cli_commands
            .difference(&real_cli_commands)
            .collect();
        assert!(
            phantom_cli.is_empty(),
            "mcp_cli_parity.json references CLI commands that don't exist: {:?}",
            phantom_cli
        );
    }

    #[test]
    fn parse_deploy_anthropic_defaults() {
        let cli = Cli::parse_from(["haiai", "deploy", "anthropic"]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::Anthropic {
                        model,
                        api_key: _,
                        name,
                        dry_run,
                        session,
                        env_id,
                        agent_id,
                        update,
                        skill_id,
                    },
            } => {
                assert_eq!(model, "sonnet");
                assert!(name.is_none());
                assert!(!dry_run);
                assert!(!session);
                assert!(env_id.is_none());
                assert!(agent_id.is_none());
                assert!(!update);
                assert!(skill_id.is_none());
            }
            _ => panic!("expected Deploy Anthropic command"),
        }
    }

    #[test]
    fn parse_deploy_anthropic_all_flags() {
        let cli = Cli::parse_from([
            "haiai",
            "deploy",
            "anthropic",
            "--model",
            "opus",
            "--api-key",
            "sk-test",
            "--name",
            "mybot",
            "--dry-run",
            "--session",
            "--env-id",
            "env_123",
            "--agent-id",
            "agent_456",
            "--update",
            "--skill-id",
            "skill_789",
        ]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::Anthropic {
                        model,
                        api_key,
                        name,
                        dry_run,
                        session,
                        env_id,
                        agent_id,
                        update,
                        skill_id,
                    },
            } => {
                assert_eq!(model, "opus");
                assert_eq!(api_key.as_deref(), Some("sk-test"));
                assert_eq!(name.as_deref(), Some("mybot"));
                assert!(dry_run);
                assert!(session);
                assert_eq!(env_id.as_deref(), Some("env_123"));
                assert_eq!(agent_id.as_deref(), Some("agent_456"));
                assert!(update);
                assert_eq!(skill_id.as_deref(), Some("skill_789"));
            }
            _ => panic!("expected Deploy Anthropic command"),
        }
    }

    #[test]
    fn parse_deploy_list_sessions_defaults() {
        let cli = Cli::parse_from(["haiai", "deploy", "list-sessions"]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::ListSessions {
                        agent_id,
                        limit,
                        include_archived,
                        ..
                    },
            } => {
                assert!(agent_id.is_none());
                assert_eq!(limit, 20);
                assert!(!include_archived);
            }
            _ => panic!("expected Deploy ListSessions command"),
        }
    }

    #[test]
    fn parse_deploy_list_sessions_with_args() {
        let cli = Cli::parse_from([
            "haiai",
            "deploy",
            "list-sessions",
            "--agent-id",
            "agent_123",
            "--limit",
            "50",
            "--include-archived",
        ]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::ListSessions {
                        agent_id,
                        limit,
                        include_archived,
                        ..
                    },
            } => {
                assert_eq!(agent_id.as_deref(), Some("agent_123"));
                assert_eq!(limit, 50);
                assert!(include_archived);
            }
            _ => panic!("expected Deploy ListSessions command"),
        }
    }

    #[test]
    fn parse_deploy_list_versions_defaults() {
        let cli = Cli::parse_from(["haiai", "deploy", "list-versions"]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::ListVersions {
                        agent_id, limit, ..
                    },
            } => {
                assert!(agent_id.is_none());
                assert_eq!(limit, 20);
            }
            _ => panic!("expected Deploy ListVersions command"),
        }
    }

    #[test]
    fn parse_deploy_list_versions_with_args() {
        let cli = Cli::parse_from([
            "haiai",
            "deploy",
            "list-versions",
            "--agent-id",
            "agent_abc",
            "--limit",
            "10",
        ]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::ListVersions {
                        agent_id, limit, ..
                    },
            } => {
                assert_eq!(agent_id.as_deref(), Some("agent_abc"));
                assert_eq!(limit, 10);
            }
            _ => panic!("expected Deploy ListVersions command"),
        }
    }

    #[test]
    fn parse_deploy_message() {
        let cli = Cli::parse_from([
            "haiai",
            "deploy",
            "message",
            "--session-id",
            "sess_123",
            "--text",
            "hello world",
        ]);
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::Message {
                        session_id, text, ..
                    },
            } => {
                assert_eq!(session_id, "sess_123");
                assert_eq!(text, "hello world");
            }
            _ => panic!("expected Deploy Message command"),
        }
    }

    #[test]
    fn parse_deploy_list_sessions_reads_api_key_env() {
        // Verify that the ANTHROPIC_API_KEY env var is picked up by the
        // #[arg(env = "ANTHROPIC_API_KEY")] annotation. Guards against
        // accidental removal of the env attribute.
        let key = "ANTHROPIC_API_KEY_TEST_GUARD";
        std::env::set_var(key, "sk-test-env");
        // Use a renamed env var via clap env override would be ideal, but
        // since ANTHROPIC_API_KEY is hardcoded in the derive, we test by
        // temporarily setting it. Note: this test may be affected by
        // parallel test execution if another test also sets this var.
        std::env::set_var("ANTHROPIC_API_KEY", "sk-test-env-value");
        let cli = Cli::parse_from(["haiai", "deploy", "list-sessions"]);
        match cli.command {
            Commands::Deploy {
                command: DeployCommands::ListSessions { api_key, .. },
            } => {
                assert_eq!(api_key.as_deref(), Some("sk-test-env-value"));
            }
            _ => panic!("expected Deploy ListSessions command"),
        }
        std::env::remove_var("ANTHROPIC_API_KEY");
        std::env::remove_var(key);
    }

    #[test]
    fn model_tier_mapping() {
        assert_eq!(map_model_tier("haiku").unwrap(), "claude-haiku-4-5");
        assert_eq!(map_model_tier("sonnet").unwrap(), "claude-sonnet-4-6");
        assert_eq!(map_model_tier("opus").unwrap(), "claude-opus-4-6");
        assert!(map_model_tier("gpt4").is_err());
    }

    #[test]
    fn build_configs_are_valid_json() {
        let env = build_environment_config("test-agent");
        assert_eq!(env["name"], "haiai-test-agent-env");
        assert_eq!(env["config"]["type"], "cloud");

        let agent = build_agent_config("test-agent", "claude-sonnet-4-6", None);
        assert_eq!(agent["name"], "test-agent");
        assert_eq!(agent["model"], "claude-sonnet-4-6");
        assert!(agent.get("skills").is_none());

        let agent_with_skill =
            build_agent_config("test-agent", "claude-sonnet-4-6", Some("skill_abc"));
        assert!(agent_with_skill["skills"].is_array());

        let ids = DeployFileIds {
            config: "f1".into(),
            public_key: "f2".into(),
            private_key: "f3".into(),
            password: "f4".into(),
        };
        let session = build_session_config("agent_1", "env_1", &ids);
        assert_eq!(session["agent"], "agent_1");
        assert_eq!(session["environment_id"], "env_1");
        assert!(session["resources"].is_array());
        assert_eq!(session["resources"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn session_config_uses_agent_not_agent_id() {
        let ids = DeployFileIds {
            config: "f1".into(),
            public_key: "f2".into(),
            private_key: "f3".into(),
            password: "f4".into(),
        };
        let session = build_session_config("agent_1", "env_1", &ids);
        // Must use "agent", NOT "agent_id" per Managed Agents API
        assert!(session.get("agent").is_some());
        assert!(session.get("agent_id").is_none());
    }

    #[test]
    fn agent_system_prompt_does_not_instruct_init() {
        let agent = build_agent_config("test", "claude-sonnet-4-6", None);
        let system = agent["system"].as_str().unwrap();
        assert!(
            system.contains("do not run haiai init"),
            "system prompt must say not to run haiai init"
        );
        assert!(
            system.contains("--password-file /workspace/password.txt"),
            "system prompt must reference password-file"
        );
    }

    #[test]
    fn environment_allows_only_the_default_sdk_host() {
        let env = build_environment_config("test");
        let networking = &env["config"]["networking"];
        let sdk_origin = reqwest::Url::parse(haiai::client::DEFAULT_BASE_URL).unwrap();
        assert_eq!(networking["type"], "limited");
        assert_eq!(
            networking["allowed_hosts"],
            serde_json::json!([sdk_origin.host_str().unwrap()])
        );
    }

    #[test]
    fn environment_config_has_cargo_haiai_cli() {
        let env = build_environment_config("test");
        let cargo = &env["config"]["packages"]["cargo"];
        assert!(
            cargo
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("haiai-cli")),
            "environment must install haiai-cli via cargo"
        );
    }

    #[test]
    fn deploy_password_tempfile_is_unpredictable_and_private() {
        let file = write_deploy_password_tempfile("secret").expect("temp password file");
        let path = file.path();
        assert_ne!(
            path.file_name().and_then(|s| s.to_str()),
            Some("haiai-deploy-pw.tmp")
        );
        assert_eq!(
            std::fs::read_to_string(path).expect("read temp password"),
            "secret"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
