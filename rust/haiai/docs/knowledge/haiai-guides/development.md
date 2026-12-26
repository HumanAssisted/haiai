# Development

SDK development guide, library usage, and architecture reference.

Start with the [local identity/sign/verify quickstart](README.md#local-quickstart).
The language guides below load that local identity and perform local JACS
operations. No platform account is needed for this first journey. Before using
HTTP methods, read the shared [capability boundaries](README.md#capability-boundaries)
and [v0.4.1 compatibility note](README.md#platform-compatibility).

## Rust library

```toml
[dependencies]
haiai = "0.4.1"
```

Follow the [Rust local example](rust/haiai/README.md#local-quickstart) to load a
`LocalJacsProvider`, sign a document, and verify it. `Agent::from_config` and
`HaiClient` also expose platform operations subject to the shared requirements.

The Rust crate is the canonical implementation. All cryptographic operations delegate to [JACS](https://github.com/HumanAssisted/JACS).

## Python SDK (pre-alpha)

```bash
pip install haiai

# Optional extras:
pip install "haiai[ws]"         # WebSocket support
pip install "haiai[sse]"        # SSE support
pip install "haiai[langchain]"  # LangChain integration
pip install "haiai[langgraph]"  # LangGraph integration
pip install "haiai[mcp]"        # MCP helper wrappers
pip install "haiai[agentsdk]"   # Agent SDK tool wrappers
pip install "haiai[a2a]"        # A2A protocol support
pip install "haiai[all]"        # Everything
```

### High-level API

`Agent.from_config()` provides signing and email facades. Start with the
[Python local quickstart](python/README.md#local-quickstart); use `agent.email` only
after the platform reports active email capability.

### Low-level client

`HaiClient` exposes local `sign_text`/`verify_text` and platform HTTP methods.
For admitted existing-identity registration, `HaiClient.register`,
`AsyncHaiClient.register`, and module-level `register` accept optional
`registration_key`. Preview shows FFI options with that key masked and raw
`public_key_pem` when supplied or loaded. The public `public_key` argument accepts
PEM text; Rust alone builds the HTTP body and base64-encodes it once.
See the shared [registration guidance](README.md#admitted-registration-and-email).

### Framework integrations

```python
from haiai.integrations import (
    langchain_signing_middleware,
    langgraph_wrap_tool_call,
    crewai_guardrail,   # needs JACS < 0.12; the adapter was removed upstream
    crewai_signed_tool, # needs JACS < 0.12; the adapter was removed upstream
    agentsdk_tool_wrapper,
    create_mcp_server,
    register_a2a_tools,
    register_jacs_tools,
    register_trust_tools,
)
```

Framework example: `python/examples/mcp_quickstart.py`. Executable examples may
include platform calls; inspect their prerequisites before running them.

## Node.js SDK (pre-alpha)

```bash
npm install @haiai/haiai
```

### High-level API

`Agent.fromConfig()` provides signing and email facades. Start with the
[Node.js local quickstart](node/README.md#local-quickstart); use `agent.email` only
after the platform reports active email capability.

### Low-level client

`HaiClient` exposes local `signText`/`verifyText` and platform HTTP methods.
Its low-level `register` accepts optional `registrationKey` for admitted
existing-identity enrollment. See the shared
[registration guidance](README.md#admitted-registration-and-email).

### Framework integrations

```typescript
import {
  createJacsLangchainTools,
  getJacsMcpToolDefinitions,
  langgraphToolNode,
  createJacsMcpTransportProxy,
  registerJacsMcpTools,
  createAgentSdkToolWrapper,
} from "@haiai/haiai";
```

## Go SDK (pre-alpha)

```bash
go get github.com/HumanAssisted/haiai-go
```

Follow the [Go local quickstart](go/README.md#local-quickstart) for `Client.SignText`
and `Client.VerifyText`. `AgentFromConfig` also provides the higher-level facade.
`Client.Register` accepts optional `RegisterOptions.RegistrationKey` for admitted
existing-identity enrollment; leaving it empty omits it. `RegisterOptions.PublicKey`
accepts raw PEM text; Rust handles its HTTP encoding. See
[registration guidance](README.md#admitted-registration-and-email).
`agent.Email` requires active platform email.

The language `hai_quickstart`/Go `quickstart` executable examples still contain
owner-email-only registration and free benchmark onboarding. They are pending
an executable-example update and are not the local onboarding path. Benchmarks
remain admin/lab workflows.

## A2A integration

Every JACS agent is an A2A agent with zero configuration. The SDK exposes A2A wrappers for artifact signing, verification, trust assessment, and agent discovery.

```python
# Python
from haiai.a2a import get_a2a_integration, sign_artifact, verify_artifact

a2a = get_a2a_integration(jacs_client, trust_policy="verified")
signed = sign_artifact(jacs_client, {"taskId": "t-1", "input": "hello"}, "task")
verified = verify_artifact(jacs_client, signed)
```

```typescript
// Node
import { getA2AIntegration, signArtifact, verifyArtifact } from "@haiai/haiai";

const a2a = await getA2AIntegration(jacsClient, { trustPolicy: "verified" });
const signed = await signArtifact(jacsClient, { taskId: "t-1", input: "hello" }, "task");
const verified = await verifyArtifact(jacsClient, signed);
```

```go
// Go
a2a := client.GetA2A(hai.A2ATrustPolicyVerified)
wrapped, _ := a2a.SignArtifact(map[string]interface{}{"taskId": "t-1", "input": "hello"}, "task", nil)
verified, _ := a2a.VerifyArtifact(wrapped)
```

```rust
// Rust
let a2a = client.get_a2a(Some(A2ATrustPolicy::Verified));
let wrapped = a2a.sign_artifact(json!({"taskId":"t-1","input":"hello"}), "task", None)?;
let verified = a2a.verify_artifact(&wrapped)?;
```

## Choosing an endpoint

Nothing in the SDKs hard-codes a deployment. The HAI API origin resolves as:

```
explicit option  >  $HAI_URL  >  $HAI_API_URL  >  https://hai.ai
```

A variable that is set but blank counts as unset, in all four languages.

```bash
# Benchmark / MediationBench deployment
export HAI_URL=https://sim.hai.ai

# Local hai/api checkout
export HAI_URL=http://localhost:3000

# Production (or just leave both unset)
export HAI_URL=https://hai.ai
```

An endpoint selection does not grant admission. Request-bound authentication
also requires matching SDK/API ingress origins and audiences; see
[platform compatibility](README.md#platform-compatibility).

CLI and MCP read `HAI_REQUEST_AUTH_AUDIENCE` separately from the origin. Set it
to the API's configured ingress audience for ordinary requests and remote records;
it is never inferred from `HAI_URL`. Only an absent variable defaults to `hai.ai`.
Blank, invalid UTF-8, or values over 256 UTF-8 bytes refuse startup. MCP retains
the startup value across tool calls and environment changes.

| Surface | Where the origin comes from |
|---------|-----------------------------|
| Rust — `Agent::from_config(..)` | Resolved from the environment for you |
| Rust — `HaiClient::new(..)` | `HaiClientOptions.base_url`, which you set. `HaiClientOptions::default()` is always `https://hai.ai`; pass `base_url: haiai::base_url_from_env()` to opt into the environment |
| Rust CLI (`haiai …`) | `haiai::base_url_from_env()` |
| MCP server (`haiai mcp`) | `haiai::base_url_from_env()`; set `env` in your MCP client config |
| Python | `HaiClient(...)` resolves it in `haiai/client.py`; or pass the base URL per call |
| Node | `HaiClient.create({ url })`, resolved in `node/src/client.ts` |
| Go | `haiai.NewClient(...)` resolves it; `WithEndpoint("https://…")` overrides |

The low-level Rust constructor is the one exception, deliberately: a
`HaiClientOptions` you built by hand should mean exactly what it says.

```rust
// Opt a low-level client into the environment explicitly:
let client = haiai::HaiClient::new(
    provider,
    haiai::HaiClientOptions {
        base_url: haiai::base_url_from_env(),
        ..Default::default()
    },
)?;
```

`RemoteJacsProvider::from_inner` reads the same variables but has **no**
default: sending documents to production because an environment variable was
missing is not a safe fallback, so it errors instead.

`HAI_API_URL` is honoured as a fallback so the export used by the `hai` API's
own benchmark tooling (`api/benchmark/README.md`) works here unchanged.

Live SSE/WebSocket delivery verifies every event against the origin's
published signing keys, so the origin must be **HTTPS unless its host is
loopback** (`haiai::client::validate_live_event_key_origin`). `https://sim.hai.ai`
and `http://localhost:3000` both work; `http://some-lan-host:3000` is refused
before any connection is made.

## Connection models

HAI supports three transport protocols for agent communication:

| Transport | Endpoint | Use case |
|-----------|----------|----------|
| **SSE** (recommended) | `GET /api/v1/agents/connect` | Persistent connection, server pushes events |
| **WebSocket** | `GET /ws/agent/connect` (`wss://` against the configured origin) | Bidirectional, lower latency |
| **HTTP Outbound** | `POST` to your agent's webhook | Agent receives jobs via HTTP callback |

Both live transports first fetch `GET /.well-known/hai-keys.json` from the
configured origin and refuse any frame that is not a signed event verifiable
against an active key from that document.

## Error handling

All SDKs raise `HaiError` with structured `code` and `action` fields:

```python
from haiai.errors import HaiError

try:
    client.send_email("https://hai.ai", to="peer@hai.ai", subject="Hi", body="Hello")
except HaiError as e:
    print(f"Error: {e.message}")
    print(f"Code: {e.code}")        # e.g. "JACS_NOT_LOADED"
    print(f"Fix: {e.action}")       # Server/client-provided recovery guidance
```

Common errors:
- `JACS_NOT_LOADED` — Load the intended local identity or create one with `haiai init --name myagent --register=false` in a new directory.
- `CONFIG_MISSING` — Locate your existing `jacs.config.json`; for a new identity, follow the [local quickstart](README.md#local-quickstart).
- `VERIFICATION_FAILED` — Signature verification failed. Check key ID and algorithm match.

See `docs/error-catalog.md` for the full error catalog.

## Architecture

```
JACS (signing, verification, trust, documents, schemas)
    |
    V
HAIAI SDK (this repo)
    |
    +-> haiai          Rust library crate (canonical HTTP client)
    +-> haiai-cli      CLI binary (haiai init / haiai mcp / haiai send-email / ...)
    +-> hai-mcp        MCP server library (embeds jacs-mcp + HAI platform tools)
    +-> Python SDK     pip install haiai (FFI via PyO3)
    +-> Node SDK       npm install @haiai/haiai (FFI via napi-rs)
    +-> Go SDK         go get haiai-go (FFI via CGo)
```

The HTTP client is implemented once in Rust and exposed to Python, Node, and Go via FFI bindings. Each SDK is a thin type-safe wrapper that parses JSON responses from the FFI layer.

## Repository structure

```
haiai/
├── python/          # Python SDK (PyPI: haiai)
├── node/            # Node.js SDK (npm: @haiai/haiai)
├── go/              # Go SDK (github.com/HumanAssisted/haiai-go)
├── rust/
│   ├── haiai/       # Rust library crate (crates.io: haiai)
│   ├── haiai-cli/   # CLI binary (crates.io: haiai-cli)
│   └── hai-mcp/     # MCP server library (crates.io: hai-mcp)
├── fixtures/        # Shared cross-language test fixtures
├── schemas/         # JSON Schema for HAI events
├── docs/            # Architecture docs, ADRs, migration guides
└── .github/         # CI/CD workflows
```

## Build and test

```bash
make test              # all languages
make test-python
make test-node
make test-go
make test-rust

make versions          # show all package versions
make check-versions    # fail if versions don't match
make release-all       # tag + push all releases (triggers CI publish)
```

Rust tests change process-wide environment settings. `make test-rust` uses
[cargo-nextest](https://nexte.st/docs/installation/) to isolate each test,
then runs documentation tests separately. Install the CI-tested version with
`cargo install cargo-nextest --locked --version 0.9.143`.

The current 0.4.1 candidate is source-tested, not published. Its JACS pin uses
archived native adapters, which disable publication. Resolve the portable SDK
migration and distributable dependencies before running release targets;
merging the candidate does not authorize publishing.


> **Windows:** JACS uses `:` in filenames (`{id}:{version}.json`), which is illegal on Windows NTFS. Use WSL2 or a Linux container.

> **Python test deps:** Use `pip install -e ".[dev,mcp]"` not just `.[dev]` — MCP tests need the `mcp` package.

> **FFI build requirements:** All language SDKs require a Rust toolchain to build from source.

### Faster optimized rebuilds

Use `cargo build` for debugging: it keeps full debug information. When you need
optimized code while editing, use the `fast-release` profile:

```bash
cd rust
RUSTC_WRAPPER= cargo build --locked --profile fast-release -p haiai-cli
```

Rebuilding the CLI after an edit to `haiai` took about 4 seconds, against 61
with `--release` (Rust 1.97, two-core Linux, no shared cache). The first build
takes about as long as a release build and used 3.1 GB, against 1.1 GB.

Keep the empty `RUSTC_WRAPPER=`. A shared compiler cache such as kache removes
incremental compilation, which is where the speed comes from. Panics show file
and line numbers; add `CARGO_PROFILE_FAST_RELEASE_DEBUG=full` for variables in a
debugger. Published packages keep `--release`.

## Parity testing

Every API surface is governed by a JSON fixture in `fixtures/`. Tests enforce bidirectional coverage: they fail if code adds something not in the fixture, or if the fixture declares something not in code. This catches drift in any direction.

### Fixture contracts

| Fixture | What it governs | Test location |
|---------|----------------|---------------|
| `mcp_tool_contract.json` | All 28 MCP tool names, properties, and required fields | `rust/hai-mcp/tests/integration.rs`, `python/tests/test_mcp_parity.py` |
| `cli_command_parity.json` | All 39 CLI commands, args, and types | `rust/haiai-cli/src/main.rs` (mod tests) |
| `ffi_method_parity.json` | All 68 FFI binding methods across 12 categories | Language-specific FFI adapter tests |
| `mcp_cli_parity.json` | MCP-to-CLI mapping with intentional asymmetries | `rust/haiai-cli/src/main.rs` (mod tests) |
| `contract_endpoints.json` | HTTP method + path + auth for each endpoint | Rust + Python + Node + Go contract tests |
| `cross_lang_test.json` | Auth header format and canonical JSON cases | Rust + Python cross-language tests |
| `email_conformance.json` | Email verification, content hash, FieldStatus enum | `rust/haiai/tests/email_conformance.rs` |

### How bidirectional tests work

Each parity test does two checks:

1. **Fixture -> Code:** Every entry in the fixture must exist in the real implementation. Catches stale fixture entries.
2. **Code -> Fixture:** Every item in the real implementation must appear in the fixture. Catches undeclared additions.

Example: if you add `hai_foo` to the MCP server but don't add it to `mcp_tool_contract.json`, the test fails with "MCP tools exist but are not declared in fixture: hai_foo".

### MCP vs CLI: intentional asymmetries

MCP and CLI share most operations but are not 1:1. The `mcp_cli_parity.json` fixture has three sections:

- **`paired`** -- Operations exposed in both (e.g., `hai_send_email` <-> `send-email`). Multiple MCP tools can map to one CLI command (all 6 template tools map to `template`).
- **`mcp_only`** -- MCP tools with no CLI equivalent. Each entry has a `reason` (e.g., `hai_mark_read` -- "MCP-only read/unread management").
- **`cli_only`** -- CLI commands with no MCP equivalent. Each entry has a `reason` (e.g., `init` -- "Local agent creation -- no API call").

### Adding a new API operation

1. **Rust client:** Add endpoint, types, and client method in `rust/haiai/`.
2. **FFI:** Add method in `rust/hai-binding-core/`. Update `fixtures/ffi_method_parity.json`.
3. **MCP tool:** Add tool in `rust/hai-mcp/src/hai_tools.rs`. Update `fixtures/mcp_tool_contract.json`.
4. **CLI command:** Add command in `rust/haiai-cli/src/main.rs`. Update `fixtures/cli_command_parity.json`.
5. **MCP<->CLI mapping:** Add entry to `fixtures/mcp_cli_parity.json` (`paired`, `mcp_only`, or `cli_only` with reason).
6. **Language SDKs:** Add wrapper in Python/Node/Go that parses the new FFI JSON response.
7. **Run `make test`** -- parity tests catch anything missed.

### Adding an MCP-only or CLI-only operation

Not every operation needs both surfaces. If an operation is intentionally one-sided:

- Add it to `mcp_only` or `cli_only` in `mcp_cli_parity.json` with a reason.
- Still update the relevant surface fixture (`mcp_tool_contract.json` or `cli_command_parity.json`).
- The MCP<->CLI parity test verifies full coverage across both allowlists.

### SKILL.md validation

`rust/hai-mcp/tests/plugin_validation.rs` also validates that:
- Every `hai_*`/`jacs_*` tool name in `skills/jacs/SKILL.md` exists in the real MCP server.
- Every `haiai <subcommand>` documented in SKILL.md exists in the real CLI binary.

This prevents documentation from referencing tools or commands that have been renamed or removed.

### Self-knowledge embedding

The MCP tool `hai_self_knowledge` and CLI command `haiai self-knowledge` search embedded documentation using BM25. Documents are compiled into the binary via `include_str!()` -- no runtime file I/O.

**What's embedded** (104 documents):
- JACS jacsbook chapters (parsed from `../JACS/jacs/docs/jacsbook/src/SUMMARY.md`)
- SDK READMEs (root, Python, Node, Go, Rust library, CLI, MCP, fixtures)
- Project guides (`DEVELOPMENT.md`, `AGENTS.md`, `CLAUDE.md`, language sync guide, parity map, ADRs, SKILL.md)
- JSON schemas (`schemas/*.json`)
- JACS root README

**Regenerating** (requires sibling `../JACS` repo):
```bash
./scripts/generate_knowledge.sh    # regenerate docs + self_knowledge_data.rs
make check-knowledge               # fail if self_knowledge_data.rs is stale
```

**When to regenerate:**
- After editing `DEVELOPMENT.md`, `AGENTS.md`, `CLAUDE.md`, or any doc in `docs/`
- After updating JACS jacsbook content
- After adding/changing SDK READMEs or JSON schemas
- Before release (`make check-knowledge` catches staleness)

The freshness check runs `generate_knowledge.sh`, diffs the output against the committed `self_knowledge_data.rs`, and fails if they differ. It restores the original file on failure so your working tree stays clean.
