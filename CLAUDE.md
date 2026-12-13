# CLAUDE.md

## What This Is

HAIAI SDK — multi-language SDK (Python, Node, Go, Rust) for HAI.AI platform integration (agents, agreements, signed email, JACS identity). Thin wrapper around `jacs`.

The HTTP client is implemented once in Rust and exposed to Python, Node, and Go via FFI bindings (PyO3, napi-rs, CGo). Each SDK is a thin type-safe wrapper that parses JSON responses from the FFI layer into language-native types.

## Working Norms

1. **Observability.** Good logging and how a system admin monitors the system. More 12-factor. Structured logs to stdout, env-driven config (`RUST_LOG`, `LOG_FORMAT`, `LOG_LEVEL`), request IDs propagated to the HAI API. Auth and verification failures log at WARN, not DEBUG. `--log-file` on `haiai mcp` (`rust/haiai-cli/src/main.rs` ~1434) is dev-only — production deployments rely on stdout. Every PRD says what the sysadmin sees when this fails: which log line, which metric, which alert.

2. **Vertical integration.** In a buy-or-build decision, prefer a well-integrated monolith over a bloated open-source dependency we use 10% of, when the feature is simple, sure, and well known. Every PRD that introduces or depends on an external service includes a buy/build assessment: what surface we use, what ships unused, what the smallest owned alternative would cost.

3. **Simplicity.** We don't want a cap on tasks. We want small reversible changes. 100 tasks is fine if each is clear, well-defined, simple, and atomic. The bar is per-task: each task is reversible — its diff can be reverted in one commit without dependent fallout. When stuck, cut scope before adding layers.

## Commands

```bash
make test                # all languages
make test-{python,node,go,rust}  # individual
make versions            # show all package versions
make check-versions      # fail if versions don't match
make release-all         # tag + push all releases (triggers CI publish)
```

## Layout

```
python/src/haiai/        # Python SDK (thin wrapper over haiipy FFI)
python/src/jacs/hai/     # Python JACS integration layer
node/src/                # Node SDK (TypeScript, thin wrapper over haiinpm FFI)
go/                      # Go SDK (thin wrapper over haiigo FFI)
go/ffi/                  # Go CGo wrapper for libhaiigo
rust/haiai/              # Rust library crate (HaiClient, the single HTTP implementation)
rust/hai-binding-core/   # Shared JSON-in/JSON-out wrapper for FFI bindings
rust/haiinpm/            # Node.js binding via napi-rs
rust/haiipy/             # Python binding via PyO3
rust/haiigo/             # Go binding via CGo cdylib
rust/hai-mcp/            # Rust MCP server binary
rust/haiai-cli/          # Rust CLI binary
fixtures/                # Shared cross-language test fixtures (contract-driven)
schemas/                 # JSON schemas for HAI events
scripts/ci/              # CI enforcement (crypto policy denylist)
```

## Rules

1. **No local crypto, no JACS reimplementation.** All signing, verification, hashing, canonicalization, and key ops delegate to `jacs`. If JACS already has the function (even `pub(crate)`), promote it upstream and delegate — do NOT vendor or re-implement, even "just for this case." Tests are also expected to call existing JACS public functions rather than reproduce JACS algorithms inline. CI enforces via `scripts/ci/check_no_local_crypto.sh` (denylist on `sha2::`, `ed25519`, `aes-gcm`, etc. outside narrow allowlist).
2. **Cross-language parity.** Behavior changes must apply to all 4 SDKs. FFI guarantees parity by construction for HTTP operations. Shared fixtures in `fixtures/` drive contract tests.
3. **All 10 packages share one version.** Bump all together: `rust/haiai/Cargo.toml`, `rust/haiai-cli/Cargo.toml`, `rust/hai-mcp/Cargo.toml`, `rust/hai-binding-core/Cargo.toml`, `rust/haiinpm/Cargo.toml`, `rust/haiipy/Cargo.toml`, `rust/haiigo/Cargo.toml`, `python/pyproject.toml`, `node/package.json`, `.claude-plugin/plugin.json`.
4. **Releases are tag-triggered.** `rust/v*` -> crates.io, `python/v*` -> PyPI, `node/v*` -> npm. Use `make release-*`.
5. **No HTTP clients outside Rust.** All HTTP calls, auth headers, retry logic, and URL building live in `rust/haiai/`. Python/Node/Go SDKs MUST NOT import httpx, fetch, or net/http for API calls.

## Clean up what you create

- Keep track of what your task creates: worktrees and branches, build outputs and caches (`rust/target/`, `node_modules/`, virtualenvs, Go build output), containers and their volumes, downloads, and scratch or evidence folders. Check free space with `df -h` before heavy builds and again when you finish.
- When the task's pull request merges or closes, or the task is dropped, remove all of it. First confirm nothing in it is uncommitted, unpushed or still running, and move anything worth keeping into the repo. Then say what you removed and how much space came back.
- Leave other sessions' and people's worktrees, caches and data alone unless the owner says otherwise. Trim shared caches (kache, the Docker build cache, package caches) only with their own commands, never by deleting their folders.

## Gotchas

- **JACS lives at `~/personal/JACS/jacs` for local dev.** Never re-implement JACS functionality. Rust patches via the commented `[patch.crates-io]` block in `rust/Cargo.toml`; Node uses `npm run deps:local` (rewrites `@hai.ai/jacs` to `file:../../JACS/jacsnpm`); Python uses `pip install -e ../../JACS/jacspy`. See "Local JACS Development" in AGENTS.md.
- **Version bumps must touch lockfiles too.** All 10 manifests plus `rust/Cargo.lock`, `node/package-lock.json`, and `python/uv.lock`. CI fails with `lock file's @hai.ai/jacs@X.Y.Z does not satisfy A.B.C` otherwise.
- **JACS filenames use `:`** (`{id}:{version}.json`) -- illegal on Windows. Rust CI uses sparse checkout for Windows builds.
- **CLI and MCP server are Rust-only.** `cli.ts`, `mcp-server.ts`, `cli.py`, `mcp_server.py`, `go/cmd/haiai/`, and `go/cmd/hai-mcp/` have been deleted. The `haiai` CLI binary and `haiai mcp` subcommand are the canonical implementations.
- **Python test deps.** Use `pip install -e ".[dev,mcp]"` not just `.[dev]` -- MCP tests need the `mcp` package.
- **Path segments must be URL-escaped** in all API paths.
- **API auth:** request-bound JACS v2 over final method, URL, exact body bytes and configured audience. All SDK HTTP calls use the Rust request signer; caller-built requests use `build_request_auth_header`.
- **FFI build requirements.** All language SDKs now require a Rust toolchain to build from source. CI installs Rust for Python (maturin), Node (napi-rs), and Go (cargo build cdylib).
- **Streaming (SSE/WS) is migrated to FFI.** SSE and WebSocket connections use an opaque handle pattern through binding-core. SDKs call connect/poll/close via FFI.
- **Raw MIME bytes stored on send, 25 MB cap.** `getRawEmail` / `get_raw_email` / `GetRawEmail` returns the exact RFC 5322 bytes JACS signed for local verification. Outbound (`send_signed_email`) rows carry `raw_mime`; **inbound filter-worker ingestion is still deferred to hai/api** — inbound messages from external agents currently return `available: false, omitted_reason: "not_stored"` until that write site lands (tracked in `docs/RAW_EMAIL_RETRIEVAL_ISSUES/ISSUE_004`). Legacy rows (pre-feature) also return `available: false`; oversize returns `"oversize"`. Byte-fidelity mandate (PRD R2): no normalization anywhere between persist and serve. Recipe in `docs/archive/2026-04/EMAIL_VERIFICATION.md`.
