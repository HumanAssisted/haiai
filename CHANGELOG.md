# Changelog

## Unreleased

### Publish an identity at your domain — 2026-12-24

- New command: `haiai publish --domain agent.example.com --out ./public` writes the files that others fetch from your domain, and prints the DNS record as name, type and value. The files are the key document `.well-known/jacs-pubkey.json` and the web identity (`did:wba`, experimental in JACS). It works for every algorithm. `--provider plain|route53|gcloud|azure|cloudflare` adds the record in the form of that provider.
- `haiai publish --domain agent.example.com --check` tests the DNS record and the files at the domain, says for each part `ok`, `FAILED` or `not published` and what to do next, and exits with 0 only if all required parts are right.
- `--check` connects to addresses of the public Internet only, whatever the name servers of the domain answer, and uses no proxy. `--allow-private-addresses` lifts both for a domain of your own network. In Rust it is a field of `haiai::publish::CheckOptions`.
- `--a2a FILE` also writes a signed A2A 1.0 Agent Card for the service that the file describes. Only this step needs the key password, and JACS signs a card only with a `pq2025` key. Without `--a2a`, no card is written. If the card cannot be signed, the command ends with an error and leaves the folder as it was. When the domain has a card, `--check` also tests the two JACS documents beside it, `jacs-agent.json` and `jacs-extension.json`. The card is valid without them, so a missing one is reported and does not change the exit code. A wrong one does.
- The command writes public data only. It refuses a folder that contains the keys, the data or the configuration of the agent, does not follow symbolic links below the folder, and replaces only its own files for the same agent, after all new ones are on the disk. Without `--domain` it uses the domain of the agent. `--json` prints one JSON object.
- The same in Rust: `haiai::publish::PublicIdentity`, which loads an agent without its password, and `LocalJacsProvider::a2a_documents`.
- `haiai init --domain` ends with the command that publishes the identity.

### One DNS record for JACS and haiai — 2026-12-24

- The email check accepts the DNS record that JACS tells an owner to publish (`v=jacs; ...; jac_public_key_hash=...`), for the agent id that the registry returned. Until now it accepted only the older haiai form (`v=hai.ai; ...; jacs_public_key_hash=...`). That form still counts if there is no `v=jacs` record for the agent and it does not name another agent. Unrelated and outdated records at the same name no longer hide a good one, and a long record that arrives in several pieces is joined. If the `v=jacs` record for the agent is broken, contradictory or for another key, the check fails, as it does in JACS.
- `verify_agent` in Python reads the record through the same Rust code, for the agent that the document names, so it accepts the same records. It still asks the DNS resolver of the machine, so private names keep working. It needs neither `dnspython` nor an agent of your own. The binding method behind it, `verify_agent_dns_record`, exists in all four languages.
- One setting chooses who answers DNS lookups, for every check: `HAI_DNS_RESOLVER` is `system` or the `https://` URL of a DNS-over-HTTPS server. For one call use `dns_resolver=` with `verify_agent`, `--dns-resolver` with `haiai publish --check`, or the resolver argument in Rust. Without it, `verify_email` asks `https://dns.google/resolve` as before, and the other checks ask the resolver of the machine. A failed lookup is an error and is never repeated elsewhere.
- Nothing is looked up for a domain that is not a DNS name or a key that cannot be read.
- A public key may be the raw key or its SubjectPublicKeyInfo (SPKI, the form that OpenSSL writes), for every algorithm that JACS verifies, ES256 included. This holds for the DNS check, `haiai publish --check` and keys from the registry. An ES256 key from the registry counts only if the registry says `es256`.
- New in Rust: `haiai::email::verify_agent_dns_record` checks a domain, an agent id and a public key, and tells a missing record from another key and from a broken record. `haiai::email::verify_email_with_resolver` and `haiai::dns::DnsResolver` choose the resolver. `verify_dns_public_key` still checks the older form only.
- `haiai init --domain`, `registerNewAgent` in Node and `register_new_agent` in Python print the name and the bare value of the record that JACS writes. Before, Node printed the name `_jacs.<domain>`, which nothing looks up, and Node and Python printed a whole zone-file line as the value. If you followed those instructions, publish the record that is printed now.
- The results that hold `dns_record`, one zone-file line, also hold the two parts that a DNS console wants: `dns_owner()` and `dns_record_value()` of `CreateAgentResult` in Rust, `dns_owner` and `dns_record_value` in the JSON of the native bindings, `dnsOwner` and `dnsRecordValue` in Node, `DNSOwner` and `DNSRecordValue` in Go.
- New for an agent that exists already: `getSetupInstructions` in Node, `get_setup_instructions` in Python and `Client.GetSetupInstructions` in Go return the DNS record of the loaded agent for a domain, with commands for DNS providers.
- Go: `GetDnsRecord` returns the record that JACS and haiai accept, and `GetWellKnownJson` also gives the signing algorithm and the agent version, which verifiers require. Both need the agent's PEM key in the document as `jacsPublicKey`, because an agent document holds no public key; without it they return an error. The new `Client.ExportAgentDocumentWithKey` returns such a document. What the two functions returned before did not verify for any agent with a `pq2025`, hybrid or `ed25519` key.

### Check forwarded email against the signed link — 2026-12-24

- `verify_email` checks each parent of a forwarded email in the attachment that the signed link (`parent_signature_hash`) names. Another attachment by the same signer no longer counts, and the reported signer comes from the checked attachment. Genuine forwards keep verifying, also when they carry other signed documents by the same agent.
- A forwarded email is `valid` only if the signature document of every parent is attached and readable. Before, the chain simply ended at a missing one. JACS keeps all of them when it signs a forward.
- The key of an earlier sender counts only if the registry lists it for the address that the forwarded email shows. Letter case and a display name make no difference.
- If the result is not `valid`, `error` now always says why: which parts of the email changed, which earlier sender was not verified and for what reason, or that a signature document is missing. Before, `error` was empty in these cases.
- Signature documents are read as strict JSON, as in JACS, before the registry is asked. All registry requests of one email share one connection pool. An answer of more than 256 KiB is refused, and so is a redirect to another server, except from `http` to `https` and between a domain and its `www` name.
- Registry and DNS requests of the check end after 30 seconds, like the other SDK requests. A DNS answer of more than 256 KiB is refused. An email with more than 100 forwarded parents is refused with an error. A parent that does not verify is logged as a warning with the reason.
- All parents of one email together have two minutes. Parents that are left then are not verified, and the log says why.

### Update vulnerable Rust dependencies — 2026-12-24

- Clear all 26 RustSec advisories in `rust/Cargo.lock`: `crypto-bigint`, `ctutils`, `h2`, `quinn-proto`, `quinn-udp`, `rmcp`, `rustls`, `rustls-webpki`, `serde_json`, `url` and `webpki-root-certs`. The Python binding moves from `pyo3` 0.28 to 0.30. APIs stay the same. Rebuild and redeploy affected binaries to pick up the fixes.

### Smaller CLI downloads and faster local builds — 2026-12-23

- The published `haiai` CLI is built with thin link-time optimization. On Linux x86_64 the binary goes from 54.6 MB to 45.7 MB, and the compressed download is about 11% smaller. Release builds take about 20% longer. Test builds and the language bindings are unchanged.
- `cargo build --profile fast-release` gives contributors an optimized, incremental build with file and line numbers in backtraces. See [Development](DEVELOPMENT.md#faster-optimized-rebuilds).

### Opt in to hybrid identities and scoped A2A credentials — 2026-12-15

- Go uses the signed config’s agent reference for enrollment and rejects an invalid local identity before trying a home-directory signer.
- Export the signed agent document and matching public PEM from one local signer snapshot across native bindings. Go registration can use the loaded identity directly.
- Reject inconsistent registry keys before caching and normalize Ed25519 SPKI and RFC 10073 public keys. Python and Node check identity overrides before committing registration or rotation.
- Pin source builds to JACS `5d7db7858d99`. The release check requires a patched JACS release before publishing any SDK.
- Rust, Python, Node, Go and the CLI can provision a composite ML-DSA-87 and ECDSA P-384 identity. Default provisioning stays on `pq2025`. An existing hybrid key keeps both components on rotation.
- Use a trusted local JACS MCP session for scoped A2A card signing, verification and public key discovery. Pin the key ID for both direct and scoped signing. Existing discovery helpers remain available.

### Patch ML-DSA signing and verification — 2026-12-24

- Update the Rust SDK lockfile to `fips204` 0.5.2 for RUSTSEC-2026-0682 (verification) and RUSTSEC-2026-0707 (a low-severity timing issue in signing). Rebuild and redeploy affected binaries to pick up the fixes. Existing keys, signatures and signing settings stay unchanged. The release check now refuses anything older.

### Fix the managed-agent network allowlist — 2026-12-06

- New environments created by `haiai deploy anthropic` allow the bare host
  `hai.ai` used by the SDK for signed requests.

### Pin the reviewed JACS commit with inline email V4, RFC 10073 hybrid signing, and RSA removal — 2026-12-04

- Pin source builds to JACS `72004b20b864746dbee849eea871582722c9f745`, the
  merge of HumanAssisted/JACS#398. Since `0fce5f1d`, JACS main also merged
  #394 (signing/lifecycle hardening), #395 (portable DRY refactor), #396
  (complete RSA removal), #400 (dependency rollup), and #399 (RFC 10073 hybrid
  ML-DSA-87 + ECDSA-P384 signing).
- From #398: brand-neutral inline email V4 transport with JACS's strict RFC
  2045/2046 MIME parser, 32 KiB envelope budget, and exact-byte HTML/picture/tag
  binding.
- The SDK's Rust lock adds `p384` 0.14.0 required by `jacs-core` for RFC 10073
  composite signatures, and `haiai::email_inline::HAI_HIDDEN_ENVELOPE_MAX_BYTES`
  moves from `8 * 1024` to `32 * 1024` to match JACS's inline envelope budget.
  Published package versions stay unchanged; this pin identifies reviewed
  source, not a new package release.

### Pin the reviewed JACS commit with security hardening, FIPS 205 root delegation, and dependency advisories — 2026-12-01

- Pin source builds to JACS `0fce5f1d513bbcc09da26e85080261df54ed04f8`, the
  merge of HumanAssisted/JACS#392 (including JACS #350 WebAuthn 0.6.2).
- From #392: portable and native security hardening across A2A provenance key
  binding, fail-closed DNS/agreement policies, zeroizing secret ownership,
  dirfd-anchored file/schema I/O, FIPS 205 SLH-DSA cold-root DNSSEC inline
  delegation, `curve25519-dalek` 5.1.0 (`RUSTSEC-2026-0620`), and `cross-spawn`
  7.1.2 (`GHSA-ghv9-86vm-4v8m`).
- The SDK's Rust lock follows the patched JACS sources: `curve25519-dalek`
  5.1.0, `fips205` 0.5.0, `jsonschema` 0.63.2, `html5ever` 0.40.1, and `regex`
  1.13.2. SDK code and published package versions stay unchanged. This pin
  identifies reviewed source, not a new package release.

### Pin the reviewed JACS commit with the November dependency and advisory fixes — 2026-11-26

- Pin source builds to JACS `b46ce52c7a2648a245e53a4e480a574aeef9a0a2`, the
  merge of HumanAssisted/JACS#372. Since `89043ca2e`, JACS main also merged #349.
- From #349: portable document timestamps use `time`, and the consolidated
  dependency upgrades include `jsonschema` 0.61.2 and `pem` 4. #372 patches
  `url` (RUSTSEC-2026-0592) and `rustix` (RUSTSEC-2026-0486) in JACS's own
  lockfiles, and dates the unmaintained `chrono` and `humantime` dispositions.
- The SDK's Rust lock follows the patched JACS sources: `time` 0.3.55 (required
  by `jacs-core`), `jsonschema` 0.61.2, `pem` 4.0.0, `fancy-regex` 0.20.2 and
  `referencing` 0.61.2. SDK code and published package versions stay
  unchanged. This pin identifies reviewed source, not a new package release.

### Pin the reviewed JACS commit with the mobile keep-open export — 2026-11-19

- Pin source builds to JACS `89043ca2e9ce071e6d1a2edb42aa00a0cb091655`, the
  merge of HumanAssisted/JACS#348 (an opt-in `keepOpen` on the mobile recovery
  and transfer exports), so the SDK and HAI source checks stay on one reviewed
  JACS revision.
- The upstream diff since `f672b34b` changes only the Android and iOS mobile
  wrappers, their tests, READMEs and the JACS changelog. The SDK's consumed Rust
  adapters and portable core are unchanged; SDK runtime code, lockfiles and
  published package versions stay unchanged. This pin identifies reviewed
  source, not a new published package release.

### Align the reviewed source pin with native signing provisioning — 2026-11-15

- Pin source builds to JACS `f672b34b8ad39389d9c4ebd339b0e07c7e8480ec`,
  the mobile vault provisioning fix consumed by HAI's signing recovery work.
  This keeps the SDK and HAI source checks on one reviewed JACS revision.
- The upstream diff changes mobile custody wrappers, their tests and build
  checks. The SDK's consumed Rust adapters and portable core are unchanged;
  SDK runtime code, lockfiles and published package versions stay unchanged.
  This pin identifies reviewed source, not a new published package release.

### Build against JACS 0.16.1 from current JACS main — 2026-11-14

- Pin source builds to JACS `42847adb6d12dfaeefac14fa9771c872f2b41758`, JACS
  main after the 0.16.1 release. It is 0.16.1 source plus what merged after the
  release: the Rust 1.100.0 pin, rusqlite 0.41.1 (SQLite 3.54.1, clearing
  RUSTSEC-2026-0459) and the removal of JACS's `sqlx-sqlite` backend, which
  this SDK never used. It is not the published 0.16.1 package bytes.
- Rust `jacs`, `jacs-media`, `jacs-binding-core` and `jacs-mcp-compat`, Python
  `jacs>=0.16.1,<0.17`, the Node publish dependency and CI's version
  expectations move to 0.16.1. The lockfile change is minimal: the JACS crates,
  rusqlite and libsqlite3-sys; hashlink and hashbrown 0.14 drop out. rmcp stays
  at 3.3.0. Commands run inside the JACS checkout now use Rust 1.100.0 too.
- The `haiai` library crate now depends on `jacs` with default features off.
  JACS's only default feature is its SQLite storage backend, and a service that
  also uses sqlx cannot resolve it: Cargo allows one SQLite binding per build
  and still counts sqlx's unused one. The CLI, MCP server and language bindings
  still build JACS with SQLite storage. A Rust consumer of `haiai` alone that
  wants it adds `jacs` with its `sqlite` feature.
- CI installs the Clippy and rustfmt components named in `rust-toolchain.toml`
  with the toolchain, so rustup no longer installs them during a build (the
  Python job failed on that once).
- SDK runtime source, public methods and package versions are unchanged. The
  version, JACS source and workflow policy checks pass against the fetched
  commit, and the library's 246 tests pass with JACS built without SQLite;
  `scripts/bump-jacs-version.sh` no longer fails on its CI step.

### Pin development, CI and release builds to Rust 1.100.0 — 2026-11-13

- Add `rust-toolchain.toml` and select Rust 1.100.0 explicitly in the test and
  publish workflows, which floated on `stable`. The check `test-rust (stable)`
  is now `test-rust (1.100.0)`. Commands run inside the pinned JACS checkout
  still follow that checkout's own toolchain file.
- Cargo 1.100 no longer puts test executables in `target/<profile>/deps`, so
  the CLI and MCP process tests could not find their binaries. Tests in the
  package that builds a binary now use the path Cargo reports; the MCP tests
  search upward from the test executable for `haiai`. The deprecated `hai-mcp`
  binary's test no longer skips when the file is missing.
- Dependency versions, lockfiles, the JACS source pin and package versions are
  unchanged.

### Reuse unchanged native JACS builds — 2026-11-05

- Pin source builds to the JACS schema-tracking correction: the native build
  watches the portable core's actual schema, so unchanged Cargo invocations
  reuse compiled outputs while schema drift still fails the build. Extracted
  packages ignore unrelated ancestor schemas. Retain the compatible 0.16.0
  source snapshot; current JACS main is 0.16.1.
- SDK runtime source, dependency versions and published package versions are
  unchanged. Fourteen source-pin regressions, the actual pinned source, version
  alignment and workflow policy checks passed. Four language CI suites passed
  on the preceding pin; final-pin runtime CI remains required.

### Build against JACS 0.16.0 from current JACS main — 2026-11-03

- Pin source builds to JACS `c210e66e074ca6cb4d727b23c4dca5e1826fa370`, JACS
  main after the 0.16.0 release. It is 0.16.0 source plus the dependency updates
  merged after the release commits (HumanAssisted/JACS#304), not the published
  0.16.0 package bytes.
- Rust `jacs`, `jacs-media`, `jacs-binding-core` and `jacs-mcp-compat`, Python
  `jacs>=0.16.0,<0.17`, the Node publish dependency and CI's version
  expectations move to 0.16.0. The lockfile refresh is minimal: img-parts 0.4
  and strum 0.28 follow JACS, and rmcp stays at 3.3.0. SDK runtime source,
  public methods and published package versions are unchanged; HAIAI 0.4.1 is
  still unpublished.

### Build against JACS strict inline email verification — 2026-11-02

- Pin source builds to JACS `998ecaa169ef908075167dabbe917e1d06245787`, the merge
  of HumanAssisted/JACS#278 (same tree as the head CI tested). Inline verification now compares the whole
  document, including the logo picture. Both transports fail on MIME parts the
  signature does not cover. Signing refuses such mail, including a body without
  a Content-Type header, which was previously signed without being covered.
- Rust tests now pin haiai's inline logo, alt text, footer and markers to the
  constants JACS exports (they already matched). A generated HTML-inline email
  now passes JACS's strict verifier in a test. Published package versions are
  unchanged; JACS is not yet published.

### Smoke tests get an hour and a Rust cache; Python 3.11 floor — 2026-11-01

- CI smoke tests now have 60 minutes, as test-rust does, and cache compiled
  Rust dependencies for haiai's `rust/` and JACS's `archive/native`, keyed on
  `JACS_REF`. The 30-minute limit stopped PR #32's run during the JACS napi
  build.
- Require Python 3.11+ and drop 3.10 from CI. This records existing reality:
  the pinned jacs requires 3.11+, so the SDK could not install on 3.10. The
  relocked `python/uv.lock` also takes fastmcp 3.4.11, which that jacs requires.

### Build against JACS inline email template V3 — 2026-11-01

- Pin source builds to JACS `67408d46975d54bdf3569f2bbf3e47de306e5bf1`, merged by
  HumanAssisted/JACS#277, which adds inline email template V3: V2 with one
  picture above the text, used by HAI's MediationBench practice welcome. It
  matches HAI's JACS pin; the #277 merge commit adds only docs and package
  metadata. SDK runtime source, public methods and published package versions
  are unchanged; JACS is not yet published.

### Align source builds with current JACS main — 2026-10-27

- Pin source builds to JACS `5e716f0702afcc8b4a7b5f97f7d5d96dce327e5d`
  and refresh the Rust lockfile for its dependency requirements. SDK runtime
  source, public methods and published package versions are unchanged.
- Verified 14 source-pin tests, actual source versions, package-version and
  workflow policy checks, the crypto guard and locked offline dependency
  resolution. Runtime and four-language CI remain required before merge;
  this source update is not a package release.

### Align reviewed signing source — 2026-10-06

- Pin source-build verification to the reviewed JACS candidate containing
  canonical inline email verification, the Android per-use key-policy fix and
  coordinated Rust dependency repairs. Refresh the downstream dependency graph
  without changing published package versions or public SDK methods.
- Exercise the production DNS record verifier with JACS-normalized LF, CRLF
  and BOM key hashes; mismatched keys and obsolete field names remain refused.
  Source-version checks and locked resolution pass; native runtime verification
  and four-language CI remain required before merge. No package publication.

### Verify canonical inline email links — 2026-09-29

- Align source-build verification with the reviewed JACS inline V2 contract.
  The SDK continues emitting V1; the updated JACS verifier accepts historical
  V1 and signed V2 URL anchors, preserves automatic RTL direction and rejects
  changed destinations, direction or versions.
- Keep published dependency versions unchanged. This source pin is not a
  registry release; deployed producers and verifiers need coordinated updates.


### JACS 0.15 release compatibility — 2026-09-21

- Pin all JACS source builds to `10c16ba07d56b872e9c6c6ddd83a45af7bd8f94a`.
- Advance the portable core, native Rust/Python bindings and Node npm dependency
  to the coordinated JACS 0.15.0 release. Alias the restored native MCP package
  `jacs-mcp-compat` to preserve existing SDK imports and tool contracts.
- Check the coordinated 0.15.0 source versions and Node package metadata,
  rejecting stale native, core or npm expectations. Preserve older independent
  source-version fixtures for compatibility.
- Forward remote envelope signing and A2A verification to the inner JACS
  provider, including PQ signatures. Expose opt-in robust media extraction
  through Rust, Python, Node, Go, MCP and CLI while retaining metadata-only
  defaults and existing call signatures.
- Focused Rust/PQ/media tests, source checks, Python/Node/Go option contracts
  and TypeScript pass. HAIAI registry publication and live service acceptance
  remain separate release gates.

### Portable core compatibility — 2026-09-20

- Pin JACS source to `f4d701b00daf5cf0967bf3ea15054a61975202f8`, with
  portable core 0.14.0 and retained native adapters 0.13.0. Source checks
  validate both versions separately across Rust, Python, Node and Go builds;
  SDK package dependencies continue to select the native adapters; the lockfile
  updates only the core package.
- Verified nine source-check regressions, the real pinned source, version and
  workflow checks, and offline locked dependency resolution. Release publication
  remains separate work.

### JACS maintenance update — 2026-09-19

- Pin the SDK build to JACS `2866d09abc37111c9c8aa1eaccfe2616a52ddd45`,
  including its native dependency and signing compatibility updates. Refresh
  the SDK lockfile and embedded JACS documentation; 0.4.1 remains unpublished.
- Native checks build Node addons with platform names, verify the installed
  loader, use pinned JACS source, and retain configured Go library paths.

### Isolate Rust test environments — 2026-09-19

- CI and `make test-rust` now use cargo-nextest 0.9.143 with all features,
  keeping documentation tests separate. This prevents media-fixture password
  changes from racing registration tests. Canonical temporary paths also keep
  macOS fixtures compatible with JACS path checks. The mock server explicitly
  uses blocking accepted sockets to avoid dropping delayed request bytes on
  macOS. Stream fixtures sign events before their timed key-refresh check so
  slow CI signing does not consume its deadline. Runtime behavior is unchanged.

### Current JACS integration — 2026-09-19

- Rebase the registration and packaging fixes together and pin JACS
  `1c9cafcd6fee012e0d71927cc5e7c3d062e55bc5`. Fix the MCP dependency lock,
  native source paths and embedded guidance; move synchronous MCP document
  calls off async workers. Signed-stream tests now use current event contexts.
- Version 0.4.1 remains unpublished. This SDK uses JACS’s archived native
  adapters; portable migration and distributable release dependencies remain
  separate work. See [compatibility](README.md#platform-compatibility).
- Verified locally: 718 Rust, 650 Python and 449 Node tests, Go with race
  detection, package assembly and import checks. Live service tests remain gated.

### Benchmark mediator — 2026-09-19

- Add a reference worker for private HAI benchmark 3.1 campaigns, with durable
  reply replay and provider usage receipts. All four SDKs preserve the shared
  completion contract and expose explicit mediator registration. Every external
  agent requires separate benchmark admin approval; setup is in the README.
- Fix Python/Go response parameters to match Rust, preserve Go job metadata,
  and expose Node's response job ID separately from the campaign run ID.
  The API adapter and deployment requirements are in [setup](README.md#benchmark-mediator).

### Registration retries — 2026-09-15

- **2026-09-15:** Registration now submits once across Rust, CLI, MCP and language
  bindings, including new-agent bootstrap, regardless of generic retry settings.
  It refuses redirects and surfaces the first failure instead of resubmitting a
  potentially consumed admission key. Other operations keep their existing retry
  behavior. After an uncertain outcome, preserve the local identity and inspect
  server registration state before any manual submission. Native request-count
  regressions cover failures, redirects and bootstrap; packaged release candidates
  still need verification.

### Native Node releases — 2026-09-14


- **2026-09-14:** Node platform/native publication failures now fail their jobs
  and block the dependent SDK release, including authentication, registry and
  already-published-version errors. Reruns require inspection; version existence
  alone no longer bypasses a failed publish. Offline execution of the actual
  workflow commands verified exit-status propagation; no package was published.

- **2026-09-14:** Native Node releases now preserve all four qualified addon
  filenames and validate separate build artifacts plus the packed loader/layout
  before publishing. Missing, duplicate, unexpected, unqualified, or empty addons
  fail packaging instead of being overwritten or producing a partial package.

### Registration outcomes — 2026-09-13


- Registration results now retain optional server status and assigned email across
  Rust/FFI, Python, Node, and Go, including bootstrap results. CLI `init` reports
  those values instead of guessing an address and exits nonzero on enrollment
  failure while preserving the local identity. New `haiai register --key KEY
  [--config-path PATH]` manually enrolls an existing local identity with an unused
  admission key. Confirmed rejection and ambiguous transport/server failure have
  distinct guidance; CLI enrollment submits once. This unsigned path does not
  repair already-committed enrollment or failed rotation.

### Breaking

- **`haiai[crewai]` is gone**, following JACS 0.13.0, which removed the CrewAI
  adapter and the `jacs[crewai]` extra because CrewAI pins a `chromadb`
  release with four unpatched advisories. `pip install "haiai[crewai]"` could
  not resolve, and neither could `haiai[all]`, which listed it. The four
  `haiai.integrations` CrewAI helpers remain — the import surface is unchanged
  — but they now report that the adapter was removed upstream and name the
  LangChain / LangGraph / FastAPI / Anthropic / MCP alternatives instead of
  offering an install command that cannot work.

### Added

- **One documented switch for the HAI origin, in every SDK.** Rust, Python,
  Node, and Go now resolve it identically: explicit option > `HAI_URL` >
  `HAI_API_URL` > `https://hai.ai`, with a set-but-blank variable counting as
  unset. Previously Python read both variables, Node read both but let a blank
  one win and then fail URL validation, and the Rust CLI, `haiai mcp`, and Go
  read only `HAI_URL`. `haiai::base_url_from_env()` is the Rust definition;
  `Agent::from_config` uses it, as do the CLI and the MCP server.
  `HaiClientOptions::default()` deliberately stays literal, and
  `RemoteJacsProvider::from_inner` still has no default — it errors rather
  than silently targeting production. See "Choosing an endpoint" in the README
  and DEVELOPMENT.md, including the constraint that live SSE/WebSocket
  delivery needs an HTTPS origin unless the host is loopback.

- **Agreement v2 parity with JACS across the SDK.** `LocalJacsProvider` now implements the full `JacsAgreementProvider` v2 surface against `jacs::agreements::v2` (requires jacs 0.11.2): `create_agreement_v2`, `apply_agreement_v2` (typed mutations: appendTranscript/updateTerms/setStatus/setParties/setSignaturePolicy/addLink/setOwners), `sign_agreement_v2` (signer/witness/notary roles), `verify_agreement_v2` (structural + hash + policy + signature report), `detect_agreement_branch_conflict`, `merge_agreement_transcript_branches`, and `resolve_agreement_branch_conflict` — replacing the "deferred for P1" stubs. Covered by a real-Ed25519 lifecycle suite mirroring JACS's shared parity scenario (create → append transcript → sign → verify; transcript branches auto-merge; conflicting terms detect then resolve; unknown roles rejected with the same message as JACS binding-core).
- **Release ordering:** the `agreements` feature requires **jacs 0.11.2**, which is not yet published — JACS main must be pushed, tagged `v0.11.2`, and published to crates.io (and jacspy to PyPI for the Python pipeline) before haiai can be released. `save_agreement`/`search_agreements` target HAI workflow endpoints that are PRD-documented ahead of their server implementation.
- **Agreements are first-class across FFI.** The 11 agreement methods (4 HTTP workflow: save/search/get/countersign; 7 local JACS v2 ops) are exposed through hai-binding-core, haiipy (Python), haiinpm (Node), and the Go FFI, with client methods, mocks, and adapter-coverage tests in all three language SDKs. `fixtures/ffi_method_parity.json` grows to 105 methods across 16 categories with the new `agreements` section pinned member-by-member in `contract_test`.

- **`RemoteJacsProvider` now implements `JacsVerificationProvider` and `JacsMediaProvider` (verification surfaces).** JACS verification is local (recompute hash + check the Ed25519 signature against the signer's public key), so the remote provider verifies without inner-provider key material: signer public keys are fetched from hai-api's public `GET /jacs/v1/agents/{jacs_id}/keys/{version}` endpoint, cached per `(agent_id, version)`, and materialized as `<signer_id>.public.pem` for the inline-text/image resolver. A signature with a missing `agentVersion` fails closed, and a registry key that does not match the signature's `publicKeyHash` is rejected (JACS rehash check, pinned by test). `verify_with_key` accepts PEM or raw key bytes; media *signing* (`sign_text_file`, `sign_image`) and `verify_dns` intentionally return `BackendUnsupported`. This unblocks hosted agents (signing via signer-service) from running fail-closed verified document stores, e.g. hai temporal memory.
  - **FFI impact: none required.** Python/Node/Go verification methods are unchanged — `verify_document`/`get_verification`/`verify_agent_document` continue to route through hai-api, and `verify_text`/`verify_image` through the configured local JACS agent. The new trait impls extend the Rust provider layer, so any embedder holding a `RemoteJacsProvider` (directly or behind `Box<dyn …>`, e.g. the hosted agent-runtime or a `JACS_DEFAULT_STORAGE=remote` document store) gains verification with no binding changes; the cross-language parity contract (`fixtures/ffi_method_parity.json`, enforced by `contract_test` and the Python/Node/Go adapter tests) is untouched.

- **HTML-inline signed email is now the default signed-email generation mode.** Rust, Python, Node, Go, CLI, and MCP callers can still request `attachment_jacs` for compatibility; otherwise outbound signed email is generated as HTML with an inline signed logo, hidden JACS envelope, and verify footer link.
- Added a canonical SHA-256 constant and unit test for the bundled HAI verification logo so SDK/server asset drift is caught in CI.
- **Hosted-agent email evidence fields are exposed across SDKs.** Rust, Python, Node, and Go `EmailMessage` DTOs now deserialize owner ordinary-mail auth evidence, deterministic email summaries, compact Musubi summaries, and sender reputation snapshots with safe defaults for older API responses.

### Changed

- **2026-09-13 — Local-first onboarding, registration key passthrough, and request-bound auth.** Entry guides
  now start with local identity/sign/verify, separate admitted registration from
  active email and hosted Agreement participation, and distinguish this source's
  JACS v2 request-auth integration from previously published v0.4.1 binaries.
  CLI/MCP accept an explicit `HAI_REQUEST_AUTH_AUDIENCE` for ordinary requests
  and remote document storage, defaulting to `hai.ai` only when absent. Invalid
  startup configuration refuses; MCP pins the audience across environment
  changes and tool calls. Shared-fixture and loopback tests cover propagation
  through the existing Rust/JACS providers. CLI/MCP registration guidance preserves local
  keys and storage while developer signup remains hidden. Existing-identity
  registration now accepts optional keys through Node, Go, and Python
  sync/async/module-level facades; omission is preserved and Python previews
  mask the key. Shared-fixture tests cover the serialized FFI payloads.
  Python and Go now pass raw public PEM under `public_key_pem` at the FFI
  boundary, preventing Rust from silently dropping the supplied key. Rust
  remains the sole HTTP encoder; native registration tests check one base64
  encoding and key omission. Python previews describe the FFI representation.
- **Signed-email inputs are strict in HTML-inline mode.** The SDK owns HTML rendering for now: callers pass plain text, and the SDK rejects user HTML tokens plus reserved HAI/JACS inline markers before signing so generated signature artifacts cannot be injected or confused with user content.
- Node and Go signed-email facades now pass `html_inline_jacs` explicitly when callers omit a generation type, matching Python and keeping the cross-language default visible at the FFI boundary.
- **JACS schema consolidation compatibility.** HAIAI now treats retired JACS application schemas as generic signed documents in MCP/docs/email assertions and refreshes embedded self-knowledge from the current JACS docs.
- **JACS is pinned to 0.13.0** across the Rust manifests, `python/pyproject.toml`
  (`>=0.13.0,<0.14`), `node/publish.deps.json`, and all three lockfiles. CI's
  `JACS_REF` separately pins `992953ea77d4c9a16953aee28e4a1e5d26e62200`, the
  validated native source required by the security-source check. All five CI
  checkout sites shallow-fetch the exact commit and check its identity and native
  manifest versions against the separate `JACS_VERSION: 0.13.0` expectation.
  Package parity checks remain enforced; version bumps update the expected
  version and release tag together. Package versions remain JACS `0.13.0` and
  HAIAI `0.4.1`.
- **`haiai mcp` starts JACS in the `local-sign` profile.** JACS 0.13.0 made MCP
  tool profiles fail-closed: a server built from an agent handle alone runs
  `verify-only` and refuses every other JACS tool at dispatch, so haiai was
  advertising an inventory it could no longer serve. `haiai mcp` authorizes
  `local-sign` from the config it has already loaded and unlocked, keeping
  document and agreement signing available; if JACS refuses it logs
  `event=mcp_local_signing_denied` at WARN and falls back to verify-only rather
  than failing startup. Only the active profile's tools are advertised, so
  identity and key administration tools (`jacs_export_agent`,
  `jacs_create_agent`, `jacs_rotate_keys`) no longer appear.
- **Agreement v2 reports read `mathematicalChecksValid`.** In JACS 0.13.0 an
  agreement v2 report keeps `valid` and `policyAccepted` false as a fail-closed
  wire-migration field, because portable inspection cannot authenticate role,
  quorum, or lineage; the truthful cryptographic and structural result is
  `mathematicalChecksValid`.

### Fixed

- **HTML-inline signed email through FFI bindings.** `Box<dyn JacsMediaProvider>` now forwards envelope-signing methods, so the default `html_inline_jacs` path works for Python, Node, Go, and other binding-core callers backed by `LocalJacsProvider`.
- **`pro_run` polled a payment route the HAI API does not serve.** It requested
  `GET /api/benchmark/payments/{payment_id}/status`; the real route is
  `GET /api/benchmark/payment/{payment_id}/verify`, returning
  `{payment_id, verified, status, tier, amount}`. Every `pro_run` against a live
  deployment 404'd until the poll timeout.
- **The embedded MCP JACS verifier no longer leaks unauthenticated signer
  metadata.** `AgentSigner::verify_with_key` now mirrors
  `SimpleAgent::build_verification_result`: a failed verification surfaces no
  `signer_id`, timestamp, or payload, a legacy-v1 signature (no
  `signatureContentVersion`) surfaces no signer metadata even on success, and
  local enrollment evidence is consulted only after the cryptographic checks
  pass — a trust-store error becomes a verification error rather than a silent
  downgrade.

## 0.4.0 (2026-04-28)

### Breaking

- **Wire format for `Go SignBenchmarkResult`, `Go A2A artifact signing`, and `Rust RemoteJacsProvider::sign_file`** now uses RFC 8785 canonical JSON / canonical JACS file envelopes via JACS, replacing hand-rolled `json.Marshal` / `payload_b64` shapes. Records persisted by pre-0.4.0 clients carry `metadata.hash` and `jacsSignature.signature` over stdlib JSON / flat envelopes — they cannot be verified by 0.4.0+ clients. Re-sign or tombstone any persisted `benchmark_result` / `A2AWrappedArtifact` / `.jacs` file envelope from before this release. (Issue 003)
- **Removed:** `compute_content_hash` and `AttachmentInput`. Affects Python `haiai.compute_content_hash`, Node `computeContentHash`, Rust `haiai::compute_content_hash` / `haiai::AttachmentInput`, Go `haiai.ComputeContentHash`. The wrapper duplicated JACS canonical hashing and drifted from JACS's CRLF/BOM handling. Migrate to JACS's canonical hashing helpers (`jacs::crypt::hash::hash_public_key` in Rust; the equivalent `hashString` / `hash_string` exposed by the JACS Python and Node bindings). The corresponding `fixtures/email_conformance.json` entries that referenced the helper have been trimmed. (Issue 004)
- **Node `signResponse` and `unwrapSignedEvent` no longer fall back to the in-process `sortedKeyJson`** when the agent / canonicalizer is omitted. RFC 8785 canonicalization is delegated to JACS with no local fallback, matching Python's behaviour. `unwrapSignedEvent`'s `agent` parameter is now required; `signResponse`'s local-envelope path requires either a signer that exposes `signResponseSync` or an explicit `canonicalizer: JacsAgent`. (Task list #61.)

### Fixed

- **Python `canonicalize_json` against ephemeral JACS adapters.** When the loaded agent does not expose `canonicalize_json` (e.g. JACS's `_EphemeralAgentAdapter` wrapping `SimpleAgent`), `signing.canonicalize_json` now delegates to a stateless `jacs.JacsAgent()` instance — RFC 8785 canonicalization is keyless, so any JACS install can produce the canonical bytes. Eliminates the `JACS_TOO_OLD` regression that was failing 21 Python tests. (Issue 001)
- **Typed errors from `/api/v1/records`.** Non-success responses now surface as the typed `HaiError::Api { status, message }` variant rather than the catch-all `HaiError::Provider`. Cross-language SDKs map this to `ErrorKind::AuthFailed` / `NotFound` / `RateLimited` / `ApiError`. If you previously relied on `IsAuthError(err)` / `HaiAuthError` / `AuthenticationError` to fire on every records-endpoint error, audit your branches: a 5xx will no longer hit the auth-error branch. (Prior Issue 008.)
- **`query_by_type` / `query_by_agent` cursor walk.** Previously returned an empty array for any `offset >= 100` because the server's per-page cap is 100 and the SDK didn't walk further. Now walks forward via the server's cursor until `limit` records past `offset` are accumulated. If your code used "empty page" as a loop terminator, switch to "result count < limit" instead. (Prior Issue 009.)
- **`RemoteJacsProvider::sign_file` delegation.** Now delegates to `inner.sign_file_envelope` so the file envelope is byte-identical to `LocalJacsProvider::sign_file` (canonical `(jacsType="file", jacsLevel, jacsFiles[...])` shape). The previous hand-rolled `payload_b64` / flat `sha256` envelope diverged from the JACS schema and cross-language verification. (Prior Issue 006.)
- **`verify_dns_public_key` uses JACS canonical `hash_public_key`** rather than hand-rolled SHA-256 over PEM. Hash bytes are now byte-identical to JACS's reference. (Prior Issue 012.)
- **Makefile `test-go`** now sets `CGO_LDFLAGS` / `DYLD_LIBRARY_PATH` / `LD_LIBRARY_PATH` and depends on `build-haiigo` so a fresh-clone `make test-go` actually runs. (Prior Issue 017.)

### Notes

- **Go `ctx` is not propagated through cgo** in the 20 doc-store methods on `*Client`. Method signatures take `_ctx context.Context` for forward-compatibility, but cancellation is not honoured at the FFI boundary — a `WithTimeout` will not abort the in-flight cgo call. The 19 pre-existing methods that go through the Go reqwest layer still honour ctx. Honest cancellation via a watchdog goroutine is tracked as a follow-up. (Prior Issue 015.)
- **PRD / TASK / EMAIL_VERIFICATION recipe docs** for the 0.3.0 work were moved out of `docs/haisdk/` into `docs/archive/2026-04/` rather than deleted. `CLAUDE.md` now points consumers at the archived `EMAIL_VERIFICATION.md`.
- **JACS pinned to `=0.10.0`** for now; bump in 0.4.x once 0.10.1+ is published.

## 0.3.0

- **Remote JACS Document Store (`RemoteJacsProvider`)**: `JacsDocumentProvider` impl that talks to `hai-api` at `/api/v1/records/...` instead of touching the filesystem. Set `JACS_STORAGE=remote` (or `--storage remote` in CLI) and the same trait calls a developer makes against `LocalJacsProvider` (sign + store + fetch + version + list + search) work over HTTPS. Auth uses the existing `Authorization: JACS {jacsId}:{ts}:{sig}` header; signing keys never leave the client. Maps server 4xx to `HaiError::Provider(server_message)` and 5xx to `HaiError::Provider("server error: ...")`. See `~/personal/haisdk/rust/haiai/src/jacs_remote.rs`.
- **MEMORY.md / SOUL.md wrappers (D5)**: New inherent methods on `RemoteJacsProvider` — `save_memory(Option<&str>)`, `save_soul(Option<&str>)`, `get_memory()`, `get_soul()`. When called with `None`, reads `MEMORY.md` / `SOUL.md` from CWD. Server-route-free (sets `jacsType="memory"|"soul"` on the signed envelope).
- **Native signed-media uploads (D9)**: `RemoteJacsProvider::store_text_file(path)` / `store_image_file(path)` / `get_record_bytes(key)` post pre-signed inline-text or image bytes to `/api/v1/records` with the right `Content-Type: text/markdown; profile=jacs-text-v1` / `image/png` / `image/jpeg` / `image/webp`. Local sanity check rejects unsigned files BEFORE making any HTTP call.
- **FFI parity contract (`fixtures/ffi_method_parity.json`)**: new `jacs_document_store` section listing 20 methods (13 trait + 4 D5 + 3 D9). `total_method_count` 72 → 92; contract test renamed `ffi_method_parity_total_count_is_92`.
- **Integration tests**: `~/personal/haisdk/rust/haiai/tests/jacs_remote_integration.rs` — 13 tests (12 `#[ignore]`) covering the full SDK ↔ server end-to-end surface against the hosted-stack Docker compose. Run with `cargo test -p haiai --test jacs_remote_integration -- --ignored` after exporting `HAI_URL` to your hosted stack.
- **`remote` storage label** (TASK_010): `haiai::config::resolve_storage_backend_label("remote")` returns `Ok("remote")`; `JACS_STORAGE=remote` is now a valid env value alongside `fs` / `rusqlite` / `sqlite`.
- **Local media signing (Layer 8)**: New `JacsMediaProvider` trait exposes JACS's offline `sign_text_file` / `verify_text_file` / `sign_image` / `verify_image` / `extract_media_signature` operations. PNG / JPEG / WebP via metadata channel (PNG iTXt / JPEG APP11 / WebP XMP) plus optional LSB robust mode for PNG/JPEG.
- **CLI**: 5 new subcommands (`sign-text`, `verify-text`, `sign-image`, `verify-image`, `extract-media-signature`) mirroring the `jacs` reference CLI flag set and exit codes (0 valid / 1 bad-or-strict-missing / 2 permissive-missing).
- **MCP**: 5 new tools (`hai_sign_text`, `hai_verify_text`, `hai_sign_image`, `hai_verify_image`, `hai_extract_media_signature`) with `require_relative_path_safe` traversal guard imported from `jacs::validation`.
- **Python / Node / Go**: per-language wrappers on `HaiClient` and `AsyncHaiClient` (Python sync+async). Result dataclasses / interfaces / structs, plus `MediaVerifyStatus*` constants in Go.
- **Public API contract**: the user-facing key is `robust` everywhere (CLI flag, MCP param, Python kwarg, Node interface, Go field). The JACS-internal `scan_robust` field is hidden inside binding-core's parser.
- **Cross-language verify-parity contract**: pre-signed `fixtures/media/signed.{png,jpg,webp,md}` (signed once by `rust/haiai/tests/regen_media_fixtures.rs`, watchdog'd by `CHECKSUMS.txt` + `SIGNER.json`) drive 32 verify-parity tests — 8 each in Rust / Python / Node / Go — proving the four SDKs agree on `valid` and `hash_mismatch` for the same input bytes (PRD §5.5).
- **JACS pinned to 0.10.0** across `rust/haiai`, `rust/haiai-cli`, and `rust/hai-mcp`. Binding-core widened to `Box<dyn JacsMediaProvider>` (supertrait `JacsProvider` continues to compile transparently).

## 0.2.2

- **One-step registration**: `haiai init --name <name> --key <key>` generates keypair, registers, and claims username in one command. Removed `checkUsername` / `claimUsername` from all SDKs.
- **CI uses JACS workspace patch**: Test jobs clone JACS at the expected relative path instead of stripping `[patch.crates-io]`.
- **Fix JACS `rotate()` API**: Updated call to pass the new `algorithm` parameter added upstream.
- **Native SDKs promoted to beta**.

## 0.2.0

- **FFI-first architecture**: All HTTP calls, auth, retry, and URL building now live in Rust and are exposed to Python, Node, and Go via FFI bindings (PyO3, napi-rs, CGo). Eliminates 4 separate HTTP implementations.
- **New crates**: `hai-binding-core`, `haiipy`, `haiinpm`, `haiigo` provide the shared FFI dispatch and per-language bindings.
- **No local crypto in SDKs**: Removed `go/crypto.go`, `go/signing.go`, and equivalents. All signing/verification delegates to JACS via FFI.
- **Removed Go CLI and MCP server**: `go/cmd/haiai/` and `go/cmd/hai-mcp/` deleted. Rust `haiai` binary is the canonical CLI and MCP server.
- **MCP email signing fixed**: `EmbeddedJacsProvider` now implements `sign_email_locally` via an `AgentSigner` wrapper, matching CLI behavior.
- **MCP log file support**: `haiai --log-file <path> mcp` captures logs to a file for debugging when spawned by an MCP client.
- **Email reply/forward fixes**: Fixed subject-line CR/LF corruption, added proper threading headers (In-Reply-To, References), fixed signature attachment handling.
- **SSE and WebSocket transports migrated to FFI**: Streaming connections use an opaque handle pattern through `hai-binding-core`.
- **CI updates**: Reduced PR test matrix, added concurrency controls, updated publish workflows for FFI build requirements.
