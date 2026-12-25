/**
 * Real-FFI smoke tests for haiinpm.
 *
 * The storage tests load the real haiinpm native addon and exercise
 * `saveMemory("...")` end-to-end for each backend:
 *
 * 1. **Remote** (`saveMemory round-trips through the real native binding`)
 *    — hosted production path. Sets `JACS_DEFAULT_STORAGE=remote` so the
 *    FFI builds a `RemoteJacsProvider`, signs locally, POSTs to a
 *    `node:http.createServer` mock, and reads the server-issued key from
 *    the response. Verifies the mock saw a `POST /api/v1/records` with
 *    signed markdown bytes (plaintext plus the JACS signature footer).
 *
 * 2. **Local** (`saveMemory persists locally without HTTP traffic`) — dev
 *    default path (the JACS binding writes `jacs_default_storage: "fs"`). Bootstraps
 *    a fresh agent, sets `JACS_DEFAULT_STORAGE=fs`, signs locally, writes to
 *    disk, and returns a client-side `{jacsId}:{jacsVersion}` key. Verifies
 *    the doc round-trips via `getRecordBytes(key)`.
 *
 * The request-auth test additionally exercises the public SDK facade with
 * binary bytes, pinned audience, and native validation errors.
 *
 * Skipped cleanly when:
 * - haiinpm is not built / installable (try-import + describe.skip).
 * - The JACS Node binding isn't available to bootstrap a test agent.
 *
 * Per PRD docs/haiai/JACS_DOCUMENT_STORE_FFI_PRD.md §5.5: real
 * `node:http.createServer` (no fetch-level mock). The traffic is Rust
 * `reqwest` running INSIDE the haiinpm native binding, which only a real
 * listening socket can intercept.
 */

import { afterEach, beforeEach, describe, expect, it, type TaskContext } from 'vitest';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { JacsAgent } from '@hai.ai/jacs';
import { HaiClient, HYBRID_ALGORITHM } from '../src/client.js';
import { FFIClientAdapter } from '../src/ffi-client.js';
import { TEST_PASSWORD } from './setup.js';

const dynamicRequire = createRequire(import.meta.url);

let haiinpm: { HaiClient: new (config: string) => unknown } | null = null;
let loadError: unknown = null;
try {
  haiinpm = dynamicRequire('haiinpm') as { HaiClient: new (config: string) => unknown };
} catch (err) {
  loadError = err;
}

const describeWhenAvailable = haiinpm ? describe : describe.skip;

// `LocalJacsProvider::store_signed_text` returns the key as
// `{jacsId}:{jacsVersion}` where both halves are JACS UUIDs. This regex
// matches that exact shape so the local-path test asserts on the key
// *structure* (not a specific value, which would change every run).
const LOCAL_KEY_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Bootstrap or locate the JACS agent config. Two paths:
 * 1. Pre-baked agent dir via `JACS_SMOKE_AGENT_DIR` (preferred for CI —
 *    setup writes the agent once and all three smoke tests share it).
 * 2. In-process bootstrap via `@hai.ai/jacs` (local dev). Returns null
 *    when the JACS Node bindings aren't installed; caller should
 *    `ctx.skip()` to mark the test as SKIPPED (not PASSED with zero
 *    assertions, which a bare `return` produces in vitest).
 */
function resolveJacsAgentConfig(workdir: string): string | null {
  workdir = realpathSync(workdir);

  const prebakedDir = process.env.JACS_SMOKE_AGENT_DIR;
  if (prebakedDir) {
    if (!existsSync(prebakedDir)) return null;
    const prebaked = join(realpathSync(prebakedDir), 'jacs.config.json');
    if (existsSync(prebaked)) return prebaked;
    return null;
  }

  return createFreshJacsAgentConfig(workdir, 'remote-smoke-agent').configPath ?? null;
}

function resolveFreshJacsAgentConfig(
  workdir: string,
): { configPath?: string; skipReason?: string } {
  return createFreshJacsAgentConfig(workdir, 'local-smoke-agent');
}

/**
 * Create a fresh, signed-v2 JACS config with the current Node binding.
 *
 * The smoke tests intentionally do not shell out to an independently built
 * CLI: doing so can silently exercise an older JACS producer than the native
 * addon under test. Validating the emitted config here makes artifact skew a
 * visible skip reason instead of a confusing verification failure later.
 */
function createFreshJacsAgentConfig(
  workdir: string,
  name: string,
): { configPath?: string; skipReason?: string } {
  workdir = realpathSync(workdir);
  const password =
    process.env._HAISDK_SMOKE_PASSWORD ?? process.env.JACS_PRIVATE_KEY_PASSWORD ?? 'smoke-password';
  process.env.JACS_PRIVATE_KEY_PASSWORD = password;

  const configPath = join(workdir, 'jacs.config.json');
  try {
    const jacs = dynamicRequire('@hai.ai/jacs') as {
      createAgentSync: (
        name: string,
        password: string,
        algorithm?: string | null,
        dataDirectory?: string | null,
        keyDirectory?: string | null,
        configPath?: string | null,
        agentType?: string | null,
        description?: string | null,
        domain?: string | null,
        defaultStorage?: string | null,
      ) => string;
    };
    const result = JSON.parse(
      jacs.createAgentSync(
        name,
        password,
        'ring-Ed25519',
        join(workdir, 'data'),
        join(workdir, 'keys'),
        configPath,
        null,
        null,
        null,
        'fs',
      ),
    ) as { config_path?: string };
    const emittedConfigPath = result.config_path ?? configPath;
    if (!existsSync(emittedConfigPath)) {
      return {
        skipReason: `@hai.ai/jacs createAgentSync returned without writing ${emittedConfigPath}`,
      };
    }

    const config = JSON.parse(readFileSync(emittedConfigPath, 'utf8')) as {
      jacsSignature?: { signatureContentVersion?: string };
      jacs_default_storage?: string;
    };
    if (config.jacsSignature?.signatureContentVersion !== 'jacs-signature-v2') {
      return {
        skipReason:
          '@hai.ai/jacs emitted a config without jacs-signature-v2; rebuild the current binding',
      };
    }
    if (config.jacs_default_storage !== 'fs') {
      return {
        skipReason: `@hai.ai/jacs emitted unexpected storage ${String(config.jacs_default_storage)}`,
      };
    }

    return { configPath: realpathSync(emittedConfigPath) };
  } catch (error) {
    return {
      skipReason: `cannot bootstrap a fresh JACS agent with @hai.ai/jacs: ${String(error)}`,
    };
  }
}

function unverifiedRequestAuthClaims(header: string): Record<string, unknown> {
  // Inspect transport fields only; cryptographic verification stays in JACS.
  expect(header).toMatch(/^JACS v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const segment = header.slice('JACS v2.'.length).split('.', 1)[0];
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as Record<string, unknown>;
}

describeWhenAvailable('haiinpm native FFI smoke test', () => {
  // Snapshot/restore JACS_DEFAULT_STORAGE around each test so per-test
  // overrides don't leak into sibling tests or the parent process. We use
  // explicit setup rather than vitest's `vi.stubEnv` because process.env
  // is what the Rust side reads — stubEnv operates only on import.meta.env.
  let savedDefaultStorage: string | undefined;
  beforeEach(() => {
    savedDefaultStorage = process.env.JACS_DEFAULT_STORAGE;
  });
  afterEach(() => {
    if (savedDefaultStorage === undefined) {
      delete process.env.JACS_DEFAULT_STORAGE;
    } else {
      process.env.JACS_DEFAULT_STORAGE = savedDefaultStorage;
    }
  });

  it(
    'saveMemory round-trips through the real native binding (remote backend)',
    async (ctx: TaskContext) => {
      if (!haiinpm) throw new Error(`haiinpm not loaded: ${String(loadError)}`);

      // Force remote routing for THIS test. Without this, the FFI's
      // `build_document_provider` falls through to `default_storage: "fs"`
      // (set in the generated config), routes to LocalJacsProvider, and never
      // makes the HTTP call this test was written to verify.
      process.env.JACS_DEFAULT_STORAGE = 'remote';

      type CapturedRequest = {
        method: string;
        url: string;
        headers: Record<string, string | string[] | undefined>;
        body: string;
      };
      const captured: CapturedRequest[] = [];

      const server = createServer((req: IncomingMessage, res: ServerResponse) => {
        let buffer = '';
        req.setEncoding('utf-8');
        req.on('data', (chunk) => {
          buffer += chunk;
        });
        req.on('end', () => {
          captured.push({
            method: req.method ?? '',
            url: req.url ?? '',
            headers: req.headers as Record<string, string | string[] | undefined>,
            body: buffer,
          });

          // The FFI's `save_memory(singleton: true)` first issues a GET
          // to /api/v1/records to check for an existing singleton. Reply
          // with an empty `items` list so the caller takes the
          // "no existing → create" branch and proceeds to POST.
          if (req.method === 'GET' && req.url?.startsWith('/api/v1/records')) {
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ items: [], next_cursor: null }));
            return;
          }
          if (req.url === '/api/v1/records' && req.method === 'POST') {
            const payload = JSON.stringify({
              key: 'smoke:v1',
              id: 'smoke',
              version: 'v1',
              jacsType: 'memory',
              jacsVersionDate: '2026-01-01T00:00:00Z',
            });
            res.statusCode = 201;
            res.setHeader('Content-Type', 'application/json');
            res.end(payload);
          } else {
            res.statusCode = 404;
            res.end();
          }
        });
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('no address');
      const baseUrl = `http://127.0.0.1:${address.port}`;

      const workdir = realpathSync(mkdtempSync(join(tmpdir(), 'haiai-smoke-remote-')));
      try {
        const configPath = resolveJacsAgentConfig(workdir);
        if (!configPath) {
          // eslint-disable-next-line no-console
          console.warn('remote smoke test skipped: cannot resolve JACS agent config');
          ctx.skip();
          return;
        }

        const ffiConfig = JSON.stringify({
          base_url: baseUrl,
          jacs_config_path: configPath,
          jacs_storage_backend: 'remote',
          client_type: 'node',
          timeout_secs: 5,
          max_retries: 0,
        });

        const HaiClientCtor = haiinpm.HaiClient;
        const client = new HaiClientCtor(ffiConfig) as {
          saveMemory: (content: string | null) => Promise<string>;
        };
        const key = await client.saveMemory('smoke-content');
        expect(key).toBe('smoke:v1');

        // The FFI does at least: 1 GET (find_document singleton check)
        // + 1 POST (sign+store). Assert the POST is what we expect; the
        // GET count can vary with future routing tweaks.
        const posts = captured.filter((r) => r.method === 'POST');
        expect(posts).toHaveLength(1);
        expect(posts[0].url).toBe('/api/v1/records');
        expect(String(posts[0].headers['content-type'])).toContain('text/markdown');
        expect(posts[0].body).toContain('smoke-content');
        expect(posts[0].body).toContain('-----BEGIN JACS SIGNATURE-----');
      } finally {
        server.close();
        rmSync(workdir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  it(
    'saveMemory persists locally without HTTP traffic (fs backend)',
    async (ctx: TaskContext) => {
      if (!haiinpm) throw new Error(`haiinpm not loaded: ${String(loadError)}`);

      // Force fs routing. The pre-baked smoke agent already defaults to
      // fs, but pinning the env var here makes the test hermetic against
      // future bootstrap changes or a leaking parent-shell env var.
      process.env.JACS_DEFAULT_STORAGE = 'fs';

      const workdir = realpathSync(mkdtempSync(join(tmpdir(), 'haiai-smoke-local-')));
      try {
        const fresh = resolveFreshJacsAgentConfig(workdir);
        if (!fresh.configPath) {
          // eslint-disable-next-line no-console
          console.warn(`local smoke test skipped: ${fresh.skipReason}`);
          ctx.skip();
          return;
        }

        // No mock HTTP server: the local path must not make any network
        // calls, and binding the FFI to an unreachable URL surfaces that
        // invariant if the routing decision ever regresses.
        const ffiConfig = JSON.stringify({
          base_url: 'http://127.0.0.1:1', // unreachable on purpose
          jacs_config_path: fresh.configPath,
          jacs_storage_backend: 'fs',
          client_type: 'node',
          timeout_secs: 5,
          max_retries: 0,
        });

        const HaiClientCtor = haiinpm.HaiClient;
        const client = new HaiClientCtor(ffiConfig) as {
          saveMemory: (content: string | null) => Promise<string>;
          getRecordBytes: (key: string) => Promise<Buffer>;
        };
        const key = await client.saveMemory('local-smoke-content');

        expect(key).toMatch(LOCAL_KEY_PATTERN);

        // Round-trip: fetch the just-stored document by key. The FFI returns
        // the raw bytes of the signed text artifact, which must contain the
        // original plaintext we saved.
        const recordBytes: Buffer = await client.getRecordBytes(key);
        expect(Buffer.isBuffer(recordBytes)).toBe(true);
        expect(recordBytes.toString('utf8')).toContain('local-smoke-content');
      } finally {
        rmSync(workdir, { recursive: true, force: true });
      }
    },
    30_000,
  );

  it('preflights a stale pin, then reloads the exact committed hybrid signer', async () => {
    const workdir = realpathSync(mkdtempSync(join(tmpdir(), 'haiai-smoke-rotation-')));
    const saved = new Map(['JACS_PRIVATE_KEY_PASSWORD', 'JACS_AGENT_ID_AND_VERSION', 'JACS_AGENT_KEY_ALGORITHM']
      .map(key => [key, process.env[key]] as const));
    try {
      delete process.env.JACS_AGENT_ID_AND_VERSION;
      delete process.env.JACS_AGENT_KEY_ALGORITHM;
      process.env.JACS_DEFAULT_STORAGE = 'fs';
      process.env.JACS_PRIVATE_KEY_PASSWORD = TEST_PASSWORD;
      const fresh = resolveFreshJacsAgentConfig(workdir);
      if (!fresh.configPath) throw new Error(fresh.skipReason ?? 'Missing fresh JACS config');
      const configPath = fresh.configPath;
      const original = readFileSync(configPath, 'utf8');
      const client = await HaiClient.create({ configPath, url: 'http://127.0.0.1:1' });
      const before = client.exportKeys().publicKeyPem;
      const rotate = { algorithm: HYBRID_ALGORITHM, registerWithHai: false };
      process.env.JACS_AGENT_ID_AND_VERSION = JSON.parse(original).jacs_agent_id_and_version;
      await expect(client.rotateKeys(rotate)).rejects.toThrow('JACS_AGENT_ID_AND_VERSION');
      delete process.env.JACS_AGENT_ID_AND_VERSION;
      process.env.JACS_AGENT_KEY_ALGORITHM = 'ring-Ed25519';
      await expect(client.rotateKeys(rotate)).rejects.toThrow('JACS_AGENT_KEY_ALGORITHM');
      expect(readFileSync(configPath, 'utf8')).toBe(original);
      expect(client.exportKeys().publicKeyPem).toBe(before);
      delete process.env.JACS_AGENT_KEY_ALGORITHM;

      const result = await client.rotateKeys(rotate);
      const signed = JSON.parse(result.signedAgentJson);
      expect(signed.jacsId).toBe(client.jacsId);
      expect(signed.jacsVersion).toBe(result.newVersion);
      expect(signed.jacsPreviousVersion).toBe(result.oldVersion);
      expect(signed.jacsSignature.signingAlgorithm).toBe(HYBRID_ALGORITHM);
      expect(result.registeredWithHai).toBe(false);
      const reopened = await HaiClient.create({ configPath });
      expect(client.exportKeys().publicKeyPem).not.toBe(before);
      expect(client.exportKeys()).toEqual(reopened.exportKeys());
      expect(client.signMessage('new signer')).toBeTruthy();
    } finally {
      for (const [key, value] of saved) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      rmSync(workdir, { recursive: true, force: true });
    }
  }, 30_000);

  it('verifyAgentDnsRecord refuses a broken key in Rust, before any DNS lookup', async () => {
    // Nothing answers at this resolver, so an earlier lookup would fail.
    const native = new FFIClientAdapter('{"dns_resolver":"http://127.0.0.1:9/resolve"}');
    await expect(
      native.verifyAgentDnsRecord('agent.example.com', 'agent-1', 'not a public key'),
    ).rejects.toThrow('PUBLIC KEY');
  });

  it(
    'buildRequestAuthHeader carries binary bytes through the public native facade',
    async (ctx: TaskContext) => {
      if (!haiinpm) throw new Error(`haiinpm not loaded: ${String(loadError)}`);
      process.env.JACS_DEFAULT_STORAGE = 'fs';
      const workdir = realpathSync(mkdtempSync(join(tmpdir(), 'haiai-smoke-request-auth-')));
      try {
        const fresh = resolveFreshJacsAgentConfig(workdir);
        if (!fresh.configPath) {
          console.warn(`request-auth smoke test skipped: ${fresh.skipReason}`);
          ctx.skip();
          return;
        }
        const audience = 'smoke-request-audience';
        const url = 'http://127.0.0.1:1/api/example?q=a%20b';
        const body = Buffer.from([0x00, 0xff, 0x0d, 0x0a, 0x62, 0x6f, 0x64, 0x79]);
        const client = await HaiClient.create({
          configPath: fresh.configPath,
          url: 'http://127.0.0.1:1',
          requestAuthAudience: audience,
        });
        const header = await client.buildRequestAuthHeader('POST', url, body);
        const claims = unverifiedRequestAuthClaims(header);

        // Compare with JACS's own builder, not a second hash/signature implementation.
        const signer = new JacsAgent();
        await signer.load(fresh.configPath);
        const reference = await signer.buildRequestAuthHeader('POST', url, body, audience);
        const expected = unverifiedRequestAuthClaims(reference);
        for (const field of ['keyId', 'method', 'authority', 'target', 'audience', 'contentDigest']) {
          expect(expected).toHaveProperty(field);
          expect(claims[field]).toEqual(expected[field]);
        }
        expect(claims.audience).toBe(audience);

        const record = await client.getSetupInstructions('agent.example.com');
        expect(record.dnsOwner).toBe('_v1.agent.jacs.agent.example.com.');
        expect(record.dnsRecordValue).toMatch(/^v=jacs; jacs_agent_id=/);
        expect(record.dnsRecordBind).toBe(
          `${record.dnsOwner} 3600 IN TXT "${record.dnsRecordValue}"`,
        );
        expect(claims.target).toBe('/api/example?q=a%20b');

        await expect(
          client.buildRequestAuthHeader('POST', 'http://127.0.0.1:2/api/example', body),
        ).rejects.toThrow(/origin/);
        expect(() => client.buildAuthHeader()).toThrow(/request/i);
        const native = new haiinpm.HaiClient(JSON.stringify({
          base_url: 'http://127.0.0.1:1',
          jacs_config_path: fresh.configPath,
        })) as { buildAuthHeader: () => Promise<string> };
        await expect(native.buildAuthHeader()).rejects.toThrow(/request authentication requires/);
      } finally {
        rmSync(workdir, { recursive: true, force: true });
      }
    },
    30_000,
  );
});
