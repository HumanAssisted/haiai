// Copyright (c) 2026 Human Assisted Intelligence, Inc.
//
// Use of this software is governed by the Business Source License 1.1
// included in the LICENSE file.
//
// SPDX-License-Identifier: BUSL-1.1

import type {
  HaiClientOptions,
  AgentConfig,
  HaiEvent,
  BenchmarkJob,
  HelloWorldResult,
  RegistrationResult,
  SetupInstructions,
  RotateKeysOptions,
  RotationResult,
  FreeChaoticResult,
  ProRunResult,
  DnsCertifiedResult,
  JobResponseResult,
  VerifyAgentResult,
  RegistrationEntry,
  UpdateUsernameResult,
  DeleteUsernameResult,
  TranscriptMessage,
  ConnectionMode,
  ConnectOptions,
  OnBenchmarkJobOptions,
  ProRunOptions,
  DnsCertifiedRunOptions,
  FreeChaoticRunOptions,
  SendEmailOptions,
  SendEmailResult,
  EmailMessage,
  ListMessagesOptions,
  SearchOptions,
  EmailStatus,
  Contact,
  ForwardOptions,
  EmailTemplate,
  CreateEmailTemplateOptions,
  UpdateEmailTemplateOptions,
  ListEmailTemplatesOptions,
  ListEmailTemplatesResult,
  PublicKeyInfo,
  VerificationResult,
  DocumentVerificationResult,
  AdvancedVerificationResult,
  VerifyAgentDocumentOnHaiOptions,
  EmailVerificationResultV2,
  FieldStatus,
  RawEmailResult,
  SignTextOptions,
  SignTextResult,
  VerifyTextOptions,
  VerifyTextResult,
  VerifyTextSignature,
  SignImageOptions,
  SignImageResult,
  VerifyImageOptions,
  VerifyImageResult,
  ExtractMediaSignatureOptions,
  ExtractMediaSignatureResult,
} from './types.js';
import {
  HaiError,
  AuthenticationError,
  HaiConnectionError,
} from './errors.js';
import { signPayload, canonicalJson, getServerKeys } from './signing.js';
import * as nodePath from 'node:path';
import * as nodeOs from 'node:os';
import { isDeepStrictEqual } from 'node:util';
import { checkBootstrapConfig, checkRotationConfig, loadConfig, loadConfigWithFormat } from './config.js';
import { JacsAgent } from '@hai.ai/jacs';
// SSE/WS helpers retained in sse.ts and ws.ts for cleanup in Task 012.
// Streaming now uses FFI handles (connectSse/connectWs).
import { FFIClientAdapter } from './ffi-client.js';

/**
 * HAI platform client.
 *
 * Zero-config: `new HaiClient()` auto-discovers jacs.config.json.
 * All HTTP calls and streaming (SSE/WS) delegate to the Rust binding-core via FFI (haiinpm).
 *
 * @example
 * ```typescript
 * const hai = await HaiClient.create();
 * const result = await hai.hello();
 * console.log(result.message);
 * ```
 */

/** Default HAI API base URL. Override with the `url` option or `HAI_URL` env var. */
export const DEFAULT_BASE_URL = 'https://hai.ai';
/** Opt-in JACS identity requiring both ML-DSA-87 and ECDSA P-384 (RFC 10073). */
export const HYBRID_ALGORITHM = 'mldsa87-ecdsa-p384-sha512';

type OpaqueTransportState = {
  close: (handle: number) => Promise<void>;
  connect: () => Promise<number>;
  nextEvent: (handle: number) => Promise<Record<string, unknown> | null>;
  onConnect?: (handle: number) => void;
  onClose?: () => void;
};

function identityPart(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.trim() === value;
}

export class HaiClient {
  private config!: AgentConfig;
  private configPath: string | null = null;
  /** JACS native agent for local cryptographic operations (signing, verification). */
  private localAgent!: JacsAgent;
  private localReady = true;
  private get agent(): JacsAgent {
    if (!this.localReady) {
      throw new AuthenticationError('Local JACS identity is unavailable after rotation. Reopen the client from its saved config.');
    }
    return this.localAgent;
  }
  private canonicalConfig = false;
  private loadedFromConfig = false;
  /** FFI adapter that delegates all HTTP calls to the Rust binding-core. Lazily initialized. */
  private _ffi: FFIClientAdapter | null = null;
  private baseUrl: string;
  private expectedEventTenant?: string;
  private responseAudience?: string;
  private requestAuthAudience: string;
  private timeout: number;
  private maxRetries: number;
  private maxReconnectAttempts: number;
  private _shouldDisconnect = false;
  private _connected = false;
  private _wsConnection: unknown = null;
  private _lastEventId: string | null = null;
  private serverPublicKeys: Record<string, string> = {};
  /** HAI-assigned agent UUID, set after register(). Used for email URL paths. */
  private _haiAgentId: string | null = null;
  /** Agent's @hai.ai email address, set after registration. */
  private agentEmail?: string;
  /** Agent key cache: maps cache key -> { value, cachedAt (ms since epoch) }. */
  private keyCache = new Map<string, { value: PublicKeyInfo; cachedAt: number }>();
  /** Agent key cache TTL in milliseconds (5 minutes). */
  private static readonly KEY_CACHE_TTL = 300_000;

  /** Lazy FFI adapter getter -- initializes on first use. */
  private get ffi(): FFIClientAdapter {
    if (!this._ffi) {
      this._ffi = new FFIClientAdapter(this.buildFFIConfigJson());
    }
    return this._ffi;
  }

  /**
   * Inject a pre-built FFI adapter (useful for testing).
   * @internal
   */
  _setFFIAdapter(adapter: FFIClientAdapter): void {
    this._ffi = adapter;
  }

  private constructor(options?: HaiClientOptions) {
    this.expectedEventTenant = options?.expectedEventTenant;
    this.responseAudience = options?.responseAudience;
    this.requestAuthAudience = options?.requestAuthAudience ?? 'hai.ai';
    // URL precedence mirrors Python and Rust `haiai::base_url_from_env`:
    //   options.url > HAI_URL > HAI_API_URL > DEFAULT_BASE_URL
    // A variable that is set but blank counts as unset in all three, so an
    // `export HAI_URL=` left in a shell profile falls through to the default
    // instead of failing URL validation.
    const rawUrl =
      [options?.url, process.env.HAI_URL, process.env.HAI_API_URL]
        .map((candidate) => candidate?.trim())
        .find((candidate) => !!candidate)
      ?? DEFAULT_BASE_URL;
    if (!/^https?:\/\//i.test(rawUrl)) {
      throw new HaiError(
        `Invalid base URL: "${rawUrl}". URL must start with http:// or https://.`,
      );
    }
    this.baseUrl = rawUrl.replace(/\/+$/, '');
    this.timeout = options?.timeout ?? 30000;
    this.maxRetries = options?.maxRetries ?? 3;
    this.maxReconnectAttempts = options?.maxReconnectAttempts ?? 10;
  }

  /**
   * Build the FFI config JSON from the client's options and loaded config.
   * This JSON is passed to the FFIClientAdapter (and ultimately to the
   * Rust HaiClient constructor).
   */
  private buildFFIConfigJson(): string {
    // Key names must match hai-binding-core's FfiHaiConfig schema:
    // `base_url` (NOT `url`), `jacs_config_path`, plus agent metadata from
    // the loaded config so the Rust side builds a Local provider instead of
    // falling back to an ephemeral agent.
    const ffiConfig: Record<string, unknown> = {
      base_url: this.baseUrl,
      timeout_ms: this.timeout,
      max_retries: this.maxRetries,
      expected_event_tenant: this.expectedEventTenant,
      response_audience: this.responseAudience,
      request_auth_audience: this.requestAuthAudience,
    };
    if (this.configPath) {
      ffiConfig.jacs_config_path = this.configPath;
    }
    if (this.config?.jacsId) {
      ffiConfig.jacs_id = this.config.jacsId;
    }
    if (this.config?.jacsAgentName) {
      ffiConfig.agent_name = this.config.jacsAgentName;
    }
    if (this.config?.jacsAgentVersion) {
      ffiConfig.agent_version = this.config.jacsAgentVersion;
    }
    if (this.config?.jacsKeyDir) {
      ffiConfig.key_dir = this.config.jacsKeyDir;
    }
    return JSON.stringify(ffiConfig);
  }

  /**
   * Create a HaiClient by loading JACS agent config.
   *
   * This is the primary constructor. Uses zero-config discovery:
   * 1. options.configPath
   * 2. JACS_CONFIG_PATH env var
   * 3. ./jacs.config.json
   */
  static async create(options?: HaiClientOptions): Promise<HaiClient> {
    const client = new HaiClient(options);
    const loaded = await loadConfigWithFormat(options?.configPath);
    client.config = loaded.config;
    client.canonicalConfig = loaded.canonical;

    const configPath = options?.configPath
      ?? process.env.JACS_CONFIG_PATH
      ?? './jacs.config.json';
    const { resolve } = await import('node:path');
    const resolvedConfigPath = resolve(configPath);

    client.localAgent = new JacsAgent();
    if (options?.password != null) {
      client.agent.setPrivateKeyPassword(options.password);
    }
    await client.agent.load(resolvedConfigPath);
    client.configPath = resolvedConfigPath;
    client.loadedFromConfig = true;

    return client;
  }

  /**
   * Create a temporary test workspace. Signing uses an ephemeral JACS key,
   * independent of the supplied PEM. Load a JACS config for a registered
   * identity, including hybrid identities.
   */
  static async fromCredentials(
    jacsId: string,
    privateKeyPem: string,
    options?: Omit<HaiClientOptions, 'configPath'> & {
      privateKeyPassphrase?: string;
      /** Key algorithm. Defaults to 'ring-Ed25519'. Use 'pq2025' for post-quantum signatures. */
      algorithm?: 'ring-Ed25519' | 'pq2025';
    },
  ): Promise<HaiClient> {
    // Enforce the TypeScript restriction for JavaScript callers before
    // writing any credentials or generating an unrelated signing key.
    const algorithm = options?.algorithm === undefined ? 'ring-Ed25519' : options.algorithm;
    if (algorithm !== 'ring-Ed25519' && algorithm !== 'pq2025') {
      throw new HaiError('fromCredentials does not support this algorithm. Load a JACS config for a hybrid identity.');
    }
    const { mkdir, mkdtemp, writeFile } = await import('node:fs/promises');
    const { join } = await import('node:path');
    const { tmpdir } = await import('node:os');

    const client = new HaiClient(options);

    // Use a JACS ephemeral agent for signing. The ephemeral agent generates
    // its own key pair in memory -- the user-provided privateKeyPem is stored
    // in the workspace for reference (e.g., exportKeys) but signing uses the
    // JACS-managed ephemeral key. This avoids any node:crypto usage.
    const tempDir = await mkdtemp(join(tmpdir(), 'haiai-creds-'));
    const keyDir = join(tempDir, 'keys');
    const dataDir = join(tempDir, 'data');
    await mkdir(keyDir, { recursive: true });
    await mkdir(dataDir, { recursive: true });

    // Store the user-provided private key for reference.
    await writeFile(join(keyDir, 'agent_private_key.pem'), `${privateKeyPem.trim()}\n`, { mode: 0o600 });

    // Write a config file for loadConfig() compatibility.
    const configPath = join(tempDir, 'jacs.config.json');
    const configJson = {
      jacsAgentName: jacsId,
      jacsAgentVersion: '1.0.0',
      jacsKeyDir: keyDir,
      jacsId,
      jacs_data_directory: dataDir,
      jacs_key_directory: keyDir,
      jacs_agent_private_key_filename: 'agent_private_key.pem',
      jacs_agent_public_key_filename: 'agent_public_key.pem',
      jacs_agent_key_algorithm: algorithm,
      jacs_default_storage: 'fs',
    };
    await writeFile(join(keyDir, 'agent_public_key.pem'), '', { mode: 0o644 });
    await writeFile(configPath, JSON.stringify(configJson, null, 2) + '\n');

    client.config = await loadConfig(configPath);
    client.configPath = configPath;

    // Create an ephemeral JACS agent for signing -- this generates a key pair
    // in memory and can sign immediately without loading from disk.
    client.localAgent = new JacsAgent();
    client.agent.ephemeralSync(algorithm);

    // Write the ephemeral agent's public key so exportKeys() works.
    const pubKey = client.agent.getPublicKeyPem();
    await writeFile(join(keyDir, 'agent_public_key.pem'), pubKey, { mode: 0o644 });

    return client;
  }

  /** The agent's JACS ID. */
  get jacsId(): string {
    return this.config.jacsId ?? this.config.jacsAgentName;
  }

  /** The agent name from config. */
  get agentName(): string {
    return this.config.jacsAgentName;
  }

  /** The HAI-assigned agent UUID (set after register()). Falls back to jacsId. */
  get haiAgentId(): string {
    return this._haiAgentId ?? this.jacsId;
  }

  /** Whether the client is currently connected to an event stream. */
  get isConnected(): boolean {
    return this._connected;
  }

  /** Get the agent's @hai.ai email address (set after registration). */
  getAgentEmail(): string | undefined {
    return this.agentEmail;
  }

  /** Set the agent's @hai.ai email address manually. */
  setAgentEmail(email: string): void {
    this.agentEmail = email;
  }

  // ---------------------------------------------------------------------------
  // Agent key cache
  // ---------------------------------------------------------------------------

  /** Get a cached key if it exists and hasn't expired. */
  private getCachedKey(cacheKey: string): PublicKeyInfo | undefined {
    const entry = this.keyCache.get(cacheKey);
    if (!entry) return undefined;
    if (Date.now() - entry.cachedAt >= HaiClient.KEY_CACHE_TTL) {
      this.keyCache.delete(cacheKey);
      return undefined;
    }
    return entry.value;
  }

  /** Store a key in the cache with the current timestamp. */
  private setCachedKey(cacheKey: string, value: PublicKeyInfo): void {
    this.keyCache.set(cacheKey, { value, cachedAt: Date.now() });
  }

  /** Clear the agent key cache, forcing subsequent fetches to hit the API. */
  clearAgentKeyCache(): void {
    this.keyCache.clear();
  }

  // ---------------------------------------------------------------------------
  // Auth / signing helpers (local, no HTTP)
  // ---------------------------------------------------------------------------

  /** Sign a UTF-8 message with the agent's private key via JACS. Returns base64. */
  signMessage(message: string): string {
    return this.agent.signStringSync(message);
  }

  /** Retired no-context helper. Use buildRequestAuthHeader with the final request. */
  buildAuthHeader(): string {
    throw new HaiError('Request authentication requires the final method, URL and exact body bytes; use buildRequestAuthHeader(method, url, body)');
  }

  /**
   * Authenticate the final URL (including query) and exact bytes using Rust/JACS.
   * Send the same body bytes and build a fresh header per attempt. Ordinary SDK
   * calls do this automatically; audience remains pinned by client configuration.
   */
  async buildRequestAuthHeader(method: string, url: string, body: Uint8Array = new Uint8Array()): Promise<string> {
    if (!(body instanceof Uint8Array)) {
      throw new TypeError('body must be a Uint8Array containing the exact transmitted request body');
    }
    return this.ffi.buildRequestAuthHeader(JSON.stringify({
      method,
      url,
      body_base64: Buffer.from(body).toString('base64'),
    }));
  }

  // ---------------------------------------------------------------------------
  // hello()
  // ---------------------------------------------------------------------------

  /**
   * Perform a hello world exchange with HAI.
   *
   * Sends a JACS-signed request to the HAI hello endpoint. HAI responds
   * with a signed ACK containing the caller's IP and a timestamp.
   *
   * @param includeTest - If true, request a test scenario preview
   * @returns HelloWorldResult with HAI's signed acknowledgment
   */
  async hello(includeTest: boolean = false): Promise<HelloWorldResult> {
    const data = await this.ffi.hello(includeTest);

    // Verify HAI's signature on the ACK
    let haiSigValid = false;
    const haiSignedAck = data.hai_signed_ack as string | undefined;
    if (haiSignedAck) {
      const fingerprint = (data.hai_public_key_fingerprint as string) || '';
      const serverKey = this.serverPublicKeys[fingerprint];
      if (serverKey) {
        haiSigValid = this.verifyHaiMessage(
          JSON.stringify(data),
          haiSignedAck,
          serverKey,
        );
      }
    }

    return {
      success: true,
      timestamp: (data.timestamp as string) || '',
      clientIp: (data.client_ip as string) || '',
      haiPublicKeyFingerprint: (data.hai_public_key_fingerprint as string) || '',
      message: (data.message as string) || '',
      haiSignedAck: (data.hai_signed_ack as string) || '',
      helloId: (data.hello_id as string) || '',
      testScenario: data.test_scenario,
      haiSignatureValid: haiSigValid,
      rawResponse: data,
    };
  }

  // ---------------------------------------------------------------------------
  // verifyHaiMessage()
  // ---------------------------------------------------------------------------

  /**
   * Verify a message signed by HAI via JACS.
   *
   * @param message - The message string that was signed
   * @param signature - The signature to verify (base64-encoded)
   * @param haiPublicKey - HAI's public key (PEM)
   * @returns true if signature is valid
   */
  verifyHaiMessage(message: string, signature: string, haiPublicKey: string = ''): boolean {
    if (!signature || !message) return false;
    if (!haiPublicKey) return false;
    try {
      return this.agent.verifyStringSync(
        message,
        signature,
        Buffer.from(haiPublicKey, 'utf-8'),
        'pem',
      );
    } catch {
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // register()
  // ---------------------------------------------------------------------------

  /**
   * Register this agent with HAI.
   *
   * Uses the signed document and public key of the loaded JACS identity
   * unless a signed agent document is supplied explicitly.
   */
  async register(options?: {
    isMediator?: boolean;
    ownerEmail?: string;
    registrationKey?: string;
    description?: string;
    domain?: string;
    agentJson?: string;
    publicKeyPem?: string;
  }): Promise<RegistrationResult> {
    const registerOptions: Record<string, unknown> = {};
    if (options?.isMediator !== undefined) registerOptions.is_mediator = options.isMediator;
    if (options?.ownerEmail) registerOptions.owner_email = options.ownerEmail;
    if (options?.registrationKey !== undefined) registerOptions.registration_key = options.registrationKey;
    if (options?.description) registerOptions.description = options.description;
    if (options?.domain) registerOptions.domain = options.domain;
    if (options?.agentJson !== undefined) {
      if (typeof options.agentJson !== 'string' || !options.agentJson.trim()) {
        throw new AuthenticationError('Registration agentJson must be a non-empty signed agent document.');
      }
      registerOptions.agent_json = options.agentJson;
    }
    if (options?.publicKeyPem) registerOptions.public_key_pem = options.publicKeyPem;
    if (options?.agentJson === undefined && this.canonicalConfig) {
      const signed = this.agent.exportAgent();
      const doc = JSON.parse(signed);
      if (doc.jacsId !== this.jacsId || doc.jacsVersion !== this.config.jacsAgentVersion) {
        throw new AuthenticationError('Loaded JACS identity differs from the registration config.');
      }
      const publicKey = this.agent.getPublicKeyPem();
      if (options?.publicKeyPem !== undefined && options.publicKeyPem.trim() !== publicKey.trim()) {
        throw new AuthenticationError('Registration public key differs from the loaded JACS key.');
      }
      registerOptions.agent_json = signed;
      registerOptions.public_key_pem = publicKey;
    }

    const data = await this.ffi.register(registerOptions);

    // After successful registration, store the HAI-assigned agent_id (UUID).
    const assignedAgentId = (data.agent_id as string) || (data.agentId as string) || '';
    if (assignedAgentId) {
      this._haiAgentId = assignedAgentId;
    }

    return {
      success: true,
      agentId: assignedAgentId,
      jacsId: (data.jacs_id as string) || (data.jacsId as string) || this.jacsId,
      haiSignature: (data.hai_signature as string) || (data.haiSignature as string) || '',
      registrationId: (data.registration_id as string) || (data.registrationId as string) || '',
      registeredAt: (data.registered_at as string) || (data.registeredAt as string) || '',
      registrationStatus: (data.registration_status as string | null) ?? undefined,
      email: (data.email as string | null) ?? undefined,
      rawResponse: data,
    };
  }

  // ---------------------------------------------------------------------------
  // rotateKeys()
  // ---------------------------------------------------------------------------

  /**
   * Rotate the agent's cryptographic keys.
   *
   * Delegates to the FFI adapter which handles key generation, archival,
   * agent document construction, and optional HAI re-registration.
   */
  async rotateKeys(options?: RotateKeysOptions): Promise<RotationResult> {
    const rotateOptions: Record<string, unknown> = {};
    if (options?.registerWithHai != null) rotateOptions.register_with_hai = options.registerWithHai;
    if (options?.algorithm !== undefined) rotateOptions.algorithm = options.algorithm;
    if (options?.haiUrl) rotateOptions.hai_url = options.haiUrl;

    let previous: { jacsId: string; jacsVersion: string } | undefined;
    let target: string | undefined;
    if (this.loadedFromConfig && this.configPath) {
      // Legacy jacsAgentVersion may be an application semver. Use the
      // authenticated agent's version for lineage in either config format.
      const active = JSON.parse(this.agent.exportAgent());
      if (!identityPart(active?.jacsId) || !identityPart(active?.jacsVersion)
        || (this.config.jacsId && this.config.jacsId !== active.jacsId)
        || (this.canonicalConfig && this.config.jacsAgentVersion !== active.jacsVersion)) {
        throw new AuthenticationError('Loaded JACS identity differs from the rotation config.');
      }
      previous = { jacsId: active.jacsId, jacsVersion: active.jacsVersion };
      target = await checkRotationConfig(this.configPath, this.canonicalConfig,
        previous.jacsId, previous.jacsVersion, options?.algorithm,
        typeof active.jacsAgentDomain === 'string' ? active.jacsAgentDomain : undefined);
    }

    const data = await this.ffi.rotateKeys(rotateOptions);
    // The native signer may already have committed. Prevent use of the old
    // local signer even if the returned metadata is missing or malformed.
    if (previous) this.localReady = false;
    if (!identityPart(data?.new_version) || !identityPart(data.old_version)
      || data.new_version === data.old_version || !identityPart(data.jacs_id)
      || !identityPart(data.new_public_key_hash) || typeof data.registered_with_hai !== 'boolean'
      || typeof data.signed_agent_json !== 'string' || !data.signed_agent_json.trim()
      || (this.config.jacsId && data.jacs_id !== this.config.jacsId)
      || (previous && (data.jacs_id !== previous.jacsId || data.old_version !== previous.jacsVersion))) {
      throw new AuthenticationError('Invalid JACS rotation result. Reopen the client from its saved config.');
    }
    if (previous && this.configPath) {
      try {
        const signed = JSON.parse(data.signed_agent_json);
        if (signed?.jacsId !== data.jacs_id || signed.jacsVersion !== data.new_version
          || signed.jacsPreviousVersion !== data.old_version
          || signed.jacsSignature?.publicKeyHash !== data.new_public_key_hash
          || (target && signed.jacsSignature.signingAlgorithm !== target)) {
          throw new AuthenticationError('Invalid signed agent in rotation result.');
        }
        await this.localAgent.load(this.configPath);
        if (!isDeepStrictEqual(JSON.parse(this.localAgent.exportAgent()), signed)) {
          throw new AuthenticationError('Reloaded JACS identity differs from the rotation result.');
        }
      } catch {
        // JSON and native loader errors may include untrusted file contents.
        throw new AuthenticationError('Could not confirm the JACS rotation result. Reopen the client from its saved config.');
      }
      this.localReady = true;
    }
    this.config = { ...this.config, jacsAgentVersion: data.new_version };
    return {
      jacsId: data.jacs_id,
      oldVersion: data.old_version,
      newVersion: data.new_version,
      newPublicKeyHash: data.new_public_key_hash,
      registeredWithHai: data.registered_with_hai,
      signedAgentJson: data.signed_agent_json,
    };
  }

  // ---------------------------------------------------------------------------
  // verify()
  // ---------------------------------------------------------------------------

  /** Verify the agent's registration status. */
  async verify(): Promise<VerifyAgentResult> {
    const data = await this.ffi.verifyStatus();

    const rawRegistrations = (data.registrations as Array<Record<string, unknown>>) || [];
    const registrations: RegistrationEntry[] = rawRegistrations.map((r) => ({
      keyId: (r.key_id as string) || '',
      algorithm: (r.algorithm as string) || '',
      signatureJson: (r.signature_json as string) || '',
      signedAt: (r.signed_at as string) || '',
    }));

    return {
      jacsId: (data.jacs_id as string) || this.jacsId,
      registered: (data.registered as boolean) ?? false,
      registrations,
      dnsVerified: (data.dns_verified as boolean) ?? false,
      registeredAt: (data.registered_at as string) || '',
      rawResponse: data,
    };
  }

  /** @deprecated Use verify() instead. */
  async status(): Promise<VerifyAgentResult> {
    return this.verify();
  }

  // ---------------------------------------------------------------------------
  // freeChaoticRun()
  // ---------------------------------------------------------------------------

  /**
   * Run a free chaotic benchmark.
   *
   * No scoring, returns raw transcript with structural annotations.
   * Rate limited to 3 runs per JACS keypair per 24 hours.
   */
  async freeChaoticRun(options?: FreeChaoticRunOptions): Promise<FreeChaoticResult> {
    const data = await this.ffi.freeRun(options?.transport);

    return {
      success: true,
      runId: (data.run_id as string) || (data.runId as string) || '',
      transcript: this.parseTranscript((data.transcript as unknown[]) || []),
      upsellMessage: (data.upsell_message as string) || (data.upsellMessage as string) || '',
      rawResponse: data,
    };
  }

  // ---------------------------------------------------------------------------
  // proRun()
  // ---------------------------------------------------------------------------

  /**
   * Run a pro tier benchmark ($20/month).
   *
   * Flow: create Stripe checkout -> poll for payment -> run benchmark.
   */
  async proRun(options?: ProRunOptions): Promise<ProRunResult> {
    const proOptions: Record<string, unknown> = {};
    if (options?.transport) proOptions.transport = options.transport;
    if (options?.pollIntervalMs != null) proOptions.poll_interval_ms = options.pollIntervalMs;
    if (options?.pollTimeoutMs != null) proOptions.poll_timeout_ms = options.pollTimeoutMs;

    // Note: onCheckoutUrl callback needs special handling -- FFI cannot invoke
    // JS callbacks. For now we delegate fully to FFI which blocks until payment
    // completes. If the caller needs the checkout URL, they should use the
    // lower-level API.
    const data = await this.ffi.proRun(proOptions);

    return {
      success: true,
      runId: (data.run_id as string) || (data.runId as string) || '',
      score: Number(data.score) || 0,
      transcript: this.parseTranscript((data.transcript as unknown[]) || []),
      paymentId: (data.payment_id as string) || '',
      rawResponse: data,
    };
  }

  /** @deprecated Use proRun instead. The tier was renamed from dns_certified to pro. */
  async dnsCertifiedRun(options?: DnsCertifiedRunOptions): Promise<DnsCertifiedResult> {
    return this.proRun(options);
  }

  // ---------------------------------------------------------------------------
  // enterpriseRun()
  // ---------------------------------------------------------------------------

  /**
   * Run an enterprise tier benchmark.
   *
   * The enterprise tier is coming soon.
   * Contact support@hai.ai for early access.
   */
  async enterpriseRun(_options?: Record<string, unknown>): Promise<never> {
    throw new Error(
      'The enterprise tier is coming soon. ' +
      'Contact support@hai.ai for early access.'
    );
  }

  /** @deprecated Use enterpriseRun instead. The tier was renamed from fully_certified to enterprise. */
  async certifiedRun(_options?: Record<string, unknown>): Promise<never> {
    return this.enterpriseRun(_options);
  }

  // ---------------------------------------------------------------------------
  // submitResponse()
  // ---------------------------------------------------------------------------

  /**
   * Submit a mediation response for a benchmark job.
   *
   * @param jobId - The job/run ID from the benchmark_job event
   * @param message - The mediator's response message
   * @param options - Optional metadata and processingTimeMs
   */
  async submitResponse(
    jobId: string,
    message: string,
    options?: {
      metadata?: Record<string, unknown>;
      processingTimeMs?: number;
    },
  ): Promise<JobResponseResult> {
    const params: Record<string, unknown> = {
      job_id: jobId,
      message,
      metadata: options?.metadata ?? null,
      processing_time_ms: options?.processingTimeMs ?? 0,
    };

    const data = await this.ffi.submitResponse(params);

    return {
      success: (data.success as boolean) ?? true,
      jobId: (data.job_id as string) || (data.jobId as string) || jobId,
      message: (data.message as string) || 'Response accepted',
      rawResponse: data,
    };
  }

  // ---------------------------------------------------------------------------
  // connect() -- SSE/WS streaming (stays native)
  // TODO(DRY_FFI_PHASE2): migrate to FFI streaming
  // Tracked in docs/0403INCONCISTANCIES.md item M11.
  // SSE/WS currently uses native Node implementation; may diverge from Rust core.
  // ---------------------------------------------------------------------------

  /**
   * Connect to HAI event stream via SSE or WebSocket.
   *
   * Returns an async generator that yields HaiEvent objects.
   * Supports automatic reconnection with exponential backoff.
   */
  async *connect(options?: ConnectOptions): AsyncGenerator<HaiEvent> {
    const transport = options?.transport ?? 'sse';
    const onEvent = options?.onEvent;

    this._shouldDisconnect = false;
    this._connected = false;

    if (transport === 'ws') {
      yield* this.connectWs(onEvent);
    } else {
      yield* this.connectSse(onEvent);
    }
  }

  /**
   * Disconnect from the event stream (SSE or WebSocket).
   * Safe to call even if not connected.
   */
  disconnect(): void {
    this._shouldDisconnect = true;

    if (this._wsConnection) {
      try {
        (this._wsConnection as { close(): void }).close();
      } catch { /* ignore */ }
      this._wsConnection = null;
    }

    this._connected = false;
  }

  // ---------------------------------------------------------------------------
  // onBenchmarkJob()
  // ---------------------------------------------------------------------------

  /**
   * Convenience wrapper: connect and dispatch benchmark_job events.
   *
   * Runs until disconnect() is called.
   */
  async onBenchmarkJob(
    handler: (job: BenchmarkJob) => Promise<void>,
    options?: OnBenchmarkJobOptions,
  ): Promise<void> {
    for await (const event of this.connect({ transport: options?.transport })) {
      if (event.eventType === 'benchmark_job') {
        const data = (typeof event.data === 'object' && event.data !== null)
          ? event.data as Record<string, unknown>
          : {};

        const config = typeof data.config === 'object' && data.config !== null
          ? data.config as Record<string, unknown> : {};
        const job: BenchmarkJob = {
          jobId: (data.job_id as string) || (data.jobId as string) || (data.run_id as string) || '',
          runId: (config.run_id as string) || (data.run_id as string) || (data.runId as string) || '',
          scenario: data.scenario ?? data.prompt ?? data,
          data,
        };

        await handler(job);
      }
    }
  }

  /**
   * Rename a claimed username for an agent. Requires JACS auth.
   *
   * @param agentId - The agent ID to update
   * @param username - The new username
   */
  async updateUsername(agentId: string, username: string): Promise<UpdateUsernameResult> {
    const data = await this.ffi.updateUsername(agentId, username);

    return {
      username: (data.username as string) || username,
      email: (data.email as string) || '',
      previousUsername: (data.previous_username as string) || '',
    };
  }

  /**
   * Delete a claimed username for an agent. Requires JACS auth.
   *
   * @param agentId - The agent ID to update
   */
  async deleteUsername(agentId: string): Promise<DeleteUsernameResult> {
    const data = await this.ffi.deleteUsername(agentId);

    return {
      releasedUsername: (data.released_username as string) || '',
      cooldownUntil: (data.cooldown_until as string) || '',
      message: (data.message as string) || '',
    };
  }

  // ---------------------------------------------------------------------------
  // verifyDocument()
  // ---------------------------------------------------------------------------

  /**
   * Verify a signed JACS document via HAI's public verification endpoint.
   * This endpoint is public and does not require authentication.
   *
   * @param document - Signed JACS document JSON (object or string)
   */
  async verifyDocument(document: Record<string, unknown> | string): Promise<DocumentVerificationResult> {
    const rawDocument = typeof document === 'string' ? document : JSON.stringify(document);
    const data = await this.ffi.verifyDocument(rawDocument);

    return {
      valid: (data.valid as boolean) ?? false,
      verifiedAt: (data.verified_at as string) || '',
      documentType: (data.document_type as string) || '',
      issuerVerified: (data.issuer_verified as boolean) ?? false,
      signatureVerified: (data.signature_verified as boolean) ?? false,
      signerId: (data.signer_id as string) || '',
      signedAt: (data.signed_at as string) || '',
      error: (data.error as string) || undefined,
    };
  }

  private parseAdvancedVerificationResult(
    data: Record<string, unknown>,
    fallbackAgentId: string = '',
  ): AdvancedVerificationResult {
    const verification = (data.verification as Record<string, unknown>) || {};
    return {
      agentId: (data.agent_id as string) || fallbackAgentId,
      verification: {
        jacsValid: (verification.jacs_valid as boolean) ?? false,
        dnsValid: (verification.dns_valid as boolean) ?? false,
        haiRegistered: (verification.hai_registered as boolean) ?? false,
        badge: (verification.badge as 'none' | 'basic' | 'domain' | 'attested') || 'none',
      },
      haiSignatures: ((data.hai_signatures as unknown[]) || []).map(String),
      verifiedAt: (data.verified_at as string) || '',
      errors: ((data.errors as unknown[]) || []).map(String),
      rawResponse: data,
    };
  }

  /**
   * Get advanced 3-level verification status for an agent (public endpoint).
   *
   * GET /api/v1/agents/{agent_id}/verification
   */
  async getVerification(agentId: string): Promise<AdvancedVerificationResult> {
    const data = await this.ffi.getVerification(agentId);
    return this.parseAdvancedVerificationResult(data, agentId);
  }

  /**
   * Verify an agent document via HAI's advanced verification endpoint (public).
   *
   * POST /api/v1/agents/verify
   */
  async verifyAgentDocumentOnHai(
    agentJson: Record<string, unknown> | string,
    options?: VerifyAgentDocumentOnHaiOptions,
  ): Promise<AdvancedVerificationResult> {
    const requestJson = JSON.stringify({
      agent_json: typeof agentJson === 'string' ? agentJson : JSON.stringify(agentJson),
      public_key: options?.publicKey,
      domain: options?.domain,
    });
    const data = await this.ffi.verifyAgentDocument(requestJson);
    return this.parseAdvancedVerificationResult(data);
  }

  /**
   * The DNS record to publish for the loaded agent at a domain: its name, its
   * bare TXT value and commands for DNS providers. JACS builds it from the
   * loaded key.
   */
  async getSetupInstructions(domain: string, ttl = 3600): Promise<SetupInstructions> {
    const data = await this.ffi.getSetupInstructions(domain, ttl);
    return {
      dnsOwner: data.dns_owner as string,
      dnsRecordValue: data.dns_record_value as string,
      dnsRecordBind: data.dns_record_bind as string,
      providerCommands: data.provider_commands as Record<string, string>,
      dnssecInstructions: data.dnssec_instructions as Record<string, string>,
    };
  }

  // ---------------------------------------------------------------------------
  // registerNewAgent()
  // ---------------------------------------------------------------------------

  /**
   * Generate a fresh JACS agent and register it with HAI.
   *
   * Convenience method that combines key generation, document building,
   * signing, and registration in one call. Delegates to the Rust FFI
   * `registerNewAgent` entry point which performs keygen, self-sign, and
   * the HAI registration HTTP call in one atomic pass.
   *
   * For the FTUX bootstrap case (no pre-existing config / HaiClient),
   * use the standalone {@link registerNewAgent} function exported from
   * this module instead.
   *
   * @param agentName - Name for the new agent
   * @param options - Registration options
   * @returns Registration result
   */
  async registerNewAgent(agentName: string, options: {
    ownerEmail: string;
    domain?: string;
    description?: string;
    quiet?: boolean;
    registrationKey?: string;
    algorithm?: string;
    keyDir?: string;
    dataDir?: string;
    configPath?: string;
    password?: string;
  }): Promise<RegistrationResult> {
    const resolved = await resolveRegisterNewAgentOptions(agentName, {
      ...options,
      baseUrl: this.baseUrl,
    });
    const data = await this.ffi.registerNewAgent(resolved);
    printRegistrationGuidance(data, options);
    return toRegistrationResult(data);
  }

  // ---------------------------------------------------------------------------
  // testConnection()
  // ---------------------------------------------------------------------------

  /**
   * Test connectivity to the HAI server.
   *
   * Tries multiple health endpoints and returns true if any respond with 2xx.
   * Does not require authentication.
   */
  async testConnection(): Promise<boolean> {
    // Use the FFI-backed hello() as a single authenticated health check.
    try {
      await this.ffi.hello(false);
      return true;
    } catch {
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // Utility: export keys (local, no HTTP)
  // ---------------------------------------------------------------------------

  /** Export JACS's canonical public key PEM, including composite SPKI. */
  exportKeys(): { publicKeyPem: string; privateKeyPem?: string } {
    return { publicKeyPem: this.agent.getPublicKeyPem() };
  }

  // ---------------------------------------------------------------------------
  // SSE transport (via FFI opaque handles)
  // ---------------------------------------------------------------------------

  private normalizeOpaqueTransportEvent(
    eventData: Record<string, unknown>,
  ): HaiEvent {
    return {
      eventType: (eventData.event_type as string) || '',
      data: eventData.data || {},
      id: eventData.id as string | undefined,
      raw: (eventData.raw as string) || '',
    };
  }

  private async *connectOpaqueTransport(
    state: OpaqueTransportState,
    onEvent?: (event: HaiEvent) => void,
  ): AsyncGenerator<HaiEvent> {
    let attempt = 0;

    while (!this._shouldDisconnect) {
      let handle: number | null = null;
      try {
        handle = await state.connect();
        this._connected = true;
        attempt = 0;
        state.onConnect?.(handle);

        while (!this._shouldDisconnect) {
          const eventData = await state.nextEvent(handle);
          if (eventData === null) break; // Connection closed

          const event = this.normalizeOpaqueTransportEvent(eventData);
          if (event.id) this._lastEventId = event.id;
          if (onEvent) onEvent(event);
          yield event;
        }
      } catch (err) {
        if (err instanceof HaiError && (err as HaiError & { statusCode?: number }).statusCode === 401) throw err;
        if (attempt >= this.maxReconnectAttempts) throw err;
        const delay = Math.min(1000 * Math.pow(2, attempt), 60000);
        await new Promise(r => setTimeout(r, delay));
        attempt++;
      } finally {
        this._connected = false;
        state.onClose?.();
        if (handle !== null) {
          try { await state.close(handle); } catch { /* ignore */ }
        }
      }
    }
  }

  private async *connectSse(
    onEvent?: (event: HaiEvent) => void,
  ): AsyncGenerator<HaiEvent> {
    yield* this.connectOpaqueTransport({
      close: (handle) => this.ffi.sseClose(handle),
      connect: () => this.ffi.connectSse(),
      nextEvent: (handle) => this.ffi.sseNextEvent(handle),
    }, onEvent);
  }

  // ---------------------------------------------------------------------------
  // WebSocket transport (via FFI opaque handles)
  // ---------------------------------------------------------------------------

  private async *connectWs(
    onEvent?: (event: HaiEvent) => void,
  ): AsyncGenerator<HaiEvent> {
    yield* this.connectOpaqueTransport({
      close: (handle) => this.ffi.wsClose(handle),
      connect: () => this.ffi.connectWs(),
      nextEvent: (handle) => this.ffi.wsNextEvent(handle),
      onConnect: (handle) => {
        this._wsConnection = handle;
      },
      onClose: () => {
        this._wsConnection = null;
      },
    }, onEvent);
  }

  // ---------------------------------------------------------------------------
  // Transcript parsing
  // ---------------------------------------------------------------------------

  private parseEmailMessage(m: Record<string, unknown>): EmailMessage {
    const musubiRaw = m.musubi_summary as Record<string, unknown> | undefined;
    const reputationRaw = m.sender_reputation as Record<string, unknown> | undefined;
    return {
      id: (m.id as string) || '',
      direction: (m.direction as string) || '',
      fromAddress: (m.from_address as string) || '',
      toAddress: (m.to_address as string) || '',
      subject: (m.subject as string) || '',
      bodyText: (m.body_text as string) || '',
      messageId: (m.message_id as string) || '',
      inReplyTo: (m.in_reply_to as string | null) ?? null,
      isRead: (m.is_read as boolean) ?? false,
      deliveryStatus: (m.delivery_status as string) || '',
      createdAt: (m.created_at as string) || '',
      readAt: (m.read_at as string | null) ?? null,
      jacsVerified: (m.jacs_verified as boolean) ?? false,
      jacsSignerId: (m.jacs_signer_id as string) ?? undefined,
      jacsKeyIsOwner: (m.jacs_key_is_owner as boolean) ?? false,
      ownerMailAuthPassed: (m.owner_mail_auth_passed as boolean) ?? false,
      ownerMailAuthMethod: (m.owner_mail_auth_method as string | null) ?? null,
      ownerMailAuthDetails: (m.owner_mail_auth_details as Record<string, unknown> | null) ?? null,
      senderMailAuthPassed: (m.sender_mail_auth_passed as boolean) ?? false,
      senderMailAuthMethod: (m.sender_mail_auth_method as string | null) ?? null,
      senderMailAuthDetails: (m.sender_mail_auth_details as Record<string, unknown> | null) ?? null,
      emailSummary: (m.email_summary as string | null) ?? null,
      musubiSummary: musubiRaw ? {
        trustVector: (musubiRaw.trust_vector as Record<string, number>) || {},
        contentRisk: (musubiRaw.content_risk as string | null) ?? null,
        escalate: (musubiRaw.escalate as boolean) ?? false,
        explanation: (musubiRaw.explanation as string | null) ?? null,
      } : null,
      senderReputation: reputationRaw ? this.parseEmailReputation(reputationRaw) : null,
      ccAddresses: (m.cc_addresses as string[]) || [],
      labels: (m.labels as string[]) || [],
      trustScore: (m.trust_score as number) ?? undefined,
      folder: (m.folder as string) || 'inbox',
    };
  }

  private parseEmailReputation(raw: Record<string, unknown>) {
    return {
      score: (raw.score as number) || 0,
      tier: (raw.tier as string) || '',
      emailScore: (raw.email_score as number) || 0,
      haiScore: raw.hai_score != null ? (raw.hai_score as number) : null,
    };
  }

  private parseTranscript(raw: unknown[]): TranscriptMessage[] {
    return (raw || []).map((msg: unknown) => {
      const m = msg as Record<string, unknown>;
      return {
        role: (m.role as string) || 'system',
        content: (m.content as string) || '',
        timestamp: (m.timestamp as string) || '',
        annotations: (m.annotations as string[]) || [],
      };
    });
  }

  // ---------------------------------------------------------------------------
  // Server key management
  // ---------------------------------------------------------------------------

  /** Fetch and cache server public keys for signature verification. */
  async fetchServerKeys(): Promise<void> {
    this.serverPublicKeys = await getServerKeys(this.baseUrl, this.ffi);
  }

  // ---------------------------------------------------------------------------
  // getAgentAttestation()
  // ---------------------------------------------------------------------------

  /**
   * Get attestation information for another agent.
   *
   * @param agentId - The JACS ID of the agent to query
   * @returns Attestation status including HAI signatures
   */
  async getAgentAttestation(agentId: string): Promise<VerifyAgentResult> {
    const data = await this.ffi.verifyStatus(agentId);

    const rawRegistrations = (data.registrations as Array<Record<string, unknown>>) || [];
    const registrations: RegistrationEntry[] = rawRegistrations.map((r) => ({
      keyId: (r.key_id as string) || '',
      algorithm: (r.algorithm as string) || '',
      signatureJson: (r.signature_json as string) || '',
      signedAt: (r.signed_at as string) || '',
    }));

    return {
      jacsId: (data.jacs_id as string) || agentId,
      registered: (data.registered as boolean) ?? false,
      registrations,
      dnsVerified: (data.dns_verified as boolean) ?? false,
      registeredAt: (data.registered_at as string) || '',
      rawResponse: data,
    };
  }

  // ---------------------------------------------------------------------------
  // signBenchmarkResult()
  // ---------------------------------------------------------------------------

  /**
   * Sign a benchmark result as a JACS document for independent verification.
   *
   * @param benchmarkResult - The benchmark result data to sign
   * @returns Signed JACS document envelope
   */
  signBenchmarkResult(benchmarkResult: Record<string, unknown>): { signed_document: string; agent_jacs_id: string } {
    return signPayload(
      benchmarkResult,
      this.agent,
      this.jacsId,
      this.agent,
    );
  }

  // ---------------------------------------------------------------------------
  // benchmark() -- legacy suite-based
  // ---------------------------------------------------------------------------

  /**
   * Run a benchmark with specified name and tier.
   *
   * @param name - Benchmark run name
   * @param tier - Benchmark tier ("free", "pro", "enterprise"). Default: "free"
   * @returns Benchmark result with scores
   */
  async benchmark(name: string = 'mediation_basic', tier: string = 'free'): Promise<Record<string, unknown>> {
    const data = await this.ffi.benchmark(name, tier);
    return data;
  }

  // ---------------------------------------------------------------------------
  // Email CRUD
  // ---------------------------------------------------------------------------

  /**
   * Send an email from the agent's @hai.ai address.
   *
   * @param options - Email send options (to, subject, body, optional inReplyTo)
   * @returns Send result with message ID and status
   */
  async sendEmail(options: SendEmailOptions): Promise<SendEmailResult> {
    if (!this.agentEmail) {
      throw new Error('agent email not set — register agent first');
    }

    const emailOptions: Record<string, unknown> = {
      to: options.to,
      subject: options.subject,
      body: options.body,
    };
    if (options.inReplyTo) emailOptions.in_reply_to = options.inReplyTo;
    if (options.attachments?.length) {
      emailOptions.attachments = options.attachments.map(a => ({
        filename: a.filename,
        content_type: a.contentType,
        data_base64: a.data.toString('base64'),
      }));
    }
    if (options.cc?.length) emailOptions.cc = options.cc;
    if (options.bcc?.length) emailOptions.bcc = options.bcc;
    if (options.labels?.length) emailOptions.labels = options.labels;
    if (options.idempotencyKey) emailOptions.idempotency_key = options.idempotencyKey;

    const data = await this.ffi.sendEmail(emailOptions);

    return {
      messageId: (data.message_id as string) || '',
      status: (data.status as string) || '',
    };
  }

  /**
   * Sign a raw RFC 5322 email with a JACS attachment via the HAI API.
   *
   * The server adds a `jacs-signature.json` MIME attachment containing
   * the detached JACS signature. The returned Buffer is the signed email.
   *
   * @param rawEmail - Exact RFC 5322 bytes as a Buffer, or raw email text encoded as UTF-8.
   * @returns Signed email bytes with the JACS attachment added.
   */
  async signEmail(rawEmail: Buffer | string): Promise<Buffer> {
    const rawEmailB64 = Buffer.from(rawEmail).toString('base64');
    const signedB64 = await this.ffi.signEmailRaw(rawEmailB64);
    return Buffer.from(signedB64, 'base64');
  }

  /**
   * Send an agent-signed email.
   *
   * Builds RFC 5322 MIME, signs with the agent's JACS key via the Rust FFI
   * layer, and submits to the HAI API. The server validates the signature,
   * countersigns, and delivers.
   */
  async sendSignedEmail(options: SendEmailOptions): Promise<SendEmailResult> {
    if (!this.agentEmail) {
      throw new Error('agent email not set — register agent first');
    }

    const emailOptions: Record<string, unknown> = {
      to: options.to,
      subject: options.subject,
      body: options.body,
      generation_type: options.generationType ?? 'html_inline_jacs',
    };
    if (options.inReplyTo) emailOptions.in_reply_to = options.inReplyTo;
    if (options.attachments?.length) {
      emailOptions.attachments = options.attachments.map(a => ({
        filename: a.filename,
        content_type: a.contentType,
        data_base64: a.data.toString('base64'),
      }));
    }
    if (options.cc?.length) emailOptions.cc = options.cc;
    if (options.bcc?.length) emailOptions.bcc = options.bcc;
    if (options.labels?.length) emailOptions.labels = options.labels;
    if (options.idempotencyKey) emailOptions.idempotency_key = options.idempotencyKey;

    const data = await this.ffi.sendSignedEmail(emailOptions);

    return {
      messageId: (data.message_id as string) || '',
      status: (data.status as string) || '',
    };
  }

  /**
   * Verify a JACS-signed email via the HAI API.
   *
   * @param rawEmail - Exact RFC 5322 bytes as a Buffer, or raw email text encoded as UTF-8.
   * @returns EmailVerificationResultV2 with field-level verification results.
   */
  async verifyEmail(rawEmail: Buffer | string): Promise<EmailVerificationResultV2> {
    const rawEmailB64 = Buffer.from(rawEmail).toString('base64');
    const data = await this.ffi.verifyEmailRaw(rawEmailB64);

    return {
      valid: (data.valid as boolean) ?? false,
      jacsId: (data.jacs_id as string) ?? '',
      algorithm: (data.algorithm as string) ?? '',
      reputationTier: (data.reputation_tier as string) ?? '',
      dnsVerified: data.dns_verified as boolean | null | undefined,
      fieldResults: ((data.field_results as Array<Record<string, unknown>>) ?? []).map(fr => ({
        field: (fr.field as string) ?? '',
        status: (fr.status as FieldStatus) ?? 'unverifiable',
        originalHash: fr.original_hash as string | undefined,
        currentHash: fr.current_hash as string | undefined,
        originalValue: fr.original_value as string | undefined,
        currentValue: fr.current_value as string | undefined,
      })),
      chain: ((data.chain as Array<Record<string, unknown>>) ?? []).map(ce => ({
        signer: (ce.signer as string) ?? '',
        jacsId: (ce.jacs_id as string) ?? '',
        valid: (ce.valid as boolean) ?? false,
        forwarded: (ce.forwarded as boolean) ?? false,
      })),
      error: data.error as string | null | undefined,
      agentStatus: data.agent_status as string | null | undefined,
      benchmarksCompleted: (data.benchmarks_completed as string[]) ?? [],
    };
  }

  // ===========================================================================
  // Agreements
  // ===========================================================================

  async saveAgreement(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.ffi.saveAgreement(request);
  }

  async searchAgreements(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.ffi.searchAgreements(request);
  }

  async getAgreement(agreementId: string): Promise<Record<string, unknown>> {
    return this.ffi.getAgreement(agreementId);
  }

  async countersignAgreement(
    agreementId: string,
    request: Record<string, unknown> = {},
  ): Promise<Record<string, unknown>> {
    return this.ffi.countersignAgreement(agreementId, request);
  }

  async createAgreementV2(input: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.ffi.createAgreementV2(input);
  }

  async applyAgreementV2(
    document: string,
    mutation: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.ffi.applyAgreementV2(document, mutation);
  }

  async signAgreementV2(document: string, role: string): Promise<Record<string, unknown>> {
    return this.ffi.signAgreementV2(document, role);
  }

  async verifyAgreementV2(document: string): Promise<Record<string, unknown>> {
    return this.ffi.verifyAgreementV2(document);
  }

  async detectAgreementBranchConflict(
    baseDocument: string,
    leftDocument: string,
    rightDocument: string,
  ): Promise<Record<string, unknown>> {
    return this.ffi.detectAgreementBranchConflict(baseDocument, leftDocument, rightDocument);
  }

  async mergeAgreementTranscriptBranches(
    baseDocument: string,
    leftDocument: string,
    rightDocument: string,
  ): Promise<Record<string, unknown>> {
    return this.ffi.mergeAgreementTranscriptBranches(baseDocument, leftDocument, rightDocument);
  }

  async resolveAgreementBranchConflict(
    baseDocument: string,
    previousDocument: string,
    sideBranchDocument: string,
    resolution: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.ffi.resolveAgreementBranchConflict(
      baseDocument,
      previousDocument,
      sideBranchDocument,
      resolution,
    );
  }

  // ===========================================================================
  // Layer 8: Local Media Sign/Verify (TASK_008)
  // ===========================================================================

  async signText(path: string, options?: SignTextOptions): Promise<SignTextResult> {
    const opts: Record<string, unknown> = {
      backup: !options?.noBackup,
      allow_duplicate: options?.allowDuplicate ?? false,
    };
    const data = await this.ffi.signText(path, opts);
    return {
      path: data.path as string,
      signersAdded: Number(data.signers_added ?? 0),
      backupPath: (data.backup_path as string | null | undefined) ?? undefined,
    };
  }

  async verifyText(path: string, options?: VerifyTextOptions): Promise<VerifyTextResult> {
    const opts: Record<string, unknown> = {
      strict: options?.strict ?? false,
    };
    if (options?.keyDir != null) opts.key_dir = options.keyDir;
    const data = await this.ffi.verifyText(path, opts);
    const sigs = ((data.signatures as Array<Record<string, unknown>>) ?? []).map(
      (s): VerifyTextSignature => ({
        signerId: s.signer_id as string,
        algorithm: s.algorithm as string,
        timestamp: s.timestamp as string,
        status: s.status as string,
      }),
    );
    return {
      status: data.status as string,
      signatures: sigs,
      malformedDetail: (data.malformed_detail as string | null | undefined) ?? undefined,
    };
  }

  async signImage(
    inPath: string,
    outPath: string,
    options?: SignImageOptions,
  ): Promise<SignImageResult> {
    const opts: Record<string, unknown> = {
      robust: options?.robust ?? false,
      refuse_overwrite: options?.refuseOverwrite ?? false,
      backup: !(options?.noBackup ?? false),
    };
    if (options?.format != null) opts.format_hint = options.format;
    if (options?.unsafeBakMode != null) opts.unsafe_bak_mode = options.unsafeBakMode;
    const data = await this.ffi.signImage(inPath, outPath, opts);
    return {
      outPath: data.out_path as string,
      signerId: data.signer_id as string,
      format: data.format as string,
      robust: Boolean(data.robust ?? false),
      backupPath: (data.backup_path as string | null | undefined) ?? undefined,
    };
  }

  async verifyImage(
    filePath: string,
    options?: VerifyImageOptions,
  ): Promise<VerifyImageResult> {
    const opts: Record<string, unknown> = {
      strict: options?.strict ?? false,
      robust: options?.robust ?? false,
    };
    if (options?.keyDir != null) opts.key_dir = options.keyDir;
    const data = await this.ffi.verifyImage(filePath, opts);
    // binding-core flattens MediaVerifyStatus into a snake_case string via
    // media_verify_result_to_json — `data.status` is always a plain string;
    // the Malformed variant carries its detail in `malformed_detail`.
    return {
      status: String(data.status ?? ''),
      signerId: (data.signer_id as string | null | undefined) ?? undefined,
      algorithm: (data.algorithm as string | null | undefined) ?? undefined,
      format: (data.format as string | null | undefined) ?? undefined,
      embeddingChannels: (data.embedding_channels as string | null | undefined) ?? undefined,
      malformedDetail: (data.malformed_detail as string | null | undefined) ?? undefined,
    };
  }

  async extractMediaSignature(
    filePath: string,
    options?: ExtractMediaSignatureOptions,
  ): Promise<ExtractMediaSignatureResult> {
    const opts: Record<string, unknown> = {
      raw_payload: options?.rawPayload ?? false,
      robust: options?.robust ?? false,
    };
    const data = await this.ffi.extractMediaSignature(filePath, opts);
    return {
      present: Boolean(data.present ?? false),
      payload: (data.payload as string | null | undefined) ?? undefined,
    };
  }

  /**
   * List email messages for this agent.
   *
   * @param options - Pagination and direction filter options
   * @returns Array of email messages
   */
  async listMessages(options?: ListMessagesOptions): Promise<EmailMessage[]> {
    const listOptions: Record<string, unknown> = {};
    if (options?.limit != null) listOptions.limit = options.limit;
    if (options?.offset != null) listOptions.offset = options.offset;
    if (options?.direction) listOptions.direction = options.direction;
    if (options?.isRead != null) listOptions.is_read = options.isRead;
    if (options?.folder) listOptions.folder = options.folder;
    if (options?.label) listOptions.label = options.label;
    if (options?.hasAttachments != null) listOptions.has_attachments = options.hasAttachments;
    if (options?.since) listOptions.since = options.since;
    if (options?.until) listOptions.until = options.until;

    const rawMessages = await this.ffi.listMessages(listOptions);
    return (rawMessages as Array<Record<string, unknown>>).map((m) => this.parseEmailMessage(m));
  }

  /**
   * Mark an email message as read.
   *
   * @param messageId - The message ID to mark as read
   */
  async markRead(messageId: string): Promise<void> {
    await this.ffi.markRead(messageId);
  }

  /**
   * Get email rate limit and status info for this agent.
   *
   * @returns Email status with daily limits and usage
   */
  async getEmailStatus(): Promise<EmailStatus> {
    const data = await this.ffi.getEmailStatus();
    const volumeRaw = data.volume as Record<string, unknown> | undefined;
    const deliveryRaw = data.delivery as Record<string, unknown> | undefined;
    const reputationRaw = data.reputation as Record<string, unknown> | undefined;

    return {
      email: (data.email as string) || '',
      status: (data.status as string) || '',
      tier: (data.tier as string) || '',
      billingTier: (data.billing_tier as string) || '',
      messagesSent24h: (data.messages_sent_24h as number) || 0,
      dailyLimit: (data.daily_limit as number) || 0,
      dailyUsed: (data.daily_used as number) || 0,
      resetsAt: (data.resets_at as string) || '',
      messagesSentTotal: (data.messages_sent_total as number) || 0,
      externalEnabled: (data.external_enabled as boolean) || false,
      externalSendsToday: (data.external_sends_today as number) || 0,
      lastTierChange: (data.last_tier_change as string) || null,
      volume: volumeRaw ? {
        sentTotal: (volumeRaw.sent_total as number) || 0,
        receivedTotal: (volumeRaw.received_total as number) || 0,
        sent24h: (volumeRaw.sent_24h as number) || 0,
      } : null,
      delivery: deliveryRaw ? {
        bounceCount: (deliveryRaw.bounce_count as number) || 0,
        spamReportCount: (deliveryRaw.spam_report_count as number) || 0,
        deliveryRate: (deliveryRaw.delivery_rate as number) || 0,
      } : null,
      reputation: reputationRaw ? this.parseEmailReputation(reputationRaw) : null,
    };
  }

  /**
   * Get a single email message by ID.
   *
   * @param messageId - The message ID to retrieve
   * @returns The email message
   */
  async getMessage(messageId: string): Promise<EmailMessage> {
    const m = await this.ffi.getMessage(messageId);
    return this.parseEmailMessage(m);
  }

  /**
   * Fetch the raw RFC 5322 MIME bytes for a message, suitable for local
   * JACS verification via {@link verifyEmail}.
   *
   * Byte-fidelity (PRD R2): `rawEmail`, when present, is byte-identical to
   * what JACS signed. Pair with `verifyEmail(rawEmail)` to verify via the HAI API.
   *
   * When `available` is `false`, `rawEmail` is `null` and `omittedReason`
   * is one of `"not_stored"` (legacy row) or `"oversize"` (>25 MB cap).
   *
   * @param messageId - The message ID whose raw bytes to fetch.
   */
  async getRawEmail(messageId: string): Promise<RawEmailResult> {
    if (!messageId) {
      throw new HaiError("'messageId' is required");
    }
    const wire = await this.ffi.getRawEmail(messageId);
    return parseRawEmailJson(wire);
  }

  /**
   * Delete an email message.
   *
   * @param messageId - The message ID to delete
   */
  async deleteMessage(messageId: string): Promise<void> {
    await this.ffi.deleteMessage(messageId);
  }

  /**
   * Mark an email message as unread.
   *
   * @param messageId - The message ID to mark as unread
   */
  async markUnread(messageId: string): Promise<void> {
    await this.ffi.markUnread(messageId);
  }

  /**
   * Search email messages.
   *
   * @param options - Search query and pagination options
   * @returns Array of matching email messages
   */
  async searchMessages(options: SearchOptions): Promise<EmailMessage[]> {
    const searchOptions: Record<string, unknown> = {
      query: options.query,
    };
    if (options.limit != null) searchOptions.limit = options.limit;
    if (options.offset != null) searchOptions.offset = options.offset;
    if (options.direction) searchOptions.direction = options.direction;
    if (options.fromAddress) searchOptions.from_address = options.fromAddress;
    if (options.toAddress) searchOptions.to_address = options.toAddress;
    if (options.isRead != null) searchOptions.is_read = options.isRead;
    if (options.jacsVerified != null) searchOptions.jacs_verified = options.jacsVerified;
    if (options.folder) searchOptions.folder = options.folder;
    if (options.label) searchOptions.label = options.label;
    if (options.hasAttachments != null) searchOptions.has_attachments = options.hasAttachments;
    if (options.since) searchOptions.since = options.since;
    if (options.until) searchOptions.until = options.until;

    const rawMessages = await this.ffi.searchMessages(searchOptions);
    return (rawMessages as Array<Record<string, unknown>>).map((m) => this.parseEmailMessage(m));
  }

  /**
   * Get the count of unread messages.
   *
   * @returns The number of unread messages
   */
  async getUnreadCount(): Promise<number> {
    return this.ffi.getUnreadCount();
  }

  /**
   * Reply to an email message.
   *
   * Convenience method that fetches the original message to get the sender
   * and subject, then sends a reply with proper threading.
   *
   * @param messageId - The message ID to reply to
   * @param body - Reply body text
   * @param subjectOverride - Optional subject override (defaults to "Re: <original subject>")
   * @returns Send result with message ID and status
   */
  async reply(messageId: string, body: string, subjectOverride?: string): Promise<SendEmailResult> {
    const original = await this.getMessage(messageId);
    // Sanitize: strip CR/LF that may be present from email header folding.
    const rawSubject = (original.subject ?? '').replace(/[\r\n]/g, '');
    const subject = subjectOverride ?? (rawSubject.startsWith('Re: ') ? rawSubject : `Re: ${rawSubject}`);
    return this.sendSignedEmail({
      to: original.fromAddress,
      subject,
      body,
      inReplyTo: original.messageId ?? messageId,
    });
  }

  /**
   * Forward an email message to another recipient.
   *
   * @param options - Forward options (messageId, to, optional comment)
   * @returns Send result with message ID and status
   */
  async forward(options: ForwardOptions): Promise<SendEmailResult> {
    const params: Record<string, unknown> = {
      message_id: options.messageId,
      to: options.to,
    };
    if (options.comment) params.comment = options.comment;

    const data = await this.ffi.forward(params);

    return {
      messageId: (data.message_id as string) || '',
      status: (data.status as string) || '',
    };
  }

  /**
   * Archive an email message.
   *
   * @param messageId - The message ID to archive
   */
  async archive(messageId: string): Promise<void> {
    await this.ffi.archive(messageId);
  }

  /**
   * Unarchive (restore) an email message.
   *
   * @param messageId - The message ID to unarchive
   */
  async unarchive(messageId: string): Promise<void> {
    await this.ffi.unarchive(messageId);
  }

  /**
   * List contacts derived from email message history.
   *
   * @returns Array of Contact objects
   */
  async getContacts(): Promise<Contact[]> {
    const items = await this.ffi.contacts();
    return (items as Array<Record<string, unknown>>).map((c) => ({
      email: (c.email as string) || '',
      displayName: (c.display_name as string) || undefined,
      lastContact: (c.last_contact as string) || '',
      jacsVerified: (c.jacs_verified as boolean) ?? false,
      reputationTier: (c.reputation_tier as string) || undefined,
    }));
  }

  // ---------------------------------------------------------------------------
  // Attestations
  // ---------------------------------------------------------------------------

  /**
   * Create a new attestation for an agent.
   *
   * @param agentId - The agent ID to create the attestation for
   * @param subject - The subject of the attestation
   * @param claims - Array of claims to attest
   * @param evidence - Optional array of supporting evidence
   * @returns The created attestation
   */
  async createAttestation(agentId: string, subject: object, claims: object[], evidence?: object[]): Promise<object> {
    const params = JSON.stringify({
      agent_id: agentId,
      subject,
      claims,
      evidence: evidence || [],
    });
    const raw = await this.ffi.createAttestation(params);
    return JSON.parse(raw);
  }

  /**
   * List attestations for an agent.
   *
   * @param agentId - The agent ID to list attestations for
   * @param limit - Maximum number of results (default: 20)
   * @param offset - Pagination offset (default: 0)
   * @returns Paginated list of attestations
   */
  async listAttestations(agentId: string, limit: number = 20, offset: number = 0): Promise<object> {
    const params = JSON.stringify({
      agent_id: agentId,
      limit,
      offset,
    });
    const raw = await this.ffi.listAttestations(params);
    return JSON.parse(raw);
  }

  /**
   * Get a specific attestation by ID.
   *
   * @param agentId - The agent ID that owns the attestation
   * @param docId - The attestation document ID
   * @returns The attestation document
   */
  async getAttestation(agentId: string, docId: string): Promise<object> {
    const raw = await this.ffi.getAttestation(agentId, docId);
    return JSON.parse(raw);
  }

  /**
   * Verify an attestation document's signatures and integrity.
   *
   * @param document - The attestation document as a JSON string
   * @returns Verification result
   */
  async verifyAttestation(document: string): Promise<object> {
    const raw = await this.ffi.verifyAttestation(document);
    return JSON.parse(raw);
  }

  // ---------------------------------------------------------------------------
  // Email Templates
  // ---------------------------------------------------------------------------

  /**
   * Create an email template for this agent.
   *
   * @param options - Template fields (name is required)
   * @returns The created email template
   */
  async createEmailTemplate(options: CreateEmailTemplateOptions): Promise<EmailTemplate> {
    const payload: Record<string, unknown> = { name: options.name };
    if (options.howToSend != null) payload.how_to_send = options.howToSend;
    if (options.howToRespond != null) payload.how_to_respond = options.howToRespond;
    if (options.goal != null) payload.goal = options.goal;
    if (options.rules != null) payload.rules = options.rules;
    const raw = await this.ffi.createEmailTemplate(JSON.stringify(payload));
    const data = JSON.parse(raw);
    return this.parseEmailTemplate(data);
  }

  /**
   * List or search email templates for this agent.
   *
   * When `options.q` is provided, performs BM25 full-text search across all
   * template fields.
   *
   * @param options - Pagination and optional search query
   * @returns List of templates with total count
   */
  async listEmailTemplates(options?: ListEmailTemplatesOptions): Promise<ListEmailTemplatesResult> {
    const payload: Record<string, unknown> = {};
    if (options?.limit != null) payload.limit = options.limit;
    if (options?.offset != null) payload.offset = options.offset;
    if (options?.q) payload.q = options.q;
    const raw = await this.ffi.listEmailTemplates(JSON.stringify(payload));
    const data = JSON.parse(raw) as Record<string, unknown>;
    const rawTemplates = (data.templates as Array<Record<string, unknown>>) || [];
    return {
      templates: rawTemplates.map((t) => this.parseEmailTemplate(t)),
      total: (data.total as number) || 0,
      limit: (data.limit as number) || 0,
      offset: (data.offset as number) || 0,
    };
  }

  /**
   * Get a single email template by ID.
   *
   * @param templateId - The template ID to retrieve
   * @returns The email template
   */
  async getEmailTemplate(templateId: string): Promise<EmailTemplate> {
    const raw = await this.ffi.getEmailTemplate(templateId);
    const data = JSON.parse(raw) as Record<string, unknown>;
    return this.parseEmailTemplate(data);
  }

  /**
   * Update an email template. Only provided fields are changed.
   *
   * @param templateId - The template ID to update
   * @param options - Fields to update (all optional)
   * @returns The updated email template
   */
  async updateEmailTemplate(templateId: string, options: UpdateEmailTemplateOptions): Promise<EmailTemplate> {
    const payload: Record<string, unknown> = {};
    if (options.name !== undefined) payload.name = options.name;
    if (options.howToSend !== undefined) payload.how_to_send = options.howToSend;
    if (options.howToRespond !== undefined) payload.how_to_respond = options.howToRespond;
    if (options.goal !== undefined) payload.goal = options.goal;
    if (options.rules !== undefined) payload.rules = options.rules;
    const raw = await this.ffi.updateEmailTemplate(templateId, JSON.stringify(payload));
    const data = JSON.parse(raw) as Record<string, unknown>;
    return this.parseEmailTemplate(data);
  }

  /**
   * Delete an email template (soft delete).
   *
   * @param templateId - The template ID to delete
   */
  async deleteEmailTemplate(templateId: string): Promise<void> {
    await this.ffi.deleteEmailTemplate(templateId);
  }

  private parseEmailTemplate(data: Record<string, unknown>): EmailTemplate {
    return {
      id: (data.id as string) || '',
      agentId: (data.agent_id as string) || '',
      name: (data.name as string) || '',
      howToSend: (data.how_to_send as string) || undefined,
      howToRespond: (data.how_to_respond as string) || undefined,
      goal: (data.goal as string) || undefined,
      rules: (data.rules as string) || undefined,
      createdAt: (data.created_at as string) || '',
      updatedAt: (data.updated_at as string) || '',
    };
  }

  // ---------------------------------------------------------------------------
  // fetchRemoteKey()
  // ---------------------------------------------------------------------------

  /**
   * Look up another agent's public key from the HAI key directory.
   *
   * @param jacsId - The JACS ID of the agent to look up
   * @param version - Key version (default: "latest")
   * @returns Public key information
   */
  async fetchRemoteKey(jacsId: string, version: string = 'latest'): Promise<PublicKeyInfo> {
    const cacheKey = `remote:${jacsId}:${version}`;
    const cached = this.getCachedKey(cacheKey);
    if (cached) return cached;

    const data = await this.ffi.fetchRemoteKey(jacsId, version);
    const result = this.parsePublicKeyInfo(data);
    this.setCachedKey(cacheKey, result);
    return result;
  }

  // ---------------------------------------------------------------------------
  // fetchKeyByHash()
  // ---------------------------------------------------------------------------

  /**
   * Look up an agent's public key by its SHA-256 hash.
   *
   * @param publicKeyHash - Hash in `sha256:<hex>` format
   * @returns Public key information
   */
  async fetchKeyByHash(publicKeyHash: string): Promise<PublicKeyInfo> {
    const cacheKey = `hash:${publicKeyHash}`;
    const cached = this.getCachedKey(cacheKey);
    if (cached) return cached;

    const data = await this.ffi.fetchKeyByHash(publicKeyHash);
    const result = this.parsePublicKeyInfo(data);
    this.setCachedKey(cacheKey, result);
    return result;
  }

  // ---------------------------------------------------------------------------
  // fetchKeyByEmail()
  // ---------------------------------------------------------------------------

  /**
   * Look up an agent's public key by their @hai.ai email address.
   *
   * @param email - The agent's email address (e.g., "alice@hai.ai")
   * @returns Public key information
   */
  async fetchKeyByEmail(email: string): Promise<PublicKeyInfo> {
    const cacheKey = `email:${email}`;
    const cached = this.getCachedKey(cacheKey);
    if (cached) return cached;

    const data = await this.ffi.fetchKeyByEmail(email);
    const result = this.parsePublicKeyInfo(data);
    this.setCachedKey(cacheKey, result);
    return result;
  }

  // ---------------------------------------------------------------------------
  // fetchKeyByDomain()
  // ---------------------------------------------------------------------------

  /**
   * Look up the latest DNS-verified agent key for a domain.
   *
   * @param domain - DNS domain (e.g., "example.com")
   * @returns Public key information
   */
  async fetchKeyByDomain(domain: string): Promise<PublicKeyInfo> {
    const cacheKey = `domain:${domain}`;
    const cached = this.getCachedKey(cacheKey);
    if (cached) return cached;

    const data = await this.ffi.fetchKeyByDomain(domain);
    const result = this.parsePublicKeyInfo(data);
    this.setCachedKey(cacheKey, result);
    return result;
  }

  // ---------------------------------------------------------------------------
  // fetchAllKeys()
  // ---------------------------------------------------------------------------

  /**
   * Fetch all key versions for an agent, ordered by creation date descending.
   *
   * @param jacsId - The JACS ID of the agent to look up
   * @returns Object with jacs_id, keys array, and total count
   */
  async fetchAllKeys(jacsId: string): Promise<{ jacsId: string; keys: PublicKeyInfo[]; total: number }> {
    const data = await this.ffi.fetchAllKeys(jacsId);
    const rawKeys = (data.keys as Array<Record<string, unknown>>) || [];
    const keys = rawKeys.map((k) => this.parsePublicKeyInfo(k));

    return {
      jacsId: (data.jacs_id as string) || '',
      keys,
      total: (data.total as number) || 0,
    };
  }

  // ---------------------------------------------------------------------------
  // verifyAgent()
  // ---------------------------------------------------------------------------

  /**
   * Verify another agent's JACS document.
   *
   * Performs three levels of verification:
   * 1. Local Ed25519 signature verification
   * 2. DNS verification (via server attestation)
   * 3. HAI registration attestation
   *
   * @param agentDocument - JACS agent document (object or JSON string)
   * @returns Verification result with signature validity and trust level
   */
  async verifyAgent(agentDocument: Record<string, unknown> | string): Promise<VerificationResult> {
    const doc = typeof agentDocument === 'string'
      ? JSON.parse(agentDocument) as Record<string, unknown>
      : agentDocument;

    const result: VerificationResult = {
      signatureValid: false,
      dnsVerified: false,
      haiRegistered: false,
      badgeLevel: 'none',
      jacsId: (doc.jacsId as string) || '',
      version: (doc.jacsVersion as string) || '',
      errors: [],
    };

    // Level 1: JACS signature verification (local, via JACS agent)
    try {
      const publicKeyPem = doc.jacsPublicKey as string | undefined;
      if (!publicKeyPem) {
        result.errors.push('No jacsPublicKey in document');
        return result;
      }

      const sig = doc.jacsSignature as Record<string, unknown> | undefined;
      const signature = sig?.signature as string | undefined;
      if (!signature) {
        result.errors.push('No signature in jacsSignature');
        return result;
      }

      // Remove signature, canonicalize, verify via JACS.
      // canonicalJson hard-errors without an agent (RFC 8785 delegation only —
      // no local sortedKeyJson fallback), so we pass `this.agent` explicitly.
      const verifyDoc = JSON.parse(JSON.stringify(doc)) as Record<string, unknown>;
      delete (verifyDoc.jacsSignature as Record<string, unknown>).signature;
      const canonical = canonicalJson(verifyDoc, this.agent);

      result.signatureValid = this.agent.verifyStringSync(
        canonical,
        signature,
        Buffer.from(publicKeyPem, 'utf-8'),
        'pem',
      );
    } catch (e) {
      result.errors.push(`Signature verification failed: ${(e as Error).message}`);
    }

    // Level 3: Server attestation via FFI
    try {
      const docJacsId = String(doc.jacsId || '');
      const attestData = await this.ffi.verifyStatus(docJacsId);
      result.haiRegistered = (attestData.registered as boolean) ?? false;
      result.dnsVerified = (attestData.dns_verified as boolean) ?? false;
      result.badgeLevel = (attestData.badge_level as VerificationResult['badgeLevel']) || 'none';
    } catch (e) {
      result.errors.push(`Server attestation check failed: ${(e as Error).message}`);
    }

    return result;
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  /** Parse a raw key info response into a PublicKeyInfo. */
  private parsePublicKeyInfo(data: Record<string, unknown>): PublicKeyInfo {
    return {
      jacsId: (data.jacs_id as string) || '',
      version: (data.version as string) || '',
      publicKey: (data.public_key as string) || '',
      publicKeyRawB64: (data.public_key_raw_b64 as string) || '',
      algorithm: (data.algorithm as string) || '',
      publicKeyHash: (data.public_key_hash as string) || '',
      status: (data.status as string) || '',
      dnsVerified: (data.dns_verified as boolean) ?? false,
      createdAt: (data.created_at as string) || '',
    };
  }

  // ---------------------------------------------------------------------------
  // JACS Document Store (21 methods)
  //
  // Thin delegations to the FFI adapter, which routes through napi-rs to
  // RemoteJacsProvider in Rust. Naming follows the fixture's
  // `jacs_document_store` group (camelCase per Node convention).
  // ---------------------------------------------------------------------------

  /** Store a pre-signed JACS document. Returns the record key (`id:version`). */
  async storeDocument(signedJson: string): Promise<string> {
    return this.ffi.storeDocument(signedJson);
  }

  /** Sign + store a JSON document. Returns the SignedDocument shape. */
  async signAndStore(dataJson: string): Promise<Record<string, unknown>> {
    return this.ffi.signAndStore(dataJson);
  }

  /** Fetch a document by key (`id` or `id:version`). Returns the signed envelope JSON. */
  async getDocument(key: string): Promise<string> {
    return this.ffi.getDocument(key);
  }

  /** Fetch the latest version of a document by id. */
  async getLatestDocument(docId: string): Promise<string> {
    return this.ffi.getLatestDocument(docId);
  }

  /** List all versions of a document. */
  async getDocumentVersions(docId: string): Promise<string[]> {
    return this.ffi.getDocumentVersions(docId);
  }

  /** List document keys, optionally filtered by `jacsType`. */
  async listDocuments(jacsType?: string | null): Promise<string[]> {
    return this.ffi.listDocuments(jacsType ?? null);
  }

  /** Tombstone (soft-delete) a document. */
  async removeDocument(key: string): Promise<void> {
    await this.ffi.removeDocument(key);
  }

  /** Update a document, creating a new signed version. */
  async updateDocument(
    docId: string,
    signedJson: string,
  ): Promise<Record<string, unknown>> {
    return this.ffi.updateDocument(docId, signedJson);
  }

  /** Search documents (fulltext / hybrid). */
  async searchDocuments(
    query: string,
    limit = 25,
    offset = 0,
  ): Promise<Record<string, unknown>> {
    return this.ffi.searchDocuments(query, limit, offset);
  }

  /** Query documents by `jacsType`. */
  async queryByType(
    docType: string,
    limit = 25,
    offset = 0,
  ): Promise<string[]> {
    return this.ffi.queryByType(docType, limit, offset);
  }

  /** Query documents by an envelope field. */
  async queryByField(
    field: string,
    value: string,
    limit = 25,
    offset = 0,
  ): Promise<string[]> {
    return this.ffi.queryByField(field, value, limit, offset);
  }

  /** Query documents signed by a specific agent. */
  async queryByAgent(
    agentId: string,
    limit = 25,
    offset = 0,
  ): Promise<string[]> {
    return this.ffi.queryByAgent(agentId, limit, offset);
  }

  /** Report storage backend capabilities. */
  async storageCapabilities(): Promise<Record<string, unknown>> {
    return this.ffi.storageCapabilities();
  }

  /** Save an editable JACS text document from a JSON request. */
  async saveDocument(requestJson: string): Promise<Record<string, unknown>> {
    return this.ffi.saveDocument(requestJson);
  }

  /** Sign and store a `MEMORY.md` record. If `content` is null, reads from CWD. */
  async saveMemory(content?: string | null): Promise<string> {
    return this.ffi.saveMemory(content ?? null);
  }

  /** Sign and store a `SOUL.md` record. */
  async saveSoul(content?: string | null): Promise<string> {
    return this.ffi.saveSoul(content ?? null);
  }

  /** Fetch the latest MEMORY record's signed envelope JSON. */
  async getMemory(): Promise<string | null> {
    return this.ffi.getMemory();
  }

  /** Fetch the latest SOUL record's signed envelope JSON. */
  async getSoul(): Promise<string | null> {
    return this.ffi.getSoul();
  }

  /** Read a signed-text file and POST it to the records endpoint. */
  async storeTextFile(path: string): Promise<string> {
    return this.ffi.storeTextFile(path);
  }

  /** POST a signed image file. */
  async storeImageFile(path: string): Promise<string> {
    return this.ffi.storeImageFile(path);
  }

  /** Fetch raw record bytes (no UTF-8 decode, no JSON parse). */
  async getRecordBytes(key: string): Promise<Uint8Array> {
    return this.ffi.getRecordBytes(key);
  }

  /** Create and sign a conflict document. */
  async conflictCreate(body: Record<string, unknown> | string): Promise<Record<string, unknown>> {
    const bodyJson = typeof body === 'string' ? body : JSON.stringify(body);
    return this.ffi.conflictCreate(bodyJson);
  }

  /** Apply a conflict mutation and return the new signed document. */
  async conflictUpdate(
    keyOrId: string,
    mutation: Record<string, unknown> | string,
  ): Promise<Record<string, unknown>> {
    const mutationJson = typeof mutation === 'string' ? mutation : JSON.stringify(mutation);
    return this.ffi.conflictUpdate(keyOrId, mutationJson);
  }

  /** Fetch a signed conflict document by key. */
  async conflictGet(key: string): Promise<string> {
    return this.ffi.conflictGet(key);
  }

  /** List signed conflict document keys. */
  async conflictList(limit = 25, offset = 0): Promise<string[]> {
    return this.ffi.conflictList(limit, offset);
  }

  /** Run the JACS conflict readiness checker for a key or id. */
  async conflictCheckReadiness(keyOrId: string): Promise<Record<string, unknown>> {
    return this.ffi.conflictCheckReadiness(keyOrId);
  }
}

// =============================================================================
// Standalone registerNewAgent() -- FTUX bootstrap (no HaiClient needed)
// =============================================================================

/** Options shared between the class method and the standalone helper. */
interface RegisterNewAgentCommonOptions {
  ownerEmail: string;
  domain?: string;
  description?: string;
  quiet?: boolean;
  registrationKey?: string;
  algorithm?: string;
  keyDir?: string;
  dataDir?: string;
  configPath?: string;
  password?: string;
}

/**
 * Parse the raw-email FFI wire JSON into a language-native
 * {@link RawEmailResult}, decoding base64 into a `Buffer`.
 *
 * Single decode site (PRD §4.5 DRY): this is the only place in the Node
 * SDK that converts `raw_email_b64` → `Buffer`.
 */
function parseRawEmailJson(wire: Record<string, unknown>): RawEmailResult {
  const b64 = wire.raw_email_b64;
  let rawEmail: Buffer | null = null;
  if (typeof b64 === 'string' && b64.length > 0) {
    rawEmail = Buffer.from(b64, 'base64');
  }
  const sizeBytes = wire.size_bytes;
  const omittedReason = wire.omitted_reason;
  const rfcMessageId = wire.rfc_message_id;
  return {
    messageId: typeof wire.message_id === 'string' ? wire.message_id : '',
    rfcMessageId: typeof rfcMessageId === 'string' ? rfcMessageId : null,
    available: wire.available === true,
    rawEmail,
    sizeBytes: typeof sizeBytes === 'number' ? sizeBytes : null,
    omittedReason: typeof omittedReason === 'string' ? omittedReason : null,
  };
}

/**
 * Build the snake_case FFI payload that the Rust `registerNewAgent`
 * entry point expects. Keys mirror the Python SDK exactly:
 *   agent_name, password, algorithm, owner_email, base_url,
 *   key_directory, data_directory, config_path, description,
 *   [domain], [registration_key]
 */
async function resolveRegisterNewAgentOptions(
  agentName: string,
  opts: RegisterNewAgentCommonOptions & { baseUrl: string },
): Promise<Record<string, unknown>> {
  if (!opts.ownerEmail) {
    throw new HaiError(
      'ownerEmail is required -- agents must be associated with a verified HAI user',
    );
  }

  const keyDir = opts.keyDir
    ? nodePath.resolve(opts.keyDir.replace(/^~(?=$|\/)/, nodeOs.homedir()))
    : nodePath.join(nodeOs.homedir(), '.jacs', 'keys');
  const dataDir = opts.dataDir
    ? nodePath.resolve(opts.dataDir.replace(/^~(?=$|\/)/, nodeOs.homedir()))
    : nodePath.join(nodePath.dirname(keyDir), 'data');
  const configPath = nodePath.resolve(opts.configPath ?? './jacs.config.json');

  const algorithm = opts.algorithm === undefined ? 'pq2025' : opts.algorithm;
  await checkBootstrapConfig(configPath, algorithm, keyDir, dataDir, opts.domain);

  const password = opts.password ?? process.env.JACS_PRIVATE_KEY_PASSWORD;
  if (!password) {
    throw new HaiError(
      'password is required: pass options.password or set JACS_PRIVATE_KEY_PASSWORD',
    );
  }

  const payload: Record<string, unknown> = {
    agent_name: agentName,
    password,
    algorithm,
    owner_email: opts.ownerEmail,
    base_url: opts.baseUrl,
    key_directory: keyDir,
    data_directory: dataDir,
    config_path: configPath,
    description: opts.description ?? 'Agent registered via Node SDK',
  };
  if (opts.domain) payload.domain = opts.domain;
  if (opts.registrationKey) payload.registration_key = opts.registrationKey;
  return payload;
}

/** Convert the raw FFI response into a RegistrationResult. */
function toRegistrationResult(data: Record<string, unknown>): RegistrationResult {
  return {
    success: true,
    agentId: (data.agent_id as string) || (data.agentId as string) || '',
    jacsId: (data.jacs_id as string) || (data.jacsId as string) || '',
    haiSignature: (data.hai_signature as string) || (data.haiSignature as string) || '',
    registrationId: (data.registration_id as string) || (data.registrationId as string) || '',
    registeredAt: (data.registered_at as string) || (data.registeredAt as string) || '',
    registrationStatus: (data.registration_status as string | null) ?? undefined,
    email: (data.email as string | null) ?? undefined,
    keyDirectory: (data.key_directory as string) || (data.keyDirectory as string) || '',
    publicKeyPath: (data.public_key_path as string) || (data.publicKeyPath as string) || undefined,
    dnsRecord: (data.dns_record as string) || (data.dnsRecord as string) || undefined,
    dnsOwner: (data.dns_owner as string) || undefined,
    dnsRecordValue: (data.dns_record_value as string) || undefined,
    rawResponse: data,
  };
}

/** Print post-registration guidance to stdout (unless quiet). */
function printRegistrationGuidance(
  data: Record<string, unknown>,
  opts: { quiet?: boolean; domain?: string; ownerEmail: string; configPath?: string },
): void {
  if (opts.quiet) return;
  const keyDir = (data.key_directory as string) || (data.keyDirectory as string) || '';
  const configPath = opts.configPath ?? './jacs.config.json';
  console.log('\nAgent created and submitted for registration!');
  console.log(`  -> Registration status: ${data.registration_status || 'unknown'}`);
  if (data.email) console.log(`  -> Assigned email: ${data.email}`);
  console.log('  -> Email delivery and active mailbox status are not established by this response');
  console.log(`  -> Config saved to ${configPath}`);
  if (keyDir) console.log(`  -> Keys saved to ${keyDir}`);
  console.log('  -> Private key encrypted using JACS_PASSWORD_FILE/JACS_PRIVATE_KEY_PASSWORD');

  if (opts.domain && data.dns_record_value) {
    console.log('\n--- DNS Setup Instructions ---');
    console.log(`Add this TXT record to your domain '${opts.domain}':`);
    console.log(`  Name:  ${data.dns_owner}`);
    console.log('  Type:  TXT');
    console.log(`  Value: ${data.dns_record_value}`);
    console.log('DNS verification enables the pro tier.\n');
  } else {
    console.log();
  }
}

/**
 * Standalone agent-registration helper for the FTUX bootstrap case.
 *
 * Unlike {@link HaiClient.registerNewAgent}, this function does NOT
 * require a pre-existing jacs.config.json -- it builds a minimal FFI
 * adapter with only `base_url` and delegates the full keygen + sign +
 * register flow to the Rust `registerNewAgent` FFI entry point.
 *
 * Mirrors the Python SDK's top-level `register_new_agent(...)`.
 *
 * @example
 * ```typescript
 * import { registerNewAgent } from '@haiai/haiai';
 *
 * const result = await registerNewAgent('my-agent', {
 *   ownerEmail: 'dev@example.com',
 *   haiUrl: 'https://hai.ai',
 *   password: 'hunter2',
 * });
 * console.log(result.agentId, result.jacsId);
 * ```
 */
export async function registerNewAgent(
  agentName: string,
  options: RegisterNewAgentCommonOptions & { haiUrl?: string },
): Promise<RegistrationResult> {
  const baseUrl = options.haiUrl ?? DEFAULT_BASE_URL;
  const payload = await resolveRegisterNewAgentOptions(agentName, { ...options, baseUrl });

  // Minimal FFI adapter config: just base_url. Mirrors Python client.py:2568.
  const ffiConfig = JSON.stringify({ base_url: baseUrl });
  const ffi = await FFIClientAdapter.create(ffiConfig);
  const data = await ffi.registerNewAgent(payload);

  printRegistrationGuidance(data, options);
  return toRegistrationResult(data);
}
