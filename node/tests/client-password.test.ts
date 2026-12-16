import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

// Track call order across mock methods
let callOrder: string[];

vi.mock('@hai.ai/jacs', () => {
  class MockJacsAgent {
    setPrivateKeyPassword(pw: string) {
      callOrder.push(`setPrivateKeyPassword:${pw}`);
    }
    async load(_configPath: string) {
      callOrder.push('load');
    }
    exportAgent() {
      return JSON.stringify({ jacsId: 'fixture', jacsVersion: 'v1' });
    }
    getPublicKeyPem() {
      return 'loaded JACS public key';
    }
  }
  return {
    JacsAgent: MockJacsAgent,
    createAgentSync: vi.fn(),
    verifyDocumentStandalone: vi.fn(),
    hashString: vi.fn(),
  };
});

describe('HaiClient.create password option', () => {
  let tmpDir: string;
  let configPath: string;

  beforeEach(async () => {
    callOrder = [];
    tmpDir = await mkdtemp(join(tmpdir(), 'haiai-pw-test-'));
    const keyDir = join(tmpDir, 'keys');
    await mkdir(keyDir, { recursive: true });
    configPath = join(tmpDir, 'jacs.config.json');
    await writeFile(configPath, JSON.stringify({
      jacsAgentName: 'pw-test-agent',
      jacsAgentVersion: '1.0.0',
      jacsKeyDir: './keys',
    }));
  });

  afterEach(async () => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    await rm(tmpDir, { recursive: true, force: true });
  });

  it('preserves legacy registration delegation without comparing a semver to a key version', async () => {
    const { HaiClient } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const client = await HaiClient.create({ configPath });
    const register = vi.fn(async () => ({ jacs_id: 'fixture' }));
    client._setFFIAdapter(createMockFFI({ register }));
    await client.register();
    expect(register).toHaveBeenCalledWith({});
  });

  it('rejects blank explicit registration JSON before calling the native signer', async () => {
    const { HaiClient } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const client = await HaiClient.create({ configPath });
    const register = vi.fn(async () => ({}));
    client._setFFIAdapter(createMockFFI({ register }));
    for (const agentJson of ['', '  ', '\n']) {
      await expect(client.register({ agentJson })).rejects.toThrow(/agentJson/);
    }
    expect(register).not.toHaveBeenCalled();
  });

  it('checks all identity overrides before a native rotation or bootstrap can commit', async () => {
    const { HaiClient, HYBRID_ALGORITHM, registerNewAgent } = await import('../src/client.js');
    const { FFIClientAdapter } = await import('../src/ffi-client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const config = {
      jacs_agent_id_and_version: 'fixture:v1', jacs_agent_key_algorithm: 'pq2025',
      jacs_key_directory: './keys', jacs_data_directory: './data',
    };
    await writeFile(configPath, JSON.stringify(config));
    const client = await HaiClient.create({ configPath });
    const rotateKeys = vi.fn(async () => ({}));
    const register = vi.fn(async () => ({}));
    const ffi = createMockFFI({ rotateKeys, registerNewAgent: register });
    const create = vi.spyOn(FFIClientAdapter, 'create').mockResolvedValue(ffi);
    client._setFFIAdapter(ffi);
    const opts = {
      ownerEmail: 'owner@example.test', quiet: true, password: 'synthetic-password',
      keyDir: join(tmpDir, 'keys'), dataDir: join(tmpDir, 'data'), configPath, algorithm: HYBRID_ALGORITHM,
    };
    for (const [key, value] of Object.entries({
      JACS_AGENT_ID_AND_VERSION: 'fixture:v1', JACS_AGENT_KEY_ALGORITHM: 'pq2025',
      JACS_KEY_DIRECTORY: 'other', JACS_DATA_DIRECTORY: 'other',
      JACS_AGENT_PRIVATE_KEY_FILENAME: 'other', JACS_AGENT_PUBLIC_KEY_FILENAME: 'other',
      JACS_DEFAULT_STORAGE: 'other', JACS_AGENT_DOMAIN: 'other.example',
      JACS_DNS_REQUIRED: '1', JACS_DNS_STRICT: 'TrUe',
    })) {
      vi.stubEnv(key, value);
      await expect(client.rotateKeys({ algorithm: HYBRID_ALGORITHM })).rejects.toThrow(key);
      await expect(client.registerNewAgent('new', opts)).rejects.toThrow(key);
      await expect(registerNewAgent('new', opts)).rejects.toThrow(key);
      expect(process.env[key]).toBe(value);
      vi.unstubAllEnvs();
    }
    await writeFile(configPath, JSON.stringify({ ...config, jacs_agent_id_and_version: 'fixture:v2' }));
    await expect(client.rotateKeys()).rejects.toThrow('Saved JACS identity changed');
    expect(rotateKeys).not.toHaveBeenCalled();
    expect(register).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
    expect(client.exportKeys().publicKeyPem).toBe('loaded JACS public key');
  });

  it('preflights DNS using the effective domain without blocking domainless optional validation', async () => {
    const { HaiClient, registerNewAgent } = await import('../src/client.js');
    const { FFIClientAdapter } = await import('../src/ffi-client.js');
    const { JacsAgent } = await import('@hai.ai/jacs');
    const { createMockFFI } = await import('./ffi-mock.js');
    const client = await HaiClient.create({ configPath });
    const rotateKeys = vi.fn(async () => { throw new Error('native rotation reached'); });
    const register = vi.fn(async () => ({ agent_id: 'registered' }));
    const ffi = createMockFFI({ rotateKeys, registerNewAgent: register });
    const create = vi.spyOn(FFIClientAdapter, 'create').mockResolvedValue(ffi);
    client._setFFIAdapter(ffi);
    const options = { configPath, ownerEmail: 'owner@example.test', quiet: true, password: 'synthetic-password' };
    vi.stubEnv('JACS_DNS_STRICT', 'false');
    vi.stubEnv('JACS_DNS_REQUIRED', '0');
    vi.stubEnv('JACS_DNS_VALIDATE', 'TrUe');
    const withDomain = { ...options, domain: 'requested.example' };
    await expect(registerNewAgent('new', withDomain)).rejects.toThrow('JACS_DNS_VALIDATE');
    await expect(client.registerNewAgent('new', withDomain)).rejects.toThrow('JACS_DNS_VALIDATE');
    expect(create).not.toHaveBeenCalled();
    expect(register).not.toHaveBeenCalled();
    await client.registerNewAgent('new', options);
    await expect(client.rotateKeys()).rejects.toThrow('native rotation reached');

    await writeFile(configPath, JSON.stringify({ jacs_agent_domain: 'retained.example' }));
    await expect(client.rotateKeys()).rejects.toThrow('JACS_DNS_VALIDATE');
    await expect(client.registerNewAgent('new', options)).rejects.toThrow('JACS_DNS_VALIDATE');
    vi.stubEnv('JACS_DNS_VALIDATE', 'false');
    vi.stubEnv('JACS_AGENT_DOMAIN', 'requested.example');
    await expect(client.registerNewAgent('new', withDomain)).rejects.toThrow('JACS_AGENT_DOMAIN');
    vi.stubEnv('JACS_AGENT_DOMAIN', 'retained.example');
    await client.registerNewAgent('new', withDomain);
    expect(register).toHaveBeenCalledTimes(2);

    vi.spyOn(JacsAgent.prototype, 'exportAgent').mockReturnValue(JSON.stringify({
      jacsId: 'fixture', jacsVersion: 'v1', jacsAgentDomain: 'signed.example',
    }));
    await expect(client.rotateKeys()).rejects.toThrow('JACS_AGENT_DOMAIN');
    vi.stubEnv('JACS_AGENT_DOMAIN', 'signed.example');
    await expect(client.rotateKeys()).rejects.toThrow('native rotation reached');
    vi.stubEnv('JACS_DNS_VALIDATE', '1');
    await expect(client.rotateKeys()).rejects.toThrow('JACS_DNS_VALIDATE');
    expect(rotateKeys).toHaveBeenCalledTimes(2);
  });

  it('accepts equivalent filesystem paths and remote document storage at bootstrap', async () => {
    const { HaiClient, HYBRID_ALGORITHM } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const client = await HaiClient.create({ configPath });
    const register = vi.fn(async () => ({ agent_id: 'registered' }));
    client._setFFIAdapter(createMockFFI({ registerNewAgent: register }));
    await writeFile(configPath, JSON.stringify({
      jacs_key_directory: './keys', jacs_data_directory: './data',
      jacs_agent_public_key_filename: 'existing-public.pem',
    }));
    vi.stubEnv('JACS_AGENT_PUBLIC_KEY_FILENAME', 'existing-public.pem');
    vi.stubEnv('JACS_AGENT_KEY_ALGORITHM', HYBRID_ALGORITHM);
    vi.stubEnv('JACS_KEY_DIRECTORY', './keys');
    vi.stubEnv('JACS_DATA_DIRECTORY', './data');
    vi.stubEnv('JACS_DEFAULT_STORAGE', 'remote');
    await client.registerNewAgent('new', {
      ownerEmail: 'owner@example.test', quiet: true, password: 'synthetic-password',
      keyDir: join(tmpDir, 'new-keys'), dataDir: join(tmpDir, 'new-data'), configPath, algorithm: HYBRID_ALGORITHM,
    });
    expect(register).toHaveBeenCalledOnce();
  });

  it('blocks local signing after malformed, stale or substituted rotation replies', async () => {
    const { HaiClient } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const signed = {
      jacsId: 'fixture', jacsVersion: 'v2', jacsPreviousVersion: 'v1',
      jacsSignature: { signingAlgorithm: 'pq2025', publicKeyHash: 'hash' },
    };
    const complete = {
      jacs_id: 'fixture', old_version: 'v1', new_version: 'v2',
      new_public_key_hash: 'hash', registered_with_hai: false, signed_agent_json: JSON.stringify(signed),
    };
    for (const changes of [
      { new_version: undefined }, { new_version: '' }, { new_version: ' ' }, { new_version: 'v1' },
      { old_version: 'other' }, { jacs_id: 'other' }, { new_public_key_hash: 'other' },
      { registered_with_hai: null }, { signed_agent_json: '' }, { signed_agent_json: '{' },
      { signed_agent_json: JSON.stringify({ ...signed, jacsPreviousVersion: 'other' }) },
      {}, // The mock loader still exposes the previous signer.
    ]) {
      const client = await HaiClient.create({ configPath });
      const rotateKeys = vi.fn(async () => ({ ...complete, ...changes }));
      client._setFFIAdapter(createMockFFI({ rotateKeys }));
      await expect(client.rotateKeys({ algorithm: 'pq2025' })).rejects.toThrow(/rotation result/);
      expect(() => client.exportKeys()).toThrow(/unavailable after rotation/);
      expect(() => client.signMessage('message')).toThrow(/unavailable after rotation/);
    }
  });

  it('blocks exports when the loaded key does not match a committed hybrid rotation', async () => {
    const { HaiClient, HYBRID_ALGORITHM } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    const client = await HaiClient.create({ configPath });
    const rotateKeys = vi.fn(async () => ({ jacs_id: 'fixture', new_version: 'v2' }));
    client._setFFIAdapter(createMockFFI({ rotateKeys }));
    await expect(client.rotateKeys({ algorithm: HYBRID_ALGORITHM })).rejects.toThrow(/rotation result/);
    expect(rotateKeys).toHaveBeenCalledWith({ algorithm: HYBRID_ALGORITHM });
    expect(() => client.exportKeys()).toThrow(/unavailable after rotation/);
  });

  it('exports the loaded signed identity and JACS key together for enrollment', async () => {
    const { HaiClient, HYBRID_ALGORITHM } = await import('../src/client.js');
    const { createMockFFI } = await import('./ffi-mock.js');
    await writeFile(configPath, JSON.stringify({
      jacs_agent_id_and_version: 'fixture:v1',
      jacs_agent_key_algorithm: HYBRID_ALGORITHM,
      jacs_key_directory: './keys',
    }));
    const client = await HaiClient.create({ configPath });
    expect(client.exportKeys().publicKeyPem).toBe('loaded JACS public key');
    const register = vi.fn(async () => ({ agent_id: 'registered', jacs_id: 'fixture' }));
    client._setFFIAdapter(createMockFFI({ register }));
    await client.register();
    expect(register).toHaveBeenCalledWith({
      agent_json: JSON.stringify({ jacsId: 'fixture', jacsVersion: 'v1' }),
      public_key_pem: 'loaded JACS public key',
    });
    await expect(client.register({ publicKeyPem: 'wrong key' })).rejects.toThrow(/loaded JACS key/);
    expect(register).toHaveBeenCalledOnce();
  });

  it('passes password to agent via setPrivateKeyPassword before load', async () => {
    const { HaiClient } = await import('../src/client.js');

    await HaiClient.create({
      configPath,
      password: 'test-secret-pw',
    });

    expect(callOrder).toEqual([
      'setPrivateKeyPassword:test-secret-pw',
      'load',
    ]);
  });

  it('does not call setPrivateKeyPassword when password is undefined', async () => {
    const { HaiClient } = await import('../src/client.js');

    await HaiClient.create({ configPath });

    expect(callOrder).toEqual(['load']);
  });

  it('calls setPrivateKeyPassword even for empty string (null-check, not truthiness)', async () => {
    const { HaiClient } = await import('../src/client.js');

    await HaiClient.create({
      configPath,
      password: '',
    });

    expect(callOrder).toEqual([
      'setPrivateKeyPassword:',
      'load',
    ]);
  });
});
