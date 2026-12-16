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
