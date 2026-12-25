import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HaiClient, registerNewAgent } from '../src/client.js';
import { FFIClientAdapter } from '../src/ffi-client.js';
import { generateTestKeypair as generateKeypair } from './setup.js';
import { createMockFFI } from './ffi-mock.js';

describe('client register bootstrap', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('registerNewAgent works without loading jacs.config.json', async () => {
    const bootstrap = generateKeypair();
    const client = await HaiClient.fromCredentials(
      'bootstrap-agent',
      bootstrap.privateKeyPem,
      { url: 'https://hai.example', privateKeyPassphrase: 'keygen-password' },
    );

    const registerMock = vi.fn(async (options: Record<string, unknown>) => {
      expect(options.owner_email).toBe('owner@hai.ai');
      expect(options.domain).toBe('agent.example');
      return {
        agent_id: 'agent-123',
        jacs_id: 'agent-name',
        registration_id: 'reg-1',
        registered_at: '2026-01-01T00:00:00Z',
      };
    });
    client._setFFIAdapter(createMockFFI({ registerNewAgent: registerMock }));

    const result = await client.registerNewAgent('agent-name', {
      ownerEmail: 'owner@hai.ai',
      domain: 'agent.example',
      description: 'Agent description',
      password: 'keygen-password',
      quiet: true,
    });

    expect(registerMock).toHaveBeenCalledOnce();
    expect(result.agentId).toBe('agent-123');
    expect(result.jacsId).toBe('agent-name');
    expect(result.registrationId).toBe('reg-1');
  });

  it('prints and returns the DNS name and the bare value from JACS', async () => {
    const vectors = JSON.parse(readFileSync(
      new URL('../../fixtures/dns_record_vectors.json', import.meta.url), 'utf-8',
    ));
    const agent = vectors.valid[0];
    const response = {
      agent_id: 'agent-123',
      dns_record: agent.zone_line,
      dns_owner: `${vectors.record_name}.`,
      dns_record_value: agent.txt_value,
    };
    const options = {
      ownerEmail: 'owner@hai.ai',
      domain: vectors.domain,
      password: 'keygen-password',
    };
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const adapter = createMockFFI({ registerNewAgent: vi.fn(async () => response) });
    vi.spyOn(FFIClientAdapter, 'create').mockResolvedValue(adapter);

    const result = await registerNewAgent('agent-name', options);
    let lines = log.mock.calls.flat();
    expect(lines).toContain(`  Name:  ${vectors.record_name}.`);
    expect(lines).toContain('  Type:  TXT');
    expect(lines).toContain(`  Value: ${agent.txt_value}`);
    expect(result.dnsOwner).toBe(`${vectors.record_name}.`);
    expect(result.dnsRecordValue).toBe(agent.txt_value);
    expect(result.dnsRecord).toBe(agent.zone_line);

    // Without a record from JACS nothing is made up.
    log.mockClear();
    adapter.registerNewAgent = vi.fn(async () => ({ agent_id: 'agent-123' }));
    await registerNewAgent('agent-name', options);
    lines = log.mock.calls.flat();
    expect(lines.join('\n')).not.toMatch(/TXT|sha256|_jacs/);
  });

  it('getSetupInstructions returns the native DNS record', async () => {
    const keypair = generateKeypair();
    const client = await HaiClient.fromCredentials('agent-1', keypair.privateKeyPem);
    const getSetupInstructions = vi.fn(async () => ({
      dns_owner: 'name',
      dns_record_value: 'value',
      dns_record_bind: 'name 3600 IN TXT "value"',
      provider_commands: { bind: 'name 3600 IN TXT "value"' },
      dnssec_instructions: { aws: 'turn it on' },
    }));
    client._setFFIAdapter(createMockFFI({ getSetupInstructions }));
    expect(await client.getSetupInstructions('agent.example.com')).toEqual({
      dnsOwner: 'name',
      dnsRecordValue: 'value',
      dnsRecordBind: 'name 3600 IN TXT "value"',
      providerCommands: { bind: 'name 3600 IN TXT "value"' },
      dnssecInstructions: { aws: 'turn it on' },
    });
    expect(getSetupInstructions).toHaveBeenCalledWith('agent.example.com', 3600);
  });

  it('exportKeys derives the public key from private key material', async () => {
    const keypair = generateKeypair();
    const client = await HaiClient.fromCredentials('agent-1', keypair.privateKeyPem, { privateKeyPassphrase: 'keygen-password' });
    const exported = client.exportKeys();
    expect(exported.publicKeyPem).toContain('-----BEGIN PUBLIC KEY-----');
  });

  it('signMessage produces a valid signature via JACS', async () => {
    const keypair = generateKeypair();
    const client = await HaiClient.fromCredentials('agent-1', keypair.privateKeyPem);

    const message = 'credential-backed message';
    const signature = client.signMessage(message);

    // Verify the signature is non-empty base64 (signing delegates to JACS,
    // which uses its own managed key -- not the user-provided one).
    expect(signature).toBeTruthy();
    const sigBytes = Buffer.from(signature, 'base64');
    // Ed25519 signatures are 64 bytes.
    expect(sigBytes.length).toBe(64);

    // Verify different messages produce different signatures.
    const otherSig = client.signMessage('different message');
    expect(otherSig).not.toBe(signature);
  });
});
