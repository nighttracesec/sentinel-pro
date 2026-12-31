/**
 * Investigation API — local/MCP adapter (INV-20, transport).
 *
 * The adapter is a dependency-free stdio MCP server exposing EXACTLY the 5
 * frozen gateway operations as tools. It validates inputs locally, never
 * executes anything itself, forwards to the cloud POST /api/investigation/query
 * over HTTPS with a Bearer token owned by the adapter process (never the AI),
 * and maps failures to the closed error set. No SQL, URLs, writes or secrets
 * ever reach tool output.
 *
 * Parity pin: the adapter tool surface must match INVESTIGATION_CONTRACTS 1:1
 * (no drift allowed against the frozen registry).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { ADAPTER_TOOLS, validateToolArgs } from '@/lib/investigation/adapter/contract';
import { createMcpServer } from '@/lib/investigation/adapter/server';
import { createTransport } from '@/lib/investigation/adapter/transport';
import { INVESTIGATION_CONTRACTS } from '@/lib/investigation/registry';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getCachedPackageReputation: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin, getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({ getObservationsByPackage: mocks.getObservationsByPackage }));
vi.mock('@/lib/scanner/reputation_cache', () => ({ getCachedPackageReputation: mocks.getCachedPackageReputation }));

const TOKEN = 'sntl_test_secret_never_echoed';
const FROZEN_TOOL_NAMES = [
  'sentinel_admin_metrics',
  'sentinel_customer_trends',
  'sentinel_list_incidents',
  'sentinel_get_incident',
  'sentinel_reputation_lookup',
] as const;

const FORBIDDEN_FRAGMENTS = [
  'sql', 'query', 'fetch', 'download', 'execute', 'write', 'publish',
  'delete', 'insert', 'update', 'shell', 'run', 'url', 'http',
];

function invokeStub() {
  return vi.fn(async () => ({ status: 200, body: { ok: true, data: { fine: 1 } } }));
}

function serverWith(invoke: (op: string, args: Record<string, unknown>) => Promise<{ status: number; body: unknown }>) {
  return createMcpServer({ tools: ADAPTER_TOOLS, invoke });
}

describe('INV-20 — adapter surface is frozen to the registry contract (no drift)', () => {
  it('exposes exactly the 5 frozen tools mapped 1:1 onto the gateway operations', () => {
    const ops = new Set(INVESTIGATION_CONTRACTS.map((c) => c.operation));
    expect(ADAPTER_TOOLS).toHaveLength(INVESTIGATION_CONTRACTS.length);
    expect(ADAPTER_TOOLS.map((t) => t.name).sort()).toEqual([...FROZEN_TOOL_NAMES].sort());
    for (const tool of ADAPTER_TOOLS) {
      expect(ops.has(tool.operation)).toBe(true);
    }
  });

  it('every tool inputSchema matches its contract input/required sets exactly', () => {
    for (const tool of ADAPTER_TOOLS) {
      const contract = INVESTIGATION_CONTRACTS.find((c) => c.operation === tool.operation)!;
      expect(contract).toBeDefined();
      expect(Object.keys(tool.inputSchema.properties).sort()).toEqual([...contract.input].sort());
      expect(tool.inputSchema.required).toEqual(contract.required);
      expect(tool.inputSchema.additionalProperties).toBe(false);
      for (const key of contract.input) {
        expect(tool.inputSchema.properties[key]).toEqual({ type: 'string' });
      }
    }
  });

  it('no tool name or description references SQL, I/O, URLs, execution or credentials', () => {
    const haystack = ADAPTER_TOOLS.flatMap((t) => [t.name, t.description]).join(' ').toLowerCase();
    for (const frag of FORBIDDEN_FRAGMENTS) expect(haystack).not.toContain(frag);
    for (const secretish of ['token', 'bearer', 'secret', 'authorization', 'env']) {
      expect(haystack).not.toContain(secretish);
    }
  });
});

describe('INV-20 — local input validation happens BEFORE any network call', () => {
  it('rejects unknown input fields', () => {
    const tool = ADAPTER_TOOLS.find((t) => t.name === 'sentinel_reputation_lookup')!;
    const result = validateToolArgs(tool, { package: 'lodash', version: '1.0.0', schema: 'evil' });
    expect(result.ok).toBe(false);
  });

  it('rejects missing required fields', () => {
    const tool = ADAPTER_TOOLS.find((t) => t.name === 'sentinel_get_incident')!;
    expect(validateToolArgs(tool, {}).ok).toBe(false);
    expect(validateToolArgs(tool, { incidentId: '' }).ok).toBe(false);
  });

  it('rejects non-object arguments', () => {
    const tool = ADAPTER_TOOLS.find((t) => t.name === 'sentinel_list_incidents')!;
    expect(validateToolArgs(tool, null).ok).toBe(false);
    expect(validateToolArgs(tool, ['x']).ok).toBe(false);
  });

  it('tools/call with off-contract input returns isError WITHOUT invoking', async () => {
    const invoke = invokeStub();
    const server = serverWith(invoke);
    const out = await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 7, method: 'tools/call',
      params: { name: 'sentinel_reputation_lookup', arguments: { package: 'lodash', version: '1.0.0', admin: true } },
    }));
    const reply = JSON.parse(out!);
    expect(reply.result.isError).toBe(true);
    expect(invoke).not.toHaveBeenCalled();
  });
});

describe('INV-20 — JSON-RPC protocol behavior', () => {
  it('initialize negotiates the MCP protocol version and advertises tools capability', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
    }));
    const reply = JSON.parse(out!);
    expect(reply.id).toBe(1);
    expect(reply.result.protocolVersion).toBe('2025-03-26');
    expect(reply.result.capabilities.tools).toEqual({});
    expect(reply.result.serverInfo.name).toBe('sentinel-investigation');
  });

  it('tools/list returns the frozen tool set with JSON-schema input', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }));
    const reply = JSON.parse(out!);
    expect(reply.result.tools).toHaveLength(ADAPTER_TOOLS.length);
    expect(reply.result.tools.map((t: { name: string }) => t.name).sort()).toEqual([...FROZEN_TOOL_NAMES].sort());
  });

  it('tools/call success returns text content without isError and forwards the operation', async () => {
    const invoke = invokeStub();
    const server = serverWith(invoke);
    const out = await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'sentinel_reputation_lookup', arguments: { package: 'lodash', version: '4.17.21' } },
    }));
    const reply = JSON.parse(out!);
    expect(reply.result.isError).toBeUndefined();
    expect(reply.result.content).toEqual([{ type: 'text', text: JSON.stringify({ ok: true, data: { fine: 1 } }) }]);
    expect(invoke).toHaveBeenCalledWith('security.reputation_lookup', { package: 'lodash', version: '4.17.21' });
  });

  it('unknown tool returns a JSON-RPC invalid-params error', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'query_sql', arguments: {} },
    }));
    const reply = JSON.parse(out!);
    expect(reply.error.code).toBe(-32602);
  });

  it('unknown method returns method-not-found', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'resources/read' }));
    expect(JSON.parse(out!).error.code).toBe(-32601);
  });

  it('malformed JSON returns a parse error', async () => {
    const out = await serverWith(invokeStub()).handleLine('{not json');
    const reply = JSON.parse(out!);
    expect(reply.error.code).toBe(-32700);
  });

  it('notifications (no id) receive no response line', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    expect(out).toBeNull();
  });

  it('ping is answered', async () => {
    const out = await serverWith(invokeStub()).handleLine(JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'ping' }));
    expect(JSON.parse(out!).result).toEqual({});
  });
});

describe('INV-20 — transport hits the cloud read-only surface, never leaks the token', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: true, data: {} }), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('POSTs {operation,input} to /api/investigation/query with the adapter-owned Bearer token', async () => {
    const transport = createTransport({ token: TOKEN, baseUrl: 'https://cloud.example.test' });
    await transport.invoke('security.reputation_lookup', { package: 'lodash', version: '1.0.0' });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://cloud.example.test/api/investigation/query');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>).authorization).toBe(`Bearer ${TOKEN}`);
    expect(JSON.parse(String(init.body))).toEqual({ operation: 'security.reputation_lookup', input: { package: 'lodash', version: '1.0.0' } });
  });

  it('maps gateway 400/403/429 to the closed error labels', async () => {
    for (const [status, label] of [[400, 'VALIDATION'], [403, 'FORBIDDEN'], [429, 'BUDGET']] as const) {
      fetchMock.mockImplementation(async () => new Response(JSON.stringify({ ok: false, error: label }), { status }));
      const transport = createTransport({ token: TOKEN, baseUrl: 'https://cloud.example.test' });
      const result = await transport.invoke('security.get_incident', { incidentId: 'x' });
      expect(result.status).toBe(status);
      expect(result.body).toEqual({ error: label });
    }
  });

  it('network failures map to a generic REMOTE_ERROR without leaking URL or token', async () => {
    fetchMock.mockRejectedValue(new Error('boom'));
    const transport = createTransport({ token: TOKEN, baseUrl: 'https://cloud.example.test' });
    const result = await transport.invoke('security.list_incidents', {});
    expect(result.status).toBeGreaterThanOrEqual(500);
    expect(result.body).toEqual({ error: 'REMOTE_ERROR' });
  });

  it('a 403 routed through the server never echoes the token in output', async () => {
    const invoke = vi.fn(async () => ({ status: 403, body: { error: 'FORBIDDEN' } }));
    const out = await serverWith(invoke).handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 8, method: 'tools/call',
      params: { name: 'sentinel_admin_metrics', arguments: {} },
    }));
    const reply = JSON.parse(out!);
    expect(reply.result.isError).toBe(true);
    const text = reply.result.content[0].text;
    expect(text).toContain('FORBIDDEN');
    expect(text).not.toContain(TOKEN);
  });
});
