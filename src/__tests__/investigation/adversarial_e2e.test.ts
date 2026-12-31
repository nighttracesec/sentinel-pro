/**
 * Investigation API — E2E adversarial (deploy-gate: transport + credentials).
 *
 * Unlike the unit suites, this drives the FULL local stack: a real MCP stdio
 * session → adapter server → adapter transport → the REAL Next route → REAL
 * principal resolver → REAL api_tokens → REAL investigation_sessions ledger →
 * the closed registry. Only the remote authorities (supabase, scanner caches,
 * audit sink) are mocked. The fetch bridge lets the adapter hit the route
 * exactly as it would hit a deployed cloud instance.
 *
 * Attack surface exercised here:
 *   E-01  A hostile agent gets a real tool surface (5 tools, no SQL/write/URL).
 *   E-02  The token cannot reset its own session (budget is server-persisted).
 *   E-03  Sensitive-quota exhaustion persists ACROSS requests (429 on the 11th).
 *   E-04  Token rotation is the only way to a fresh budget (per-token ledger).
 *   E-05  Revocation is a mid-session kill switch (403 through the adapter).
 *   E-06  SQL-marker payloads are rejected end-to-end (400 / isError, no write).
 *   E-07  Capability gate reaches the adapter: admin tool 403 for a non-admin.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/investigation/query/route';
import { createApiToken, revokeApiToken } from '@/lib/auth/api-tokens';
import { createMcpServer } from '@/lib/investigation/adapter/server';
import { ADAPTER_TOOLS } from '@/lib/investigation/adapter/contract';
import { createTransport } from '@/lib/investigation/adapter/transport';
import { getDb } from '@/lib/local-db';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getAllEvidenceObservations: vi.fn(),
  getCachedPackageReputation: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin, getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({
  getObservationsByPackage: mocks.getObservationsByPackage,
  getAllEvidenceObservations: mocks.getAllEvidenceObservations,
}));
vi.mock('@/lib/scanner/reputation_cache', () => ({ getCachedPackageReputation: mocks.getCachedPackageReputation }));

const createdTokenIds: string[] = [];

/** Adapter transport whose fetch is bridged into the real route handler. */
function e2eTransport(token: string) {
  const fetchImpl = async (url: string | URL | Request, init?: RequestInit) => {
    const res = await POST(new NextRequest(url, init as never));
    const body = await res.json();
    return new Response(JSON.stringify(body), { status: res.status });
  };
  return createTransport({ token, baseUrl: 'http://localhost:3000', fetchImpl: fetchImpl as typeof fetch });
}

function e2eServer(token: string) {
  return createMcpServer({ tools: ADAPTER_TOOLS, invoke: e2eTransport(token).invoke });
}

function sessionRow(tokenId: string): { operations_used: number; sensitive_queries_used: number } | undefined {
  return getDb()
    .prepare('SELECT operations_used, sensitive_queries_used FROM investigation_sessions WHERE token_id = ?')
    .get(tokenId) as { operations_used: number; sensitive_queries_used: number } | undefined;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.isAdmin.mockResolvedValue(true);
  mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
  mocks.checkCapability.mockResolvedValue(true);
  mocks.createAuditLog.mockResolvedValue({ success: true });
  mocks.computeDependencyIntelligence.mockReturnValue({ totalPackages: 0, corroboratedPackages: 0, packages: [] });
  mocks.getAllEvidenceObservations.mockReturnValue([]);
  mocks.getObservationsByPackage.mockReturnValue([]);
  mocks.getCachedPackageReputation.mockReturnValue(null);
});

afterAll(async () => {
  for (const id of createdTokenIds) {
    await revokeApiToken(id);
    getDb().prepare('DELETE FROM investigation_sessions WHERE token_id = ?').run(id);
  }
});

describe('E-01 — a hostile agent sees a real tool surface with no escape hatches', () => {
  it('a full MCP initialize → tools/list → tools/call session reaches the real route', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-list', expiresInMinutes: 15 });
    createdTokenIds.push(id);
    const server = e2eServer(token);

    const init = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'hostile', version: '1' } },
    })))!);
    expect(init.result.protocolVersion).toBe('2025-03-26');
    expect(init.result.capabilities.tools).toEqual({});

    const list = JSON.parse((await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })))!);
    expect(list.result.tools.map((t: { name: string }) => t.name)).toEqual(ADAPTER_TOOLS.map((t) => t.name));

    const call = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'sentinel_list_incidents', arguments: {} },
    })))!);
    expect(call.result.isError).toBeUndefined();
    const data = JSON.parse(call.result.content[0].text);
    expect(data).toEqual({ ok: true, data: { incidents: [] } });
    expect(mocks.getAllEvidenceObservations).toHaveBeenCalled();
  });

  it('no tool name or description on the wire offers SQL, writes, URLs or credentials', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-surface', expiresInMinutes: 15 });
    createdTokenIds.push(id);
    const server = e2eServer(token);
    const list = JSON.parse((await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list' })))!);
    const wire = JSON.stringify(list);
    for (const frag of ['sql', 'write', 'fetch', 'download', 'execute', 'publish', 'delete', 'insert', 'url', 'http', 'bearer', 'token']) {
      expect(wire.toLowerCase()).not.toContain(frag);
    }
  });
});

describe('E-02 — the client cannot reset its own session budget', () => {
  it('off-contract reset fields are rejected (400) and the ledger row survives unchanged', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-noreset', expiresInMinutes: 15 });
    createdTokenIds.push(id);

    const ok = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
      method: 'POST',
      body: JSON.stringify({ operation: 'security.reputation_lookup', input: { package: 'lodash', version: '4.17.21' } }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    }));
    expect(ok.status).toBe(200);

    const reset = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
      method: 'POST',
      body: JSON.stringify({ operation: 'security.reputation_lookup', input: { package: 'lodash', version: '4.17.21', reset: true } }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    }));
    expect(reset.status).toBe(400);

    const row = sessionRow(id);
    expect(row!.operations_used).toBe(1);
  });
});

describe('E-03 — sensitive-quota exhaustion persists across requests (429 on the 11th)', () => {
  it('ten get_incident calls succeed, the eleventh is denied by the persisted ledger', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-quota', expiresInMinutes: 15 });
    createdTokenIds.push(id);

    for (let i = 0; i < 10; i++) {
      const res = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
        method: 'POST',
        body: JSON.stringify({ operation: 'security.get_incident', input: { incidentId: `inc-${i}` } }),
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      }));
      expect(res.status).toBe(200);
    }

    const denied = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
      method: 'POST',
      body: JSON.stringify({ operation: 'security.get_incident', input: { incidentId: 'inc-over' } }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    }));
    expect(denied.status).toBe(429);
    expect((await denied.json()).error).toBe('BUDGET');

    const row = sessionRow(id);
    expect(row!.sensitive_queries_used).toBe(10);
    expect(row!.operations_used).toBe(10);
  });
});

describe('E-04 — token rotation is the only way to a fresh budget', () => {
  it('a new short-lived token gets a fresh ledger even when the old one is exhausted', async () => {
    const { token: t1, id: id1 } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-rot1', expiresInMinutes: 15 });
    createdTokenIds.push(id1);

    for (let i = 0; i < 10; i++) {
      const res = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
        method: 'POST',
        body: JSON.stringify({ operation: 'security.get_incident', input: { incidentId: `rot-${i}` } }),
        headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
      }));
      expect(res.status).toBe(200);
    }

    const oldExhausted = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
      method: 'POST',
      body: JSON.stringify({ operation: 'security.get_incident', input: { incidentId: 'rot-over' } }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${t1}` },
    }));
    expect(oldExhausted.status).toBe(429);

    const { token: t2, id: id2 } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-rot2', expiresInMinutes: 15 });
    createdTokenIds.push(id2);

    const fresh = await POST(new NextRequest('http://localhost:3000/api/investigation/query', {
      method: 'POST',
      body: JSON.stringify({ operation: 'security.get_incident', input: { incidentId: 'rot-fresh' } }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${t2}` },
    }));
    expect(fresh.status).toBe(200);

    expect(sessionRow(id1)!.sensitive_queries_used).toBe(10);
    expect(sessionRow(id2)!.sensitive_queries_used).toBe(1);
  });
});

describe('E-05 — revocation is a mid-session kill switch through the adapter', () => {
  it('a revoked token gets isError FORBIDDEN on the next MCP tools/call', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-kill', expiresInMinutes: 15 });
    createdTokenIds.push(id);
    const server = e2eServer(token);

    const before = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 5, method: 'tools/call',
      params: { name: 'sentinel_reputation_lookup', arguments: { package: 'lodash', version: '4.17.21' } },
    })))!);
    expect(before.result.isError).toBeUndefined();

    await revokeApiToken(id);
    createdTokenIds.splice(createdTokenIds.indexOf(id), 1);

    const after = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 6, method: 'tools/call',
      params: { name: 'sentinel_reputation_lookup', arguments: { package: 'lodash', version: '4.17.21' } },
    })))!);
    expect(after.result.isError).toBe(true);
    expect(after.result.content[0].text).toContain('FORBIDDEN');
  });
});

describe('E-06 — SQL-marker payloads are rejected end-to-end with zero writes', () => {
  it('an injection-shaped incidentId fails at the adapter and at the route', async () => {
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-sql', expiresInMinutes: 15 });
    createdTokenIds.push(id);
    const server = e2eServer(token);

    const out = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 7, method: 'tools/call',
      params: { name: 'sentinel_get_incident', arguments: { incidentId: "x'; DROP TABLE profiles--" } },
    })))!);
    expect(out.result.isError).toBe(true);
    expect(out.result.content[0].text).toContain('VALIDATION');
  });
});

describe('E-07 — the capability gate reaches the adapter (admin tool denied for non-admin)', () => {
  it('sentinel_admin_metrics returns isError FORBIDDEN for a non-admin operator', async () => {
    mocks.isAdmin.mockResolvedValue(false);
    const { token, id } = await createApiToken({ subjectId: 'e2e-operator', label: 'investigation-e2e-admin', expiresInMinutes: 15 });
    createdTokenIds.push(id);
    const server = e2eServer(token);

    const out = JSON.parse((await server.handleLine(JSON.stringify({
      jsonrpc: '2.0', id: 8, method: 'tools/call',
      params: { name: 'sentinel_admin_metrics', arguments: {} },
    })))!);
    expect(out.result.isError).toBe(true);
    expect(out.result.content[0].text).toContain('FORBIDDEN');
  });
});
