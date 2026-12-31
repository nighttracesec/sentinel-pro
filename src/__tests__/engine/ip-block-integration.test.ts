import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

const ENV_SAVE = { ...process.env }

function setupSupabase() {
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://test.supabase.co'
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-key'
}

function clearSupabase() {
  delete process.env.NEXT_PUBLIC_SUPABASE_URL
  delete process.env.SUPABASE_SERVICE_ROLE_KEY
}

type IpRow = {
  ip: string
  violations: number
  blocked_until: number | null
  last_violation: number
  reason: string
}

const sharedStore = new Map<string, IpRow>()

function makeMockSupabase() {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const ip = url.match(/ip=eq\.([^&]+)/)?.[1]

    // Upsert: POST with body (IP in body, not URL)
    if (init?.method === 'POST' && init?.body) {
      const body = JSON.parse(init.body as string)
      sharedStore.set(body.ip, {
        ip: body.ip,
        violations: body.violations,
        blocked_until: body.blocked_until,
        last_violation: body.last_violation,
        reason: body.reason,
      })
      return { ok: true, status: 201, json: async () => [] } as Response
    }

    if (!ip) return { ok: false, status: 400, json: async () => ({}) } as Response

    // DELETE
    if (init?.method === 'DELETE') {
      sharedStore.delete(ip)
      return { ok: true, status: 200, json: async () => ({}) } as Response
    }

    // Check
    const row = sharedStore.get(ip)
    if (!row) return { ok: true, status: 200, json: async () => [] } as Response
    if (url.includes('select=violations,blocked_until,reason')) {
      return {
        ok: true, status: 200,
        json: async () => [{ violations: row.violations, blocked_until: row.blocked_until, reason: row.reason }],
      } as Response
    }
    return {
      ok: true, status: 200,
      json: async () => [{ violations: row.violations }],
    } as Response
  })

  return sharedStore
}

function makeFailingSupabase() {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    throw new Error('Supabase unreachable')
  })
}

describe('IpBlock — Supabase integration scenarios', () => {
  let store: Map<string, IpRow>

  beforeEach(() => {
    vi.restoreAllMocks()
    process.env = { ...ENV_SAVE }
    sharedStore.clear()
    store = makeMockSupabase()
  })

  afterEach(() => {
    clearSupabase()
  })

  // ── Scenario 1: Supabase fails during record, recovers later ──

  it('keeps violation count in memory when Supabase fails during record, reads from memory', async () => {
    setupSupabase()
    vi.restoreAllMocks()
    makeFailingSupabase()

    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')
    await recordIpViolation('1.1.1.1', 'test')
    await recordIpViolation('1.1.1.1', 'test')
    await recordIpViolation('1.1.1.1', 'test')

    const status = await checkIpBlock('1.1.1.1')
    expect(status.violations).toBe(3)
    expect(status.blocked).toBe(true)
  })

  it('recovers to Supabase write after Supabase comes back, but reads stale data', async () => {
    setupSupabase()
    vi.restoreAllMocks()
    makeFailingSupabase()

    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')
    await recordIpViolation('2.2.2.2', 'phase1')
    await recordIpViolation('2.2.2.2', 'phase1')

    // Supabase recovers — use the shared store
    vi.restoreAllMocks()
    store = makeMockSupabase()
    await recordIpViolation('2.2.2.2', 'phase2')

    expect(store.get('2.2.2.2')?.violations).toBe(1)

    const status = await checkIpBlock('2.2.2.2')
    expect(status.violations).toBe(1)
  })

  // ── Scenario 2: Stale data in Supabase vs fresh memory ──

  it('uses Supabase data when available, even if memory has fresher violations', async () => {
    setupSupabase()

    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('3.3.3.3', 'attack1')
    expect(store.get('3.3.3.3')?.violations).toBe(1)

    vi.restoreAllMocks()
    makeFailingSupabase()
    await recordIpViolation('3.3.3.3', 'attack2')
    await recordIpViolation('3.3.3.3', 'attack3')

    vi.restoreAllMocks()
    store = makeMockSupabase()

    const status = await checkIpBlock('3.3.3.3')
    // Supabase still has violations=1 (stale from phase 1, blocked_until still in future)
    expect(status.violations).toBe(1)
    expect(status.blocked).toBe(true)
    // Memory has violations=3 but Supabase takes priority — this is the split-brain
  })

  // ── Scenario 3: Escalation through Supabase ──

  it('escalates block duration through Supabase correctly', async () => {
    setupSupabase()

    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    for (let i = 0; i < 10; i++) {
      await recordIpViolation('4.4.4.4', 'escalation')
    }

    const row = store.get('4.4.4.4')
    expect(row?.violations).toBe(10)
    expect(row?.blocked_until).toBeNull()

    const status = await checkIpBlock('4.4.4.4')
    expect(status.blocked).toBe(true)
    expect(status.remainingMs).toBe(-1)
    expect(status.violations).toBe(10)
  })

  // ── Scenario 4: Clear works across Supabase and memory ──

  it('clears state from both Supabase and memory', async () => {
    setupSupabase()

    const { recordIpViolation, checkIpBlock, clearIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('5.5.5.5', 'test')
    expect(store.get('5.5.5.5')?.violations).toBe(1)

    await clearIpBlock('5.5.5.5')
    expect(store.has('5.5.5.5')).toBe(false)

    const status = await checkIpBlock('5.5.5.5')
    expect(status.blocked).toBe(false)
    expect(status.violations).toBe(0)
  })
})
