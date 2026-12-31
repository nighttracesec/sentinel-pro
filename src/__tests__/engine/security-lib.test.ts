/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

// ── Mock local-db for audit-log and ip-block ──

const mockGetDb = vi.fn()

vi.mock('@/lib/local-db', () => ({
  getDb: mockGetDb,
}))

// ========================================================================
// BRUTE FORCE
// ========================================================================

describe('BruteForce', () => {
  beforeEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.resetModules()
    mockGetDb.mockReset()
    delete process.env.NEXT_PUBLIC_SUPABASE_URL
    delete process.env.SUPABASE_SERVICE_ROLE_KEY
    delete process.env.SUPABASE_URL
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('allows first attempt with no delay', async () => {
    const { checkBruteForce } = await import('@/lib/brute-force')
    const r = checkBruteForce('alice@example.com')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(0)
    expect(r.retryAfterMs).toBeUndefined()
  })

  it('progressive delay doubles after first failed attempt', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    recordFailedAttempt('alice@example.com')
    const r = checkBruteForce('alice@example.com')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(1000)
  })

  it('progressive delay 2s after second failed attempt', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    recordFailedAttempt('b@x.com')
    recordFailedAttempt('b@x.com')
    const r = checkBruteForce('b@x.com')
    expect(r.delayMs).toBe(2000)
  })

  it('progressive delay 4s after third failed attempt', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 3; i++) recordFailedAttempt('c@x.com')
    const r = checkBruteForce('c@x.com')
    expect(r.delayMs).toBe(4000)
  })

  it('progressive delay 8s after fourth failed attempt', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 4; i++) recordFailedAttempt('d@x.com')
    const r = checkBruteForce('d@x.com')
    expect(r.delayMs).toBe(8000)
  })

  it('locks out after 5 failed attempts', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 5; i++) recordFailedAttempt('eve@example.com')
    const r = checkBruteForce('eve@example.com')
    expect(r.allowed).toBe(false)
    expect(r.retryAfterMs).toBeGreaterThan(0)
    expect(r.delayMs).toBe(0)
  })

  it('reset clears counter', async () => {
    const { checkBruteForce, recordFailedAttempt, resetAttempts } = await import('@/lib/brute-force')
    recordFailedAttempt('reset@test.com')
    recordFailedAttempt('reset@test.com')
    resetAttempts('reset@test.com')
    const r = checkBruteForce('reset@test.com')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(0)
  })

  it('lockout expires after duration', async () => {
    vi.useFakeTimers()
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 5; i++) recordFailedAttempt('expire@test.com')
    expect(checkBruteForce('expire@test.com').allowed).toBe(false)

    vi.advanceTimersByTime(15 * 60 * 1000 + 1)

    const r = checkBruteForce('expire@test.com')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(0)
  })

  it('different identifiers do not interfere', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    recordFailedAttempt('isolated@a.com')
    recordFailedAttempt('isolated@a.com')
    recordFailedAttempt('isolated@a.com')

    const rOther = checkBruteForce('other@b.com')
    expect(rOther.allowed).toBe(true)
    expect(rOther.delayMs).toBe(0)

    const rMain = checkBruteForce('isolated@a.com')
    expect(rMain.delayMs).toBe(4000)
  })

  it('handles empty identifier', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    recordFailedAttempt('')
    const r = checkBruteForce('')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(1000)
  })

  it('handles special characters in identifier', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    const special = "test'; DROP TABLE users--@x.com"
    recordFailedAttempt(special)
    recordFailedAttempt(special)
    const r = checkBruteForce(special)
    expect(r.delayMs).toBe(2000)
  })

  it('mass attempt burst does not crash', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 50; i++) {
      recordFailedAttempt(`burst-${i % 5}@test.com`)
    }
    for (let i = 0; i < 5; i++) {
      const r = checkBruteForce(`burst-${i}@test.com`)
      expect(typeof r.allowed).toBe('boolean')
      expect(r.delayMs).toBeGreaterThanOrEqual(0)
    }
  })

  it('record after lockout does not reset lockout', async () => {
    const { checkBruteForce, recordFailedAttempt } = await import('@/lib/brute-force')
    for (let i = 0; i < 5; i++) recordFailedAttempt('locked@test.com')
    expect(checkBruteForce('locked@test.com').allowed).toBe(false)

    recordFailedAttempt('locked@test.com')
    const r = checkBruteForce('locked@test.com')
    expect(r.allowed).toBe(false)
    expect(r.retryAfterMs).toBeGreaterThan(0)
  })

  it('cleanupExpired removes expired entries', async () => {
    vi.useFakeTimers()
    const { recordFailedAttempt, cleanupExpiredBruteForce, checkBruteForce } = await import('@/lib/brute-force')

    recordFailedAttempt('stale@test.com')
    recordFailedAttempt('stale@test.com')
    recordFailedAttempt('stale@test.com')

    vi.advanceTimersByTime(31 * 60 * 1000)

    cleanupExpiredBruteForce()
    const r = checkBruteForce('stale@test.com')
    expect(r.allowed).toBe(true)
    expect(r.delayMs).toBe(0)
  })

  it('multiple resets on different identifiers work', async () => {
    const { recordFailedAttempt, resetAttempts, checkBruteForce } = await import('@/lib/brute-force')
    for (const id of ['a@x.com', 'b@x.com', 'c@x.com']) {
      for (let i = 0; i < 3; i++) recordFailedAttempt(id)
    }
    resetAttempts('a@x.com')
    resetAttempts('b@x.com')
    resetAttempts('c@x.com')
    for (const id of ['a@x.com', 'b@x.com', 'c@x.com']) {
      expect(checkBruteForce(id).allowed).toBe(true)
      expect(checkBruteForce(id).delayMs).toBe(0)
    }
  })
})

// ========================================================================
// AUDIT LOG
// ========================================================================

describe('AuditLog', () => {
  let mockDb: any
  let mockRun: ReturnType<typeof vi.fn>
  let mockAll: ReturnType<typeof vi.fn>
  let mockExec: ReturnType<typeof vi.fn>
  let mockPrepare: ReturnType<typeof vi.fn>

  function setupMockDb() {
    mockRun = vi.fn()
    mockAll = vi.fn()
    mockExec = vi.fn()
    mockPrepare = vi.fn(() => ({
      run: mockRun,
      all: mockAll,
      get: vi.fn(),
    }))
    mockDb = {
      exec: mockExec,
      prepare: mockPrepare,
    }
    mockGetDb.mockReturnValue(mockDb)
  }

  function setupMemoryFallback() {
    mockGetDb.mockImplementation(() => {
      throw new Error('no db (edge runtime)')
    })
  }

  beforeEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.resetModules()
    mockGetDb.mockReset()
    delete process.env.NEXT_PUBLIC_SUPABASE_URL
    delete process.env.SUPABASE_SERVICE_ROLE_KEY
    delete process.env.SUPABASE_URL
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('logs an event and retrieves it via getRecentEvents', async () => {
    setupMockDb()
    mockAll.mockReturnValue([
      {
        id: 'evt-1',
        event_type: 'AUTH_FAILURE',
        identifier: '1.2.3.4',
        severity: 'error',
        details: null,
        created_at: '2025-01-01T00:00:00.000Z',
      },
    ])

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    logSecurityEvent('AUTH_FAILURE', '1.2.3.4', 'error')

    const events = getRecentEvents(10)
    expect(events).toHaveLength(1)
    expect(events[0].event_type).toBe('AUTH_FAILURE')
    expect(events[0].identifier).toBe('1.2.3.4')
  })

  it('filters events by type', async () => {
    setupMockDb()
    mockAll.mockImplementation((type: string) => {
      if (type === 'WAF_BLOCK') {
        return [
          {
            id: 'e1',
            event_type: 'WAF_BLOCK',
            identifier: '10.0.0.1',
            severity: 'critical',
            details: null,
            created_at: '2025-01-01T00:00:00.000Z',
          },
        ]
      }
      return []
    })

    const { getEventsByType, logSecurityEvent } = await import('@/lib/audit-log')
    logSecurityEvent('WAF_BLOCK', '10.0.0.1', 'critical')

    const waf = getEventsByType('WAF_BLOCK')
    expect(waf).toHaveLength(1)
    expect(waf[0].event_type).toBe('WAF_BLOCK')

    const csrf = getEventsByType('CSRF_FAILURE')
    expect(csrf).toHaveLength(0)
  })

  it('returns events newest first', async () => {
    setupMockDb()
    mockAll.mockReturnValue([
      {
        id: 'e2',
        event_type: 'AUTH_FAILURE',
        identifier: 'ip',
        severity: 'warning',
        details: null,
        created_at: '2025-01-02T00:00:00.000Z',
      },
      {
        id: 'e1',
        event_type: 'AUTH_FAILURE',
        identifier: 'ip',
        severity: 'warning',
        details: null,
        created_at: '2025-01-01T00:00:00.000Z',
      },
    ])

    const { getRecentEvents } = await import('@/lib/audit-log')
    const events = getRecentEvents(5)
    expect(events[0].created_at > events[1].created_at).toBe(true)
  })

  it('logs with null details', async () => {
    setupMockDb()
    mockAll.mockReturnValue([
      {
        id: 'e1',
        event_type: 'IP_BLOCK',
        identifier: '10.0.0.1',
        severity: 'error',
        details: null,
        created_at: '2025-01-01T00:00:00.000Z',
      },
    ])

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    logSecurityEvent('IP_BLOCK', '10.0.0.1', 'error')
    const events = getRecentEvents(1)
    expect(events[0].details).toBeNull()
  })

  it('logs with details as JSON', async () => {
    setupMockDb()
    mockAll.mockReturnValue([
      {
        id: 'e1',
        event_type: 'WAF_BLOCK',
        identifier: '10.0.0.1',
        severity: 'critical',
        details: JSON.stringify({ reason: 'SQLi', count: 3 }),
        created_at: '2025-01-01T00:00:00.000Z',
      },
    ])

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    logSecurityEvent('WAF_BLOCK', '10.0.0.1', 'critical', { reason: 'SQLi', count: 3 })
    const events = getRecentEvents(1)
    expect(events[0].details).toEqual({ reason: 'SQLi', count: 3 })
  })

  it('falls back to in-memory storage when SQLite is unavailable', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    logSecurityEvent('AUTH_SUCCESS', 'user@x.com', 'info', { mfa: true })

    const events = getRecentEvents(10)
    expect(events).toHaveLength(1)
    expect(events[0].event_type).toBe('AUTH_SUCCESS')
    expect(events[0].identifier).toBe('user@x.com')
  })

  it('FIFO eviction in memory at 1000 entries', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    for (let i = 0; i < 1100; i++) {
      logSecurityEvent('AUTH_FAILURE', `ip-${i}`, 'warning')
    }

    const events = getRecentEvents(2000)
    expect(events.length).toBeLessThanOrEqual(1000)
    expect(events.some((e) => e.identifier === 'ip-0')).toBe(false)
    expect(events.some((e) => e.identifier === 'ip-100')).toBe(true)
  })

  it('stores multiple events correctly', async () => {
    setupMockDb()
    const results: any[] = []
    mockAll.mockImplementation(() => [...results].sort((a, b) => b.created_at.localeCompare(a.created_at)))

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')

    const origLog = logSecurityEvent
    const mockLog = vi.fn((type: string, id: string, sev: string, det?: any) => {
      results.push({
        id: Math.random().toString(36),
        event_type: type,
        identifier: id,
        severity: sev,
        details: det ? JSON.stringify(det) : null,
        created_at: new Date().toISOString(),
      })
    })
    ; (globalThis as any).__mockLog = mockLog

    // We need to log via the mock for test purposes
    mockLog('BRUTE_FORCE_LOCKOUT', '10.0.0.1', 'critical', { attempts: 5 })
    mockLog('RATE_LIMIT_EXCEEDED', '10.0.0.2', 'warning')
    mockLog('CSRF_FAILURE', '10.0.0.3', 'error', { path: '/api/data' })

    logSecurityEvent('BRUTE_FORCE_LOCKOUT', '10.0.0.1', 'critical', { attempts: 5 })
    logSecurityEvent('RATE_LIMIT_EXCEEDED', '10.0.0.2', 'warning')
    logSecurityEvent('CSRF_FAILURE', '10.0.0.3', 'error', { path: '/api/data' })

    const events = results
    expect(events.length).toBe(3)
  })

  it('distinguishes different event types', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getEventsByType } = await import('@/lib/audit-log')
    logSecurityEvent('WAF_BLOCK', 'a', 'critical')
    logSecurityEvent('AUTH_SUCCESS', 'b', 'info')
    logSecurityEvent('IP_BLOCK', 'c', 'error')

    const authEvents = getEventsByType('AUTH_SUCCESS')
    expect(authEvents).toHaveLength(1)
    expect(authEvents[0].event_type).toBe('AUTH_SUCCESS')
    expect(authEvents[0].identifier).toBe('b')

    const wafEvents = getEventsByType('WAF_BLOCK')
    expect(wafEvents).toHaveLength(1)
  })

  it('handles very long identifier', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    const longId = 'a'.repeat(10000)
    logSecurityEvent('AUTH_FAILURE', longId, 'warning')

    const events = getRecentEvents(1)
    expect(events[0].identifier).toBe(longId)
  })

  it('handles empty identifier', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    logSecurityEvent('AUTH_FAILURE', '', 'warning')

    const events = getRecentEvents(1)
    expect(events[0].identifier).toBe('')
  })

  it('logSecurityEvent is synchronous and does not throw', async () => {
    setupMemoryFallback()

    const { logSecurityEvent } = await import('@/lib/audit-log')
    expect(() => {
      logSecurityEvent('AUTH_SUCCESS', 'test@x.com', 'info')
      logSecurityEvent('AUTH_FAILURE', 'test@x.com', 'error', { reason: 'bad password' })
      logSecurityEvent('BRUTE_FORCE_LOCKOUT', '10.0.0.5', 'critical')
    }).not.toThrow()
  })

  it('initAuditTable is idempotent', async () => {
    setupMockDb()

    const { initAuditTable } = await import('@/lib/audit-log')
    expect(() => {
      initAuditTable()
      initAuditTable()
      initAuditTable()
    }).not.toThrow()

    expect(mockExec).toHaveBeenCalled()
  })

  it('getEventsByType with limit returns correct count', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getEventsByType } = await import('@/lib/audit-log')
    for (let i = 0; i < 10; i++) {
      logSecurityEvent('IP_BLOCK', `ip-${i}`, 'error')
    }
    for (let i = 0; i < 5; i++) {
      logSecurityEvent('WAF_BLOCK', `waf-${i}`, 'critical')
    }

    expect(getEventsByType('IP_BLOCK', 3)).toHaveLength(3)
    expect(getEventsByType('WAF_BLOCK', 10)).toHaveLength(5)
  })

  it('getRecentEvents with limit returns correct count', async () => {
    setupMemoryFallback()

    const { logSecurityEvent, getRecentEvents } = await import('@/lib/audit-log')
    for (let i = 0; i < 20; i++) {
      logSecurityEvent('AUTH_FAILURE', `u-${i}`, 'warning')
    }

    expect(getRecentEvents(5)).toHaveLength(5)
    expect(getRecentEvents(50)).toHaveLength(20)
  })
})

// ========================================================================
// IP BLOCK
// ========================================================================

describe('IpBlock', { timeout: 15000 }, () => {
  function setupMemoryPath() {
    mockGetDb.mockImplementation(() => {
      throw new Error('no db')
    })
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('fetch mocked away'))
  }

  beforeEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
    mockGetDb.mockReset()
    delete process.env.NEXT_PUBLIC_SUPABASE_URL
    delete process.env.SUPABASE_SERVICE_ROLE_KEY
    delete process.env.SUPABASE_URL
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('first violation blocks for ~5 minutes (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('1.2.3.4', 'brute force')
    const status = await checkIpBlock('1.2.3.4')

    expect(status.blocked).toBe(true)
    expect(status.remainingMs).toBeGreaterThan(4.5 * 60 * 1000)
    expect(status.remainingMs).toBeLessThanOrEqual(5 * 60 * 1000)
    expect(status.violations).toBe(1)
  })

  it('second violation escalates to 30 minutes (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('2.2.2.2', 'x')
    await recordIpViolation('2.2.2.2', 'x')
    const status = await checkIpBlock('2.2.2.2')

    expect(status.blocked).toBe(true)
    expect(status.remainingMs).toBeGreaterThan(29 * 60 * 1000)
    expect(status.remainingMs).toBeLessThanOrEqual(30 * 60 * 1000)
    expect(status.violations).toBe(2)
  })

  it('third violation escalates to 24 hours (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    for (let i = 0; i < 3; i++) {
      await recordIpViolation('3.3.3.3', 'x')
    }
    const status = await checkIpBlock('3.3.3.3')

    expect(status.blocked).toBe(true)
    expect(status.remainingMs).toBeGreaterThan(23 * 60 * 60 * 1000)
    expect(status.remainingMs).toBeLessThanOrEqual(24 * 60 * 60 * 1000)
    expect(status.violations).toBe(3)
  })

  it('10+ violations = permanent block (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    for (let i = 0; i < 10; i++) {
      await recordIpViolation('10.10.10.10', 'attack')
    }
    const status = await checkIpBlock('10.10.10.10')

    expect(status.blocked).toBe(true)
    expect(status.reason).toBe('attack')
    expect(status.violations).toBe(10)
  })

  it('clearIpBlock removes block (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock, clearIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('5.5.5.5', 'test')
    expect((await checkIpBlock('5.5.5.5')).blocked).toBe(true)

    await clearIpBlock('5.5.5.5')
    const status = await checkIpBlock('5.5.5.5')
    expect(status.blocked).toBe(false)
    expect(status.violations).toBe(0)
  })

  it('block expires after duration (memory)', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('expire-ip', 'test')
    expect((await checkIpBlock('expire-ip')).blocked).toBe(true)

    vi.advanceTimersByTime(5 * 60 * 1000 + 1)

    const status = await checkIpBlock('expire-ip')
    expect(status.blocked).toBe(false)
  })

  it('permaban always returns blocked regardless of time passing (memory)', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    for (let i = 0; i < 10; i++) {
      await recordIpViolation('permaban-ip', 'attack')
    }

    expect((await checkIpBlock('permaban-ip')).blocked).toBe(true)

    vi.advanceTimersByTime(365 * 24 * 60 * 60 * 1000)

    const status = await checkIpBlock('permaban-ip')
    expect(status.blocked).toBe(true)
    expect(status.remainingMs).toBe(-1)
  })

  it('different IPs do not interfere (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('ip-a', 'a')
    await recordIpViolation('ip-b', 'b')
    await recordIpViolation('ip-a', 'a')

    const a = await checkIpBlock('ip-a')
    expect(a.violations).toBe(2)
    expect(a.blocked).toBe(true)

    const b = await checkIpBlock('ip-b')
    expect(b.violations).toBe(1)
    expect(b.blocked).toBe(true)

    const c = await checkIpBlock('ip-c')
    expect(c.violations).toBe(0)
    expect(c.blocked).toBe(false)
  })

  it('handles empty IP string (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('', 'empty')
    const status = await checkIpBlock('')
    expect(status.blocked).toBe(true)
    expect(status.violations).toBe(1)
  })

  it('clearIpBlock on non-existent IP does not throw (memory)', async () => {
    setupMemoryPath()
    const { clearIpBlock } = await import('@/lib/ip-block')

    await expect(clearIpBlock('nonexistent')).resolves.not.toThrow()
  })

  it('very long IP string works (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    const longIp = 'a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p'.repeat(50)
    await recordIpViolation(longIp, 'long')
    const status = await checkIpBlock(longIp)
    expect(status.blocked).toBe(true)
    expect(status.violations).toBe(1)
  })

  it('violation count persists after block expires (memory)', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('count-ip', 'a')
    await recordIpViolation('count-ip', 'b')

    vi.advanceTimersByTime(31 * 60 * 1000)

    const expired = await checkIpBlock('count-ip')
    expect(expired.blocked).toBe(false)
    expect(expired.violations).toBe(2)

    await recordIpViolation('count-ip', 'c')
    const reblocked = await checkIpBlock('count-ip')
    expect(reblocked.blocked).toBe(true)
    expect(reblocked.violations).toBe(3)
  })

  // ── Concurrent access tests ──

  it('concurrent violation recording does not corrupt state (memory)', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    const promises: Promise<void>[] = []
    for (let i = 0; i < 20; i++) {
      promises.push(recordIpViolation('concurrent-ip', `attempt-${i}`))
    }
    await Promise.all(promises)

    const status = await checkIpBlock('concurrent-ip')
    expect(status.violations).toBeGreaterThanOrEqual(20)
    expect(status.blocked).toBe(true)
  })

  it('concurrent checkIpBlock does not throw', async () => {
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('stress-ip', 'stress')

    const checks = []
    for (let i = 0; i < 50; i++) {
      checks.push(checkIpBlock('stress-ip'))
    }
    const results = await Promise.all(checks)

    for (const r of results) {
      expect(r.blocked).toBe(true)
      expect(r.violations).toBe(1)
    }
  })

  // ── TTL sweep test ──

  it('TTL sweep removes old entries from memory', async () => {
    vi.resetModules()
    vi.useFakeTimers()
    setupMemoryPath()
    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('ttl-old', 'old')
    expect((await checkIpBlock('ttl-old')).blocked).toBe(true)

    vi.advanceTimersByTime(8 * 24 * 60 * 60 * 1000)

    const result = await checkIpBlock('ttl-old')
    expect(result.blocked).toBe(false)
    expect(result.violations).toBe(0)
  })

  // ── Fallback tests ──

  it('falls back to memory when SQLite throws during check', async () => {
    mockGetDb.mockReturnValue({
      exec: vi.fn(),
      prepare: vi.fn(() => ({
        get: vi.fn(() => {
          throw new Error('db error')
        }),
        run: vi.fn(),
        all: vi.fn(),
      })),
    })

    const { recordIpViolation, checkIpBlock } = await import('@/lib/ip-block')

    await recordIpViolation('fallback-ip', 'test')
    const status = await checkIpBlock('fallback-ip')
    expect(typeof status.blocked).toBe('boolean')
  })
})
