/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
interface IpBlockEntry {
  violations: number
  blockedUntil: number | null
  lastViolation: number
  reason: string
}

interface IpBlockStatus {
  blocked: boolean
  reason?: string
  remainingMs?: number
  violations: number
}

const BLOCK_LEVELS = [
  { durationMs: 5 * 60 * 1000, label: 'short' },
  { durationMs: 30 * 60 * 1000, label: 'medium' },
  { durationMs: 24 * 60 * 60 * 1000, label: 'long' },
] as const

const MAX_VIOLATIONS_BEFORE_PERMA = 10
const MEMORY_MAX_ENTRIES = 5_000
const TTL_CLEANUP_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000
const MEMORY_SWEEP_INTERVAL_MS = 5 * 60 * 1000

const memoryBlockMap = new Map<string, IpBlockEntry>()
let lastMemoryCleanup = Date.now()

// ── Supabase REST API ──

function getSupabaseConfig(): { url: string; key: string } | null {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL || process.env.SUPABASE_URL || ''
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || ''
  if (!url || !key) return null
  return { url, key }
}

async function supabaseCheck(ip: string): Promise<IpBlockStatus | null> {
  const config = getSupabaseConfig()
  if (!config) return null

  try {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 3000)
    const res = await fetch(
      `${config.url}/rest/v1/ip_blocks?ip=eq.${encodeURIComponent(ip)}&select=violations,blocked_until,reason`,
      {
        headers: {
          apikey: config.key,
          Authorization: `Bearer ${config.key}`,
        },
        signal: controller.signal,
      },
    )
    clearTimeout(timeout)
    if (!res.ok) return null
    const data = (await res.json()) as Array<{
      violations: number
      blocked_until: number | null
      reason: string | null
    }>
    if (!data.length) return { blocked: false, violations: 0 }

    const row = data[0]
    const now = Date.now()

    if (row.violations >= MAX_VIOLATIONS_BEFORE_PERMA) {
      return {
        blocked: true,
        reason: row.reason || 'Permanent block',
        remainingMs: -1,
        violations: row.violations,
      }
    }

    if (row.blocked_until !== null && now < row.blocked_until) {
      return {
        blocked: true,
        reason: row.reason || undefined,
        remainingMs: row.blocked_until - now,
        violations: row.violations,
      }
    }

    return { blocked: false, violations: row.violations }
  } catch {
    return null
  }
}

async function supabaseRecord(ip: string, reason: string): Promise<boolean> {
  const config = getSupabaseConfig()
  if (!config) return false

  try {
    const checkController = new AbortController()
    const checkTimeout = setTimeout(() => checkController.abort(), 3000)
    const checkRes = await fetch(
      `${config.url}/rest/v1/ip_blocks?ip=eq.${encodeURIComponent(ip)}&select=violations`,
      {
        headers: {
          apikey: config.key,
          Authorization: `Bearer ${config.key}`,
        },
        signal: checkController.signal,
      },
    )
    clearTimeout(checkTimeout)
    if (!checkRes.ok) return false

    const existing = (await checkRes.json()) as Array<{ violations: number }>
    const currentViolations = existing.length ? existing[0].violations : 0
    const newViolations = currentViolations + 1
    const now = Date.now()

    const levelIndex = Math.min(newViolations - 1, BLOCK_LEVELS.length - 1)
    const blockedUntil =
      newViolations >= MAX_VIOLATIONS_BEFORE_PERMA
        ? null
        : now + BLOCK_LEVELS[levelIndex].durationMs

    const upsertController = new AbortController()
    const upsertTimeout = setTimeout(() => upsertController.abort(), 3000)
    const upsertRes = await fetch(`${config.url}/rest/v1/ip_blocks`, {
      method: 'POST',
      headers: {
        apikey: config.key,
        Authorization: `Bearer ${config.key}`,
        'Content-Type': 'application/json',
        Prefer: 'resolution=merge-duplicates',
      },
      body: JSON.stringify({
        ip,
        violations: newViolations,
        blocked_until: blockedUntil,
        last_violation: now,
        reason,
      }),
      signal: upsertController.signal,
    })
    clearTimeout(upsertTimeout)

    // Sync memory fallback to match Supabase
    memoryBlockMap.set(ip, {
      violations: newViolations,
      blockedUntil,
      lastViolation: now,
      reason,
    })

    return upsertRes.ok
  } catch {
    return false
  }
}

async function supabaseClear(ip: string): Promise<boolean> {
  const config = getSupabaseConfig()
  if (!config) return false

  try {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 3000)
    const res = await fetch(
      `${config.url}/rest/v1/ip_blocks?ip=eq.${encodeURIComponent(ip)}`,
      {
        method: 'DELETE',
        headers: {
          apikey: config.key,
          Authorization: `Bearer ${config.key}`,
        },
        signal: controller.signal,
      },
    )
    clearTimeout(timeout)
    return res.ok
  } catch {
    return false
  }
}

// ── Memory helpers ──

function sweepExpiredMemoryEntries(): void {
  const now = Date.now()
  if (now - lastMemoryCleanup < MEMORY_SWEEP_INTERVAL_MS) return

  for (const [ip, entry] of memoryBlockMap) {
    if (entry.violations >= MAX_VIOLATIONS_BEFORE_PERMA) {
      continue
    }
    if (now - entry.lastViolation > TTL_CLEANUP_INTERVAL_MS) {
      memoryBlockMap.delete(ip)
    }
  }

  lastMemoryCleanup = now
}

function memoryCheck(ip: string): IpBlockStatus {
  sweepExpiredMemoryEntries()

  const entry = memoryBlockMap.get(ip)
  if (!entry) return { blocked: false, violations: 0 }

  const now = Date.now()

  if (entry.violations >= MAX_VIOLATIONS_BEFORE_PERMA) {
    return {
      blocked: true,
      reason: entry.reason || 'Permanent block',
      remainingMs: -1,
      violations: entry.violations,
    }
  }

  if (entry.blockedUntil !== null) {
    if (now < entry.blockedUntil) {
      return {
        blocked: true,
        reason: entry.reason,
        remainingMs: entry.blockedUntil - now,
        violations: entry.violations,
      }
    }
    entry.blockedUntil = null
    return { blocked: false, violations: entry.violations }
  }

  return { blocked: false, violations: entry.violations }
}

function memoryRecordViolation(ip: string, reason: string): void {
  const now = Date.now()
  const existing = memoryBlockMap.get(ip)

  if (!existing) {
    memoryBlockMap.set(ip, {
      violations: 1,
      blockedUntil: now + BLOCK_LEVELS[0].durationMs,
      lastViolation: now,
      reason,
    })
    return
  }

  const newViolations = existing.violations + 1
  const levelIndex = Math.min(newViolations - 1, BLOCK_LEVELS.length - 1)

  existing.violations = newViolations
  existing.blockedUntil =
    newViolations >= MAX_VIOLATIONS_BEFORE_PERMA
      ? null
      : now + BLOCK_LEVELS[levelIndex].durationMs
  existing.lastViolation = now
  existing.reason = reason

  if (memoryBlockMap.size > MEMORY_MAX_ENTRIES) {
    const oldestKey = memoryBlockMap.keys().next().value
    if (oldestKey) memoryBlockMap.delete(oldestKey)
  }
}

export async function initIpBlockTable(): Promise<void> {
  // No-op for Edge compatibility
}

export async function checkIpBlock(ip: string): Promise<IpBlockStatus> {
  const supRes = await supabaseCheck(ip)
  if (supRes !== null) return supRes
  return memoryCheck(ip)
}

export async function recordIpViolation(ip: string, reason: string): Promise<void> {
  const supOk = await supabaseRecord(ip, reason)
  if (supOk) return
  memoryRecordViolation(ip, reason)
}

export async function clearIpBlock(ip: string): Promise<void> {
  await supabaseClear(ip).catch(() => {})
  memoryBlockMap.delete(ip)
}
