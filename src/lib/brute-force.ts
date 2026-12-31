const MAX_ATTEMPTS = 5
const LOCKOUT_DURATION_MS = 15 * 60 * 1000
const PROGRESSIVE_DELAY_BASE_MS = 1000
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000
const STALE_ENTRY_TTL_MS = 30 * 60 * 1000

interface BruteForceEntry {
  attempts: number
  lockedUntil: number | null
  lastAttempt: number
}

const attemptsMap = new Map<string, BruteForceEntry>()
let lastCleanup = Date.now()

function sweep(): void {
  const now = Date.now()
  if (now - lastCleanup < CLEANUP_INTERVAL_MS) return

  for (const [identifier, entry] of attemptsMap) {
    if (entry.lockedUntil !== null && now >= entry.lockedUntil) {
      attemptsMap.delete(identifier)
      continue
    }
    if (now - entry.lastAttempt > STALE_ENTRY_TTL_MS) {
      attemptsMap.delete(identifier)
    }
  }

  lastCleanup = now
}

function makeCompoundKey(identifier: string, ip?: string): string {
  return ip ? `${ip}::${identifier}` : identifier
}

export function checkBruteForce(identifier: string, ip?: string): { allowed: boolean; retryAfterMs?: number; delayMs: number } {
  sweep()
  const key = makeCompoundKey(identifier, ip)
  const entry = attemptsMap.get(key)
  if (!entry) return { allowed: true, delayMs: 0 }

  const now = Date.now()

  if (entry.lockedUntil !== null && now < entry.lockedUntil) {
    return {
      allowed: false,
      retryAfterMs: entry.lockedUntil - now,
      delayMs: 0,
    }
  }

  if (entry.lockedUntil !== null && now >= entry.lockedUntil) {
    return { allowed: true, delayMs: 0 }
  }

  if (entry.attempts < MAX_ATTEMPTS && entry.attempts > 0) {
    return {
      allowed: true,
      delayMs: PROGRESSIVE_DELAY_BASE_MS * Math.pow(2, entry.attempts - 1),
    }
  }

  return { allowed: true, delayMs: 0 }
}

export function recordFailedAttempt(identifier: string, ip?: string): void {
  const now = Date.now()
  const key = makeCompoundKey(identifier, ip)
  let entry = attemptsMap.get(key)

  if (!entry) {
    entry = { attempts: 0, lockedUntil: null, lastAttempt: now }
    attemptsMap.set(key, entry)
  }

  entry.attempts++
  entry.lastAttempt = now

  if (entry.attempts >= MAX_ATTEMPTS) {
    entry.lockedUntil = now + LOCKOUT_DURATION_MS
  }
}

export function resetAttempts(identifier: string, ip?: string): void {
  const key = makeCompoundKey(identifier, ip)
  attemptsMap.delete(key)
}

export function cleanupExpiredBruteForce(): void {
  const now = Date.now()

  for (const [identifier, entry] of attemptsMap) {
    if (entry.lockedUntil !== null && now >= entry.lockedUntil) {
      attemptsMap.delete(identifier)
      continue
    }
    if (now - entry.lastAttempt > STALE_ENTRY_TTL_MS) {
      attemptsMap.delete(identifier)
    }
  }

  lastCleanup = now
}
