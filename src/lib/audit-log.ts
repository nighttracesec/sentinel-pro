import { getDb } from './local-db'
import crypto from 'crypto'

export type SecurityEventType =
  | 'WAF_BLOCK'
  | 'IP_BLOCK'
  | 'IP_UNBLOCK'
  | 'RATE_LIMIT_EXCEEDED'
  | 'CSRF_FAILURE'
  | 'BRUTE_FORCE_LOCKOUT'
  | 'AUTH_SUCCESS'
  | 'AUTH_FAILURE'

export type SecuritySeverity = 'info' | 'warning' | 'error' | 'critical'

export interface SecurityEvent {
  id: string
  event_type: SecurityEventType
  identifier: string
  severity: SecuritySeverity
  details: Record<string, unknown> | null
  created_at: string
}

const MAX_MEMORY_EVENTS = 1000
const memoryBuffer: SecurityEvent[] = []

function generateId(): string {
  return crypto.randomUUID()
}

function getTimestamp(): string {
  return new Date().toISOString()
}

export function initAuditTable(): void {
  try {
    const db = getDb()
    db.exec(`
      CREATE TABLE IF NOT EXISTS security_audit_log (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        identifier TEXT NOT NULL,
        severity TEXT NOT NULL,
        details TEXT,
        created_at TEXT NOT NULL
      )
    `)
    db.exec('CREATE INDEX IF NOT EXISTS idx_sal_event_type ON security_audit_log(event_type)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_sal_created_at ON security_audit_log(created_at)')
  } catch {
    // best-effort table creation
  }
}

function tryInitTable(): void {
  try {
    initAuditTable()
  } catch (e) {
    console.error('[AUDIT-LOG] Failed to initialize audit table:', e)
  }
}

let tableInitialized = false

export function ensureAuditTable(): void {
  if (tableInitialized) return
  tryInitTable()
  tableInitialized = true
}

// No module-level side effect — call ensureAuditTable explicitly

export function logSecurityEvent(
  type: SecurityEventType,
  identifier: string,
  severity: SecuritySeverity,
  details?: Record<string, unknown>,
): void {
  const event: SecurityEvent = {
    id: generateId(),
    event_type: type,
    identifier,
    severity,
    details: details ?? null,
    created_at: getTimestamp(),
  }

  try {
    ensureAuditTable()
    const db = getDb()
    const stmt = db.prepare(
      'INSERT INTO security_audit_log (id, event_type, identifier, severity, details, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    stmt.run(
      event.id,
      event.event_type,
      event.identifier,
      event.severity,
      event.details ? JSON.stringify(event.details) : null,
      event.created_at,
    )
    return
  } catch (e) {
    console.error('[AUDIT-LOG] SQLite insert failed, falling back to memory:', e)
  }

  memoryBuffer.push(event)
  if (memoryBuffer.length > MAX_MEMORY_EVENTS) {
    memoryBuffer.splice(0, memoryBuffer.length - MAX_MEMORY_EVENTS)
  }
}

export function getRecentEvents(limit: number = 50): SecurityEvent[] {
  try {
    const db = getDb()
    const stmt = db.prepare(
      'SELECT id, event_type, identifier, severity, details, created_at FROM security_audit_log ORDER BY created_at DESC LIMIT ?',
    )
    const rows = stmt.all(limit) as Array<{
      id: string
      event_type: string
      identifier: string
      severity: string
      details: string | null
      created_at: string
    }>
    return rows.map(mapRow)
  } catch (e) {
    console.error('[AUDIT-LOG] SQLite read failed, falling back to memory:', e)
    return [...memoryBuffer]
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .slice(0, limit)
  }
}

export function getEventsByType(type: SecurityEventType, limit: number = 50): SecurityEvent[] {
  try {
    const db = getDb()
    const stmt = db.prepare(
      'SELECT id, event_type, identifier, severity, details, created_at FROM security_audit_log WHERE event_type = ? ORDER BY created_at DESC LIMIT ?',
    )
    const rows = stmt.all(type, limit) as Array<{
      id: string
      event_type: string
      identifier: string
      severity: string
      details: string | null
      created_at: string
    }>
    return rows.map(mapRow)
  } catch (e) {
    console.error('[AUDIT-LOG] SQLite type query failed, falling back to memory:', e)
    return [...memoryBuffer]
      .filter((e) => e.event_type === type)
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .slice(0, limit)
  }
}

function mapRow(row: {
  id: string
  event_type: string
  identifier: string
  severity: string
  details: string | null
  created_at: string
}): SecurityEvent {
  return {
    id: row.id,
    event_type: row.event_type as SecurityEventType,
    identifier: row.identifier,
    severity: row.severity as SecuritySeverity,
    details: row.details ? JSON.parse(row.details) : null,
    created_at: row.created_at,
  }
}
