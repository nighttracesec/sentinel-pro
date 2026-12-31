/**
 * Sentinel: Investigation gateway — session budget (INV-17)
 *
 * Binds a composed investigation session so an agent/MCP caller cannot chain an
 * unbounded number of queries in one request session. The budget is a mutable
 * usage ledger: `checkSessionBudget` PROJECTS the next operation against the
 * remaining allowances and, only when the operation fits, RESERVES it by
 * advancing the counters. Because a denied check never consumes, two racing
 * dispatches cannot both reserve the last slot (check-then-execute).
 *
 * Denials are ordered so the tightest security-relevant limit is reported
 * first: sensitive-query exhaustion, then operations, then result volume.
 */

export type SessionBudgetReason = 'SENSITIVE' | 'OPERATIONS' | 'RESULTS' | 'BYTES';

export interface SessionBudget {
  maxOperations: number;
  maxResults: number;
  maxBytes: number;
  maxSensitiveQueries: number;
  operationsUsed: number;
  resultsUsed: number;
  bytesUsed: number;
  sensitiveQueriesUsed: number;
}

export interface SessionBudgetLimits {
  maxOperations?: number;
  maxResults?: number;
  maxBytes?: number;
  maxSensitiveQueries?: number;
}

export interface SessionBudgetMeta {
  results?: number;
  bytes?: number;
  sensitive?: boolean;
}

/** Session defaults: 50 ops / 500 result nodes / 1 MB / 10 sensitive queries. */
export const DEFAULT_SESSION_LIMITS = {
  maxOperations: 50,
  maxResults: 500,
  maxBytes: 1_000_000,
  maxSensitiveQueries: 10,
} as const;

export function createSessionBudget(limits: SessionBudgetLimits = {}): SessionBudget {
  return {
    maxOperations: limits.maxOperations ?? DEFAULT_SESSION_LIMITS.maxOperations,
    maxResults: limits.maxResults ?? DEFAULT_SESSION_LIMITS.maxResults,
    maxBytes: limits.maxBytes ?? DEFAULT_SESSION_LIMITS.maxBytes,
    maxSensitiveQueries: limits.maxSensitiveQueries ?? DEFAULT_SESSION_LIMITS.maxSensitiveQueries,
    operationsUsed: 0,
    resultsUsed: 0,
    bytesUsed: 0,
    sensitiveQueriesUsed: 0,
  };
}

/**
 * Project the next operation against the budget. On success the projected usage
 * is RESERVED (counters advance); on denial nothing is consumed. Returns
 * `{ allowed: true }` or `{ allowed: false, reason }`.
 */
export function checkSessionBudget(
  budget: SessionBudget,
  _operation: string,
  meta: SessionBudgetMeta = {},
): { allowed: boolean; reason?: SessionBudgetReason } {
  const results = meta.results ?? 0;
  const bytes = meta.bytes ?? 0;
  const sensitive = meta.sensitive === true;

  if (budget.sensitiveQueriesUsed + (sensitive ? 1 : 0) > budget.maxSensitiveQueries) {
    return { allowed: false, reason: 'SENSITIVE' };
  }
  if (budget.operationsUsed + 1 > budget.maxOperations) {
    return { allowed: false, reason: 'OPERATIONS' };
  }
  if (budget.resultsUsed + results > budget.maxResults) {
    return { allowed: false, reason: 'RESULTS' };
  }
  if (budget.bytesUsed + bytes > budget.maxBytes) {
    return { allowed: false, reason: 'BYTES' };
  }

  budget.sensitiveQueriesUsed += sensitive ? 1 : 0;
  budget.operationsUsed += 1;
  budget.resultsUsed += results;
  budget.bytesUsed += bytes;
  return { allowed: true };
}
