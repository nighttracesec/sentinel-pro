'use strict';
/**
 * M1 M0 CONTEXT FEED (shadow-first, read-only).
 * Provides a minimal, READ-ONLY representation of M0's verdict on the same
 * package so M1 can report differential/A/B/C/D and distinguish native vs
 * assisted proof. NEVER mutates M0. In sandbox, verdicts come from a registry.
 */
function m0VerdictFor(id, verdictTable) {
  if (!verdictTable || !(id in verdictTable)) return null;
  const v = verdictTable[id];
  return { id, verdict: v.verdict === 'BLOCK' ? 'BLOCK' : v.verdict === 'MISS' ? 'MISS' : v.verdict === 'FP' ? 'FP' : v.verdict === 'TN' ? 'PASS' : v.verdict };
}

module.exports = { m0VerdictFor };