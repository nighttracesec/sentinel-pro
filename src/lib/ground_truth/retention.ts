/**
 * Retention Policy — the three-domain model with short TTLs.
 *
 * Sentinel stores three DISTINCT domains with zero cross-contamination at scan
 * time (the engine never reads feedback; feedback never rewrites engine weights):
 *
 *   1. Scan Result      — scan_runs / scan_findings. The engine's evidence output.
 *                         The client's JSON export is their permanent record; the
 *                         DB copy is a temporary buffer for the offline pipeline.
 *   2. Human Feedback   — finding_feedback / pr_outcomes. Reviewer decisions used
 *                         ONLY for measurement, auditing and dataset building.
 *                         Never consulted by the engine during a scan.
 *   3. Offline Calibration — a PURE derivation (calibrate()) over the first two,
 *                         exported as calibration.json/md. Never read back into
 *                         severity/weights/thresholds at runtime.
 *
 * All raw rows expire on a short TTL. The export (runs.json/calibration.json)
 * is written BEFORE purging, so the client keeps their history and the DB only
 * ever holds a temporary buffer. No PII, tokens, or file contents are stored —
 * only snippet hashes and repo hashes (see schema.ts).
 */

export const RETENTION_DAYS = {
  /** scan_runs + scan_findings raw rows. */
  scanResults: 14,
  /** finding_feedback (human verdicts) — the most sensitive domain. */
  humanFeedback: 14,
  /** pr_outcomes (merged/rejected). */
  prOutcomes: 14,
} as const;

export type RetentionDomain = keyof typeof RETENTION_DAYS;

/** Single env override keeps the policy one-knob: SENTINEL_RETENTION_DAYS. */
export function retentionDaysFor(domain: RetentionDomain): number {
  const env = process.env['SENTINEL_RETENTION_DAYS'];
  const parsed = env ? Number.parseInt(env, 10) : Number.NaN;
  if (Number.isFinite(parsed) && parsed > 0) return parsed;
  return RETENTION_DAYS[domain];
}

export interface PurgeResult {
  scanRuns: number;
  scanFindings: number;
  feedback: number;
  prOutcomes: number;
}

/**
 * Deletes raw rows older than the retention TTL. FK-safe order:
 * feedback → findings → runs → outcomes. Timestamps are compared with
 * julianday() so both SQLite datetime('now') and ISO-8601-with-Z values
 * (written by the harness) sort consistently.
 */
export function purgeExpiredRaw(
  db: { prepare(sql: string): { run(...params: unknown[]): { changes: number } } },
  now: Date = new Date(),
): PurgeResult {
  const days = retentionDaysFor('scanResults');
  // julianday units are days; cutoff is "now minus TTL" in those units.
  const cutoff = now.getTime() / 86400000 + 2440587.5 - days;

  const delFeedback = db.prepare(
    `DELETE FROM finding_feedback
     WHERE julianday(COALESCE(decided_at, created_at)) < ?`
  );
  const delFindings = db.prepare(
    `DELETE FROM scan_findings
     WHERE scan_run_id IN (
       SELECT id FROM scan_runs
       WHERE julianday(scanned_at) < ?
     )`
  );
  const delRuns = db.prepare(
    `DELETE FROM scan_runs
     WHERE julianday(scanned_at) < ?`
  );
  const delOutcomes = db.prepare(
    `DELETE FROM pr_outcomes
     WHERE julianday(reviewed_at) < ?`
  );

  const feedback = delFeedback.run(cutoff).changes;
  const scanFindings = delFindings.run(cutoff).changes;
  const scanRuns = delRuns.run(cutoff).changes;
  const prOutcomes = delOutcomes.run(cutoff).changes;

  return { scanRuns, scanFindings, feedback, prOutcomes };
}
