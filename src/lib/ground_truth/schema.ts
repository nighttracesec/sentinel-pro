/**
 * Ground Truth Data Model — real-repository validation.
 *
 * The Cloud scanner is calibrated against REAL PRs, not just synthetic fixtures.
 * This module defines the canonical schema shared by the calibration harness
 * (scripts/ground_truth/) and the Cloud feedback loop (API + local-db/Supabase).
 *
 * THREE DISTINCT DOMAINS, never cross-fed at runtime (see retention.ts):
 *   1. Scan Result      — scan_runs / scan_findings. Engine evidence. The DB copy
 *                         is a temporary buffer (TTL 14d); the client's JSON
 *                         export is the permanent record.
 *   2. Human Feedback   — finding_feedback / pr_outcomes. Reviewer decisions.
 *                         Read ONLY by the offline calibration layer. The engine
 *                         never reads them, so clicks can never rewrite weights,
 *                         severities or thresholds (no poisoning / bot signal).
 *   3. Offline Calibration — a pure derivation (calibrate()) over domains 1+2,
 *                         exported as calibration.json/md. Never fed back in.
 *
 * Existing tables are EXTENDED, not duplicated:
 *   - finding_feedback already exists (verdict TP/FP/TN/FN/UNKNOWN/IGNORED).
 *   - New tables: scan_runs, scan_findings, pr_outcomes.
 *
 * Privacy-first: we persist snippet HASHES (not raw snippets) and repo hashes
 * for public repositories; never PII, tokens, or file contents. All raw rows
 * expire via purgeExpiredRaw() (retention.ts) after the client export exists.
 */

export type Verdict = 'TP' | 'FP' | 'TN' | 'FN' | 'UNKNOWN' | 'IGNORED'

export type PrOutcome = 'MERGED' | 'REJECTED' | 'CLOSED'

/** Engine-level per-PR verdict — the client-facing unit of evaluation. */
export type PrVerdict = 'PASS' | 'REVIEW' | 'BLOCK' | 'INCONCLUSIVE'

export interface ScanRun {
  /** id: uuid */
  id: string
  repoFullName: string
  repoHash?: string
  prNumber: number
  prTitle: string
  branch: string
  headSha: string
  authorLogin?: string
  /** Classified from changed file extensions + manifests. */
  languages: string[]
  frameworks: string[]
  filesChanged: number
  locAdded: number
  locDeleted: number
  scannerVersion?: string
  engineVersion: number
  durationMs: number
  findingsTotal: number
  /**
   * Engine verdict for the whole PR: BLOCK (CRITICAL threat / kill chain),
   * REVIEW (HIGH signals), INCONCLUSIVE (scan degraded: parser errors, no diff,
   * engine fault), PASS (otherwise). Derived deterministically from the run —
   * the KPI unit that PR authors actually see.
   */
  verdict?: PrVerdict
  /** True when the scan could not analyze the PR fully (parser errors, empty diff, timeout). */
  scanDegraded?: boolean
  scannedAt: string
}

export interface ScanFinding {
  id: string
  scanRunId: string
  /** Stable rule identifier (not the human message). */
  detectorId: string
  type: string
  severity: string
  riskLevel: number
  /** 0..1 — model confidence captured at scan time when the engine emits it. */
  confidence?: number
  filePath: string
  lineNumber: number
  category?: string
  origin?: string
  analysisType?: string
  /** sha256 of the raw snippet — raw content is never persisted. */
  snippetHash?: string
  dedupKey: string
  /** unique(scanRunId, dedupKey) */
}

export interface FindingFeedback {
  id: string
  scanFindingId: string
  verdict: Verdict
  reason?: string
  reviewer: string
  /** ISO timestamp of the decision — enables time-to-review metrics. */
  decidedAt: string
  /** ms between scan and decision — average review time. */
  timeToDecideMs?: number | null
}

export interface PrOutcomeRecord {
  id: string
  repoFullName: string
  prNumber: number
  headSha: string
  outcome: PrOutcome
  reviewer: string
  reviewedAt: string
  /** ms between scan and PR merge/reject — full-cycle latency. */
  reviewDurationMs: number
}

// ─── SQL DDL (reference — applied via local-db migration / Supabase) ─────────

export const SCAN_RUNS_DDL = `
CREATE TABLE IF NOT EXISTS scan_runs (
  id TEXT PRIMARY KEY,
  repo_full_name TEXT NOT NULL,
  repo_hash TEXT,
  pr_number INTEGER NOT NULL,
  pr_title TEXT,
  branch TEXT,
  head_sha TEXT,
  author_login TEXT,
  languages TEXT NOT NULL DEFAULT '[]',
  frameworks TEXT NOT NULL DEFAULT '[]',
  files_changed INTEGER DEFAULT 0,
  loc_added INTEGER DEFAULT 0,
  loc_deleted INTEGER DEFAULT 0,
  scanner_version TEXT,
  engine_version INTEGER DEFAULT 2,
  duration_ms INTEGER DEFAULT 0,
  findings_total INTEGER DEFAULT 0,
  verdict TEXT CHECK(verdict IN ('PASS','REVIEW','BLOCK','INCONCLUSIVE')),
  scan_degraded INTEGER DEFAULT 0,
  scanned_at TEXT DEFAULT (datetime('now')),
  UNIQUE(repo_full_name, pr_number, head_sha)
);`

export const SCAN_FINDINGS_DDL = `
CREATE TABLE IF NOT EXISTS scan_findings (
  id TEXT PRIMARY KEY,
  scan_run_id TEXT NOT NULL,
  detector_id TEXT NOT NULL,
  type TEXT NOT NULL,
  severity TEXT NOT NULL,
  risk_level INTEGER DEFAULT 0,
  file_path TEXT NOT NULL,
  line_number INTEGER DEFAULT 0,
  category TEXT,
  origin TEXT,
  analysis_type TEXT,
  snippet_hash TEXT,
  dedup_key TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (scan_run_id) REFERENCES scan_runs(id),
  UNIQUE(scan_run_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_run ON scan_findings(scan_run_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_detector ON scan_findings(detector_id);`

/** Extension of the existing finding_feedback table. */
export const FINDING_FEEDBACK_EXTEND_DDL = `
ALTER TABLE finding_feedback ADD COLUMN scan_finding_id TEXT;
ALTER TABLE finding_feedback ADD COLUMN decided_at TEXT;
ALTER TABLE finding_feedback ADD COLUMN time_to_decide_ms INTEGER;`

export const PR_OUTCOMES_DDL = `
CREATE TABLE IF NOT EXISTS pr_outcomes (
  id TEXT PRIMARY KEY,
  repo_full_name TEXT NOT NULL,
  pr_number INTEGER NOT NULL,
  head_sha TEXT,
  outcome TEXT NOT NULL CHECK(outcome IN ('MERGED', 'REJECTED', 'CLOSED')),
  reviewer TEXT,
  reviewed_at TEXT DEFAULT (datetime('now')),
  review_duration_ms INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pr_outcomes_repo_pr ON pr_outcomes(repo_full_name, pr_number);`

// ─── Calibration metrics (derived, computed on demand) ──────────────────────

export interface DetectorCalibration {
  detectorId: string
  type: string
  total: number
  tp: number
  fp: number
  ignored: number
  unknown: number
  /** tp / (tp + fp) — only when verdicts exist. */
  precision: number | null
  /** fp / (tp + fp) — FP rate per detector. */
  fpRate: number | null
  /** tp / (tp + fn) — null until labeled negatives (TN/FN) are recorded. */
  recall: number | null
  /** 2*tp / (2*tp + fp + fn) — null until labeled negatives (TN/FN) are recorded. */
  f1: number | null
  /**
   * Matthews Correlation Coefficient.
   * (tp*tn - fp*fn) / sqrt((tp+fp)(tp+fn)(tn+fp)(tn+fn)) — null while our scan
   * data has no labeled negatives (today only TP/FP/IGNORED/UNKNOWN occur).
   */
  mcc: number | null
}

export interface ConfidenceBucket {
  /** e.g. "0.0-0.1", "0.9-1.0" — one of 10 equal confidence buckets. */
  bucket: string
  min: number
  max: number
  n: number
  /** TP/(TP+FP) within the bucket — null when the bucket is unpopulated. */
  tpRate: number | null
  /** Mean confidence within the bucket — null when the bucket is unpopulated. */
  meanConfidence: number | null
}

export interface LanguageCalibration {
  language: string
  findings: number
  fp: number
  /** fp / findings — the "FP por lenguaje" signal. */
  fpRate: number | null
  accepted: number
}

export interface SeverityUsefulness {
  severity: string
  total: number
  /** % of findings at this severity that were FIXED or TP. */
  usefulRate: number | null
  ignoredRate: number | null
}

export interface CalibrationSnapshot {
  generatedAt: string
  engineVersion: number
  totalScans: number
  totalFindings: number
  decisions: number
  byDetector: DetectorCalibration[]
  byLanguage: LanguageCalibration[]
  severityUsefulness: SeverityUsefulness[]
  /** Per-PR verdict distribution (PASS/REVIEW/BLOCK/INCONCLUSIVE). */
  prVerdicts: {
    pass: number
    review: number
    block: number
    inconclusive: number
  }
  /** Client-facing KPI: "bloqueados X de Y PRs" — block of total runs. */
  blockedOf: string | null
  avgTimeToDecideMs: number | null
  /** Verdict distribution compared across engine versions = calibration drift. */
  calibrationDrift: {
    engineA: number
    engineB: number
    precisionA: number | null
    precisionB: number | null
    driftDetected: boolean
  } | null
  /**
   * Confidence calibration: binned ECE over decided (TP/FP) findings that carry
   * a confidence. Null until findings have both confidence and a verdict.
   */
  confidenceCalibration: {
    buckets: ConfidenceBucket[]
    /** Expected Calibration Error = mean over populated buckets of |tpRate - meanConfidence| weighted by n. */
    ece: number | null
    /** Fraction of decided findings that carry a confidence value (0..1). */
    coverage: number
  } | null
}
