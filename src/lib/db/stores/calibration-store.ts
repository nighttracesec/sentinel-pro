/**
 * Calibration Store — persists ground-truth scan data (scan_runs, scan_findings,
 * finding_feedback, pr_outcomes) and computes calibration metrics from real
 * human verdicts. Single source of truth for the calibration pipeline.
 */

import { getDb, randomId } from '@/lib/local-db';
import { languageOf } from '@/lib/ground_truth/classify';
import type {
  ScanRun, ScanFinding, FindingFeedback, PrOutcomeRecord,
  CalibrationSnapshot, DetectorCalibration, ConfidenceBucket, LanguageCalibration,
  SeverityUsefulness, Verdict,
} from '@/lib/ground_truth/schema';

export interface FeedbackInput {
  scanFindingId: string;
  verdict: Verdict;
  reason?: string;
  reviewer: string;
}

export interface PrOutcomeInput {
  repoFullName: string;
  prNumber: number;
  headSha: string;
  outcome: PrOutcomeRecord['outcome'];
  reviewer: string;
  reviewDurationMs?: number | null;
}

export function ingestScanData(runs: ScanRun[], findings: ScanFinding[]): { runs: number; findings: number } {
  const db = getDb();
  const insertRun = db.prepare(`
    INSERT OR IGNORE INTO scan_runs
      (id, repo_full_name, repo_hash, pr_number, pr_title, branch, head_sha, author_login,
       languages, frameworks, files_changed, loc_added, loc_deleted, scanner_version,
       engine_version, duration_ms, findings_total, verdict, scan_degraded, scanned_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const insertFinding = db.prepare(`
    INSERT OR IGNORE INTO scan_findings
      (id, scan_run_id, detector_id, type, severity, risk_level, file_path, line_number,
       category, origin, analysis_type, snippet_hash, dedup_key, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const runTx = db.transaction((runsTx: ScanRun[]) => {
    let inserted = 0;
    for (const r of runsTx) {
      const res = insertRun.run(
        r.id, r.repoFullName, r.repoHash || null, r.prNumber, r.prTitle, r.branch,
        r.headSha, r.authorLogin || null, JSON.stringify(r.languages), JSON.stringify(r.frameworks),
        r.filesChanged, r.locAdded, r.locDeleted, r.scannerVersion, r.engineVersion,
        r.durationMs, r.findingsTotal, r.verdict || null, r.scanDegraded ? 1 : 0, r.scannedAt,
      );
      inserted += res.changes;
    }
    return inserted;
  });

  const findingTx = db.transaction((findsTx: ScanFinding[]) => {
    let inserted = 0;
    for (const f of findsTx) {
      const res = insertFinding.run(
        f.id, f.scanRunId, f.detectorId, f.type, f.severity, f.riskLevel, f.filePath,
        f.lineNumber || 0, f.category || null, f.origin || null, f.analysisType || null,
        f.snippetHash || null, f.dedupKey, new Date().toISOString(),
      );
      inserted += res.changes;
    }
    return inserted;
  });

  return { runs: runTx(runs), findings: findingTx(findings) };
}

/**
 * Resolve the repo a ground-truth finding belongs to (for ownership checks).
 * scan_findings has no user column; the finding's run carries the repo, and the
 * caller's authorization must be decided against that repo's owner.
 */
export function getFindingRepo(scanFindingId: string): string | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT r.repo_full_name AS repo
         FROM scan_findings f
         JOIN scan_runs r ON r.id = f.scan_run_id
        WHERE f.id = ?`,
    )
    .get(scanFindingId) as { repo: string } | undefined;
  return row?.repo ?? null;
}

export function recordFeedback(input: FeedbackInput): { id: string; timeToDecideMs: number | null } | null {
  const db = getDb();
  const finding = db.prepare('SELECT id, scan_run_id FROM scan_findings WHERE id = ?').get(input.scanFindingId) as { id: string; scan_run_id: string } | undefined;
  if (!finding) return null;

  const run = db.prepare('SELECT scanned_at FROM scan_runs WHERE id = ?').get(finding.scan_run_id) as { scanned_at: string } | undefined;
  const decidedAt = new Date().toISOString();
  let timeToDecideMs: number | null = null;
  if (run?.scanned_at) {
    const diff = Date.parse(decidedAt) - Date.parse(run.scanned_at);
    timeToDecideMs = Number.isFinite(diff) ? Math.max(0, diff) : null;
  }

  const id = randomId();
  db.prepare(`
    INSERT INTO finding_feedback
      (id, scan_job_id, repo_hash, rule_type, file_path, verdict, reason, comment, created_at, scan_finding_id, decided_at, time_to_decide_ms)
    VALUES (?, NULL, NULL, '', '', ?, ?, NULL, ?, ?, ?, ?)
  `).run(
    id, input.verdict, input.reason || '', new Date().toISOString(),
    input.scanFindingId, decidedAt, timeToDecideMs,
  );

  return { id, timeToDecideMs };
}

export function recordPrOutcome(input: PrOutcomeInput): void {
  const db = getDb();
  db.prepare(`
    INSERT INTO pr_outcomes (id, repo_full_name, pr_number, head_sha, outcome, reviewer, reviewed_at, review_duration_ms)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    randomId(), input.repoFullName, input.prNumber, input.headSha || null,
    input.outcome, input.reviewer, new Date().toISOString(), input.reviewDurationMs || null,
  );
}

/** Pure aggregation — shared by the harness and the API so metrics never drift. */
export function calibrate(
  runs: ScanRun[],
  findings: ScanFinding[],
  feedback: Array<FindingFeedback & { scanFindingId: string }>,
): CalibrationSnapshot {
  const timeToDecide: number[] = [];
  const verdictByFinding = new Map<string, Verdict>();
  for (const fb of feedback) {
    verdictByFinding.set(fb.scanFindingId, fb.verdict);
    if (fb.timeToDecideMs != null) timeToDecide.push(fb.timeToDecideMs);
  }

  const detectorMap = new Map<string, DetectorCalibration>();
  const detectorTnFn = new Map<string, { tn: number; fn: number }>();
  const languageMap = new Map<string, LanguageCalibration>();
  const severityMap = new Map<string, { total: number; useful: number; ignored: number; decided: number; tp: number; fp: number }>();

  for (const f of findings) {
    const verdict = verdictByFinding.get(f.id);

    let d = detectorMap.get(f.detectorId)
    if (!d) {
      d = { detectorId: f.detectorId, type: f.type, total: 0, tp: 0, fp: 0, ignored: 0, unknown: 0, precision: null, fpRate: null, recall: null, f1: null, mcc: null }
      detectorMap.set(f.detectorId, d)
    }
    d.total += 1;
    if (verdict === 'TP') d.tp += 1;
    else if (verdict === 'FP') d.fp += 1;
    else if (verdict === 'IGNORED') d.ignored += 1;
    else if (verdict === 'TN' || verdict === 'FN') {
      const tf = detectorTnFn.get(f.detectorId) || { tn: 0, fn: 0 };
      if (verdict === 'TN') tf.tn += 1;
      else tf.fn += 1;
      detectorTnFn.set(f.detectorId, tf);
    }
    else if (verdict) d.unknown += 1;

    const lang = languageOf(f.filePath);
    let lc = languageMap.get(lang);
    if (!lc) {
      lc = { language: lang, findings: 0, fp: 0, fpRate: null, accepted: 0 };
      languageMap.set(lang, lc);
    }
    lc.findings += 1;
    if (verdict === 'FP') lc.fp += 1;
    if (verdict === 'TP') lc.accepted += 1;

    let s = severityMap.get(f.severity);
    if (!s) {
      s = { total: 0, useful: 0, ignored: 0, decided: 0, tp: 0, fp: 0 };
      severityMap.set(f.severity, s);
    }
    s.total += 1;
    if (verdict === 'TP') { s.useful += 1; s.decided += 1; s.tp += 1; }
    else if (verdict === 'FP') { s.decided += 1; s.fp += 1; }
    else if (verdict === 'IGNORED') s.ignored += 1;
  }

  for (const d of detectorMap.values()) {
    const decided = d.tp + d.fp;
    d.precision = decided > 0 ? d.tp / decided : null;
    d.fpRate = decided > 0 ? d.fp / decided : null;
    const tf = detectorTnFn.get(d.detectorId);
    const tn = tf ? tf.tn : 0;
    const fn = tf ? tf.fn : 0;
    // Recall / F1 / MCC need labeled negatives (TN/FN). Our current scan data
    // only produces TP/FP/IGNORED/UNKNOWN, so these stay null until the day
    // TN/FN verdicts are recorded — the math below is the general form.
    const hasNegatives = tn > 0 || fn > 0;
    d.recall = hasNegatives && d.tp + fn > 0 ? d.tp / (d.tp + fn) : null;
    d.f1 = hasNegatives && (2 * d.tp) + d.fp + fn > 0 ? (2 * d.tp) / ((2 * d.tp) + d.fp + fn) : null;
    if (!hasNegatives || d.tp + d.fp === 0 || d.tp + fn === 0 || tn + d.fp === 0 || tn + fn === 0) {
      d.mcc = null;
    } else {
      d.mcc = (d.tp * tn - d.fp * fn) / Math.sqrt((d.tp + d.fp) * (d.tp + fn) * (tn + d.fp) * (tn + fn));
    }
  }

  // Confidence calibration: bin decided (TP/FP) findings that carry a confidence
  // into 10 equal buckets and measure Expected Calibration Error.
  const bucketAggs: Array<{ n: number; tp: number; fp: number; confidences: number[] }> = [];
  for (let i = 0; i < 10; i++) bucketAggs.push({ n: 0, tp: 0, fp: 0, confidences: [] });
  let decidedTotal = 0;
  let decidedWithConfidence = 0;
  for (const f of findings) {
    const verdict = verdictByFinding.get(f.id);
    if (verdict !== 'TP' && verdict !== 'FP') continue;
    decidedTotal += 1;
    const conf = f.confidence;
    if (typeof conf !== 'number' || Number.isNaN(conf) || conf < 0 || conf > 1) continue;
    decidedWithConfidence += 1;
    const idx = Math.min(9, Math.floor(conf * 10));
    const b = bucketAggs[idx];
    b.n += 1;
    if (verdict === 'TP') b.tp += 1;
    else b.fp += 1;
    b.confidences.push(conf);
  }
  let confidenceCalibration: CalibrationSnapshot['confidenceCalibration'] = null;
  if (decidedWithConfidence > 0) {
    const buckets: ConfidenceBucket[] = [];
    let eceSum = 0;
    for (let i = 0; i < 10; i++) {
      const b = bucketAggs[i];
      if (b.n === 0) continue;
      const tpRate = b.tp + b.fp > 0 ? b.tp / (b.tp + b.fp) : null;
      const meanConfidence = b.confidences.reduce((a, c) => a + c, 0) / b.n;
      if (tpRate !== null) eceSum += (b.n / decidedWithConfidence) * Math.abs(tpRate - meanConfidence);
      buckets.push({
        bucket: `${(i / 10).toFixed(1)}-${((i + 1) / 10).toFixed(1)}`,
        min: i / 10,
        max: (i + 1) / 10,
        n: b.n,
        tpRate,
        meanConfidence,
      });
    }
    confidenceCalibration = {
      buckets,
      ece: buckets.length > 0 ? eceSum : null,
      coverage: decidedTotal > 0 ? decidedWithConfidence / decidedTotal : 0,
    };
  }

  for (const lc of languageMap.values()) {
    const decided = lc.findings; // language-level: fp fraction of all findings in that language
    lc.fpRate = decided > 0 ? lc.fp / decided : null;
  }
  const severityUsefulness: SeverityUsefulness[] = [...severityMap.entries()].map(([severity, s]) => ({
    severity,
    total: s.total,
    usefulRate: s.total > 0 ? s.useful / s.total : null,
    ignoredRate: s.total > 0 ? s.ignored / s.total : null,
  })).sort((a, b) => (b.usefulRate || 0) - (a.usefulRate || 0));

  // Calibration drift: precision comparison across engine versions
  const engineVersions = [...new Set(runs.map(r => r.engineVersion))].sort((a, b) => a - b);
  let calibrationDrift: CalibrationSnapshot['calibrationDrift'] = null;
  if (engineVersions.length >= 2) {
    const runIdsByVersion = (v: number) => new Set(runs.filter(r => r.engineVersion === v).map(r => r.id));
    const precisionOf = (version: number): number | null => {
      const ids = runIdsByVersion(version);
      let tp = 0;
      let decided = 0;
      for (const f of findings) {
        if (!ids.has(f.scanRunId)) continue;
        const verdict = verdictByFinding.get(f.id);
        if (verdict === 'TP') { tp += 1; decided += 1; }
        else if (verdict === 'FP') decided += 1;
      }
      return decided > 0 ? tp / decided : null;
    };
    const precisionA = precisionOf(engineVersions[0]);
    const precisionB = precisionOf(engineVersions[engineVersions.length - 1]);
    calibrationDrift = {
      engineA: engineVersions[0],
      engineB: engineVersions[engineVersions.length - 1],
      precisionA,
      precisionB,
      driftDetected: precisionA !== null && precisionB !== null && Math.abs(precisionA - precisionB) > 0.05,
    };
  }

  const avgTimeToDecideMs = timeToDecide.length > 0
    ? Math.round(timeToDecide.reduce((a, b) => a + b, 0) / timeToDecide.length)
    : null;

  // Per-PR verdict KPI: "bloqueados X de Y PRs". A run with no verdict recorded
  // is counted as PASS-of-record (it was scanned and not blocked).
  const prVerdicts = { pass: 0, review: 0, block: 0, inconclusive: 0 };
  for (const r of runs) {
    if (r.verdict === 'REVIEW') prVerdicts.review += 1;
    else if (r.verdict === 'BLOCK') prVerdicts.block += 1;
    else if (r.verdict === 'INCONCLUSIVE') prVerdicts.inconclusive += 1;
    else prVerdicts.pass += 1;
  }
  const blockedOf = runs.length > 0
    ? `Bloqueados ${prVerdicts.block} de ${runs.length} PRs (${Math.round((prVerdicts.block / runs.length) * 100)}%)`
    : null;

  return {
    generatedAt: new Date().toISOString(),
    engineVersion: runs.length > 0 ? Math.max(...runs.map(r => r.engineVersion)) : 0,
    totalScans: runs.length,
    totalFindings: findings.length,
    decisions: feedback.length,
    byDetector: [...detectorMap.values()].sort((a, b) => b.total - a.total),
    byLanguage: [...languageMap.values()].sort((a, b) => b.findings - a.findings),
    severityUsefulness,
    prVerdicts,
    blockedOf,
    avgTimeToDecideMs,
    calibrationDrift,
    confidenceCalibration,
  };
}

export function computeCalibrationFromDb(): CalibrationSnapshot {
  const db = getDb();
  const runs = db.prepare('SELECT * FROM scan_runs').all() as Array<Record<string, unknown>>;
  const findings = db.prepare('SELECT * FROM scan_findings').all() as Array<Record<string, unknown>>;
  const feedbackRows = db.prepare('SELECT id, scan_finding_id, verdict, decided_at, time_to_decide_ms FROM finding_feedback WHERE scan_finding_id IS NOT NULL').all() as Array<Record<string, unknown>>;

  const runMap = new Map<string, ScanRun>();
  for (const r of runs) {
    runMap.set(String(r.id), {
      id: String(r.id),
      repoFullName: String(r.repo_full_name),
      repoHash: r.repo_hash as string | undefined,
      prNumber: Number(r.pr_number),
      prTitle: String(r.pr_title || ''),
      branch: String(r.branch || ''),
      headSha: String(r.head_sha || ''),
      authorLogin: r.author_login as string | undefined,
      languages: JSON.parse(String(r.languages || '[]')),
      frameworks: JSON.parse(String(r.frameworks || '[]')),
      filesChanged: Number(r.files_changed || 0),
      locAdded: Number(r.loc_added || 0),
      locDeleted: Number(r.loc_deleted || 0),
      scannerVersion: r.scanner_version as string | undefined,
      engineVersion: Number(r.engine_version || 0),
      durationMs: Number(r.duration_ms || 0),
      findingsTotal: Number(r.findings_total || 0),
      verdict: (['PASS', 'REVIEW', 'BLOCK', 'INCONCLUSIVE'] as const).includes(r.verdict as never)
        ? (r.verdict as 'PASS' | 'REVIEW' | 'BLOCK' | 'INCONCLUSIVE')
        : undefined,
      scanDegraded: Number(r.scan_degraded || 0) === 1,
      scannedAt: String(r.scanned_at || ''),
    });
  }

  const scanFindings: ScanFinding[] = findings.map(f => ({
    id: String(f.id),
    scanRunId: String(f.scan_run_id),
    detectorId: String(f.detector_id),
    type: String(f.type),
    severity: String(f.severity),
    riskLevel: Number(f.risk_level || 0),
    filePath: String(f.file_path),
    lineNumber: Number(f.line_number || 0),
    category: f.category as string | undefined,
    origin: f.origin as string | undefined,
    analysisType: f.analysis_type as string | undefined,
    snippetHash: f.snippet_hash as string | undefined,
    dedupKey: String(f.dedup_key),
  }));

  const feedback = feedbackRows
    .filter(fb => fb.scan_finding_id)
    .map(fb => ({
      id: String(fb.id),
      scanFindingId: String(fb.scan_finding_id),
      verdict: String(fb.verdict) as Verdict,
      decidedAt: String(fb.decided_at || ''),
      reviewer: '',
      timeToDecideMs: fb.time_to_decide_ms as number | null,
    }));

  return calibrate([...runMap.values()], scanFindings, feedback);
}
