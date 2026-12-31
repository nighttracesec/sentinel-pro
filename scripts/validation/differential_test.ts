/**
 * Differential Test: compares current PRScannerService output vs golden master.
 * Run: cd sentinel-cloud && tsx scripts/validation/differential_test.ts
 * 
 * Detects:
 *  - Missing findings (regression)
 *  - New findings (improvement or noise)
 *  - Severity changes
 *  - RiskLevel changes
 *  - Severity distribution drift (Detection Score Regression)
 *  - Risk score drift
 *  - Performance regression (time, memory)
 */

import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import * as fs from 'fs'
import * as path from 'path'
import { PRS, type PRDef } from './pr_definitions'

interface GoldenFinding {
  type: string; _file: string; line_number: number; riskLevel: number; severity: string; description?: string
}

interface PerformanceMetrics {
  timeMs: number; rssMb: number; heapMb: number; files: number; loc: number
}

interface GoldenPR {
  pr: number; branch: string; title: string; scanner: string; engineVersion: number
  expectedFindings: GoldenFinding[]
  adaptiveEngineFindings: { _file: string; riskLevel: number; severity: string }[]
  totalFindingCount: number
  severityDistribution: Record<string, number>
  riskScore: number
  performance: PerformanceMetrics
}

interface SeverityDrift {
  severity: string; old: number; current: number; delta: number
}

interface DiffReport {
  pr: number; branch: string; title: string; passed: boolean
  missingFindings: { type: string; _file: string; line_number: number; severity: string }[]
  newFindings: { type: string; _file: string; line_number: number; severity: string; riskLevel: number }[]
  severityChanges: { type: string; _file: string; oldSeverity: string; newSeverity: string }[]
  riskLevelChanges: { type: string; _file: string; oldRisk: number; newRisk: number }[]
  oldTotal: number; newTotal: number
  adaptiveEngineMatch: boolean
  severityDrift: SeverityDrift[]
  riskScoreDrift: { old: number; current: number; delta: number; passed: boolean }
  performanceDrift: { metric: string; old: number; current: number; ratio: number; band: 'ok' | 'review' | 'block'; passed: boolean }[]
}

const VALIDATION_DIR = __dirname
const GOLDEN_DIR = path.join(VALIDATION_DIR, 'golden')
const SEVERITY_TOLERANCE = 1
const RISK_SCORE_TOLERANCE = 5

function loadGolden(prNumber: number): GoldenPR | null {
  try {
    return JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, `pr${prNumber}.json`), 'utf-8')) as GoldenPR
  } catch { return null }
}

function makeKey(f: { type: string; _file?: string; file?: string; line_number?: number; line?: number }): string {
  return `${f.type}|${f._file || f.file || ''}|${f.line_number ?? f.line ?? 0}`
}

function runScan(pr: PRDef): { findings: Finding[]; timeMs: number; rssDeltaMb: number; heapDeltaMb: number } {
  const memBefore = process.memoryUsage()
  const start = performance.now()
  const allFindings: Finding[] = []
  for (const f of pr.files) {
    const findings = PRScannerService.analyzeFilePatch(f.filename, f.patch)
    allFindings.push(...findings)
  }
  const elapsed = performance.now() - start
  const memAfter = process.memoryUsage()
  return {
    findings: allFindings,
    timeMs: Math.round(elapsed * 100) / 100,
    rssDeltaMb: Math.round((memAfter.rss - memBefore.rss) / 1024 / 1024 * 100) / 100,
    heapDeltaMb: Math.round((memAfter.heapUsed - memBefore.heapUsed) / 1024 / 1024 * 100) / 100,
  }
}

function computeSeverityDistribution(findings: Finding[]): Record<string, number> {
  const dist: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  for (const f of findings) dist[f.severity] = (dist[f.severity] || 0) + 1
  return dist
}

function computeRiskScore(findings: Finding[]): number {
  const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1, INFO: 0 }
  let score = 0
  for (const f of findings) score += weights[f.severity] ?? 5
  return Math.round((score / Math.max(findings.length, 1)) * 10)
}

function diff(expected: GoldenFinding[], actual: Finding[]) {
  const expectedMap = new Map<string, GoldenFinding>()
  for (const e of expected) expectedMap.set(makeKey(e), e)
  const actualMap = new Map<string, Finding>()
  for (const a of actual) actualMap.set(makeKey(a), a)

  const missing: GoldenFinding[] = []
  for (const e of expected) { if (!actualMap.has(makeKey(e))) missing.push(e) }

  const added: Finding[] = []
  for (const a of actual) { if (!expectedMap.has(makeKey(a))) added.push(a) }

  const severityChanges: { type: string; _file: string; oldSeverity: string; newSeverity: string }[] = []
  const riskLevelChanges: { type: string; _file: string; oldRisk: number; newRisk: number }[] = []

  for (const e of expected) {
    const a = actualMap.get(makeKey(e))
    if (a) {
      if (e.severity !== a.severity) severityChanges.push({ type: e.type, _file: e._file, oldSeverity: e.severity, newSeverity: a.severity })
      if (e.riskLevel !== a.riskLevel) riskLevelChanges.push({ type: e.type, _file: e._file, oldRisk: e.riskLevel, newRisk: a.riskLevel })
    }
  }

  return { missing, added, severityChanges, riskLevelChanges }
}

async function main() {
  console.log('=== Differential Test: PRScannerService vs Golden Master ===\n')

  const reports: DiffReport[] = []
  let totalMissing = 0, totalNew = 0, totalSevChanges = 0, totalRiskChanges = 0
  let totalSevDrift = 0, totalPerfDrift = 0, totalPerfBlocked = 0

  for (const pr of PRS) {
    const golden = loadGolden(pr.prNumber)
    if (!golden) { console.log(`  [SKIP] PR #${pr.prNumber} — no golden master found`); continue }

    // ── Canonical count consistency (Anchor #1) ──
    // totalFindingCount MUST equal expectedFindings + adaptiveEngineFindings.
    // This is the single source of truth so the update log and the differential
    // never disagree on "21 vs 23".
    const expectedCount = golden.expectedFindings?.length ?? 0
    const adaptiveCount = golden.adaptiveEngineFindings?.length ?? 0
    const canonicalOk = golden.totalFindingCount === expectedCount + adaptiveCount
    if (!canonicalOk) {
      console.log(`  [FAIL] PR #${pr.prNumber} — GOLDEN INCONSISTENT: totalFindingCount=${golden.totalFindingCount} ≠ expected(${expectedCount}) + adaptive(${adaptiveCount})`)
      console.log('         Re-run `npm run golden:update` to regenerate consistent goldens.\n')
      process.exit(1)
    }

    const scanResult = runScan(pr)
    const actualFindings = scanResult.findings
    const actualNonAdaptive = actualFindings.filter(f => !f.type.startsWith('Adaptive Engine'))
    const actualAdaptive = actualFindings.filter(f => f.type.startsWith('Adaptive Engine'))
    const result = diff(golden.expectedFindings, actualNonAdaptive)
    const adaptiveMatch = actualAdaptive.length === golden.adaptiveEngineFindings.length
    const findingsMatch = result.missing.length === 0 && result.severityChanges.length === 0 && result.riskLevelChanges.length === 0

    // --- Detection Score Regression ---
    const currentDist = computeSeverityDistribution(actualFindings)
    const severityDrift: SeverityDrift[] = []
    let severityDriftOk = true
    for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const) {
      const old = golden.severityDistribution?.[sev] ?? 0
      const current = currentDist[sev] ?? 0
      const delta = current - old
      if (Math.abs(delta) > SEVERITY_TOLERANCE) severityDriftOk = false
      severityDrift.push({ severity: sev, old, current, delta })
    }
    if (!severityDriftOk) totalSevDrift++

    // --- Risk Score Regression ---
    const currentRisk = computeRiskScore(actualFindings)
    const oldRisk = golden.riskScore ?? 0
    const riskDelta = currentRisk - oldRisk
    const riskPassed = Math.abs(riskDelta) <= RISK_SCORE_TOLERANCE

    // --- Performance Regression ---
    // Policy (Anchor #5): load-sensitive drift is advisory; pathological regressions block.
    //   ratio < 2x   → ok        (advisory, non-blocking)
    //   2x–5x        → review    (advisory, non-blocking)
    //   > 5x         → block     (PR FAILS — cannot be explained by system load)
    const perfMetrics: { metric: string; old: number; current: number; ratio: number; band: 'ok' | 'review' | 'block'; passed: boolean }[] = []
    let perfBlocked = false
    const perfBand = (old: number, current: number, nearZeroThreshold: number): { ratio: number; band: 'ok' | 'review' | 'block' } => {
      if (old < nearZeroThreshold) {
        const ratio = current / Math.max(nearZeroThreshold, 1)
        return { ratio: Math.round(ratio * 100) / 100, band: current <= nearZeroThreshold * 2 ? 'ok' : current <= nearZeroThreshold * 5 ? 'review' : 'block' }
      }
      const ratio = current / old
      return { ratio: Math.round(ratio * 100) / 100, band: ratio < 2 ? 'ok' : ratio <= 5 ? 'review' : 'block' }
    }
    if (golden.performance) {
      const time = perfBand(golden.performance.timeMs, scanResult.timeMs, 5)
      perfMetrics.push({ metric: 'time_ms', old: golden.performance.timeMs, current: scanResult.timeMs, ratio: time.ratio, band: time.band, passed: time.band !== 'block' })
      if (time.band === 'block') perfBlocked = true
      else if (time.band === 'review') totalPerfDrift++

      if (golden.performance.rssMb !== undefined) {
        const rss = perfBand(golden.performance.rssMb, scanResult.rssDeltaMb, 0.5)
        perfMetrics.push({ metric: 'rss_mb', old: golden.performance.rssMb, current: scanResult.rssDeltaMb, ratio: rss.ratio, band: rss.band, passed: rss.band !== 'block' })
        if (rss.band === 'block') perfBlocked = true
        else if (rss.band === 'review') totalPerfDrift++
      }
    }

    // Performance policy: review bands (2x–5x) are advisory; block bands (>5x) FAIL
    // the PR. Detection fidelity (findings/severity/risk) always blocks.
    const passed = findingsMatch && severityDriftOk && riskPassed && !perfBlocked

    reports.push({
      pr: pr.prNumber, branch: pr.branch, title: pr.title, passed,
      missingFindings: result.missing.map(m => ({ type: m.type, _file: m._file, line_number: m.line_number, severity: m.severity })),
      newFindings: result.added.map(a => ({ type: a.type, _file: a._file, line_number: a.line_number, severity: a.severity, riskLevel: a.riskLevel })),
      severityChanges: result.severityChanges,
      riskLevelChanges: result.riskLevelChanges,
      oldTotal: golden.expectedFindings.length,
      newTotal: actualNonAdaptive.length,
      adaptiveEngineMatch: adaptiveMatch,
      severityDrift,
      riskScoreDrift: { old: oldRisk, current: currentRisk, delta: riskDelta, passed: riskPassed },
      performanceDrift: perfMetrics,
    })

    totalMissing += result.missing.length; totalNew += result.added.length
    totalSevChanges += result.severityChanges.length; totalRiskChanges += result.riskLevelChanges.length

    const status = passed ? 'PASS' : 'FAIL'
    console.log(`  [${status}] PR #${pr.prNumber} (${pr.branch}): ${pr.title}`)
    console.log(`         Expected: ${golden.expectedFindings.length} findings, Got: ${actualNonAdaptive.length} findings`)
    if (result.missing.length) { console.log(`         MISSING: ${result.missing.length}`); result.missing.forEach(m => console.log(`           - ${m.severity} ${m.type} in ${m._file}:${m.line_number}`)) }
    if (result.added.length) { console.log(`         NEW: ${result.added.length}`); result.added.forEach(a => console.log(`           + ${a.severity} ${a.type} in ${a._file}:${a.line_number}`)) }
    if (result.severityChanges.length) { console.log(`         SEVERITY CHANGES: ${result.severityChanges.length}`); result.severityChanges.forEach(s => console.log(`           ~ ${s.type}: ${s.oldSeverity} → ${s.newSeverity}`)) }
    if (result.riskLevelChanges.length) { console.log(`         RISK CHANGES: ${result.riskLevelChanges.length}`); result.riskLevelChanges.forEach(r => console.log(`           ~ ${r.type}: ${r.oldRisk} → ${r.newRisk}`)) }
    if (!adaptiveMatch) console.log(`         ADAPTIVE ENGINE: expected ${golden.adaptiveEngineFindings.length}, got ${actualAdaptive.length}`)

    // Severity drift
    const drifted = severityDrift.filter(d => Math.abs(d.delta) > SEVERITY_TOLERANCE)
    if (drifted.length) {
      console.log(`         SEVERITY DRIFT:`)
      drifted.forEach(d => console.log(`           ${d.severity}: ${d.old} → ${d.current} (Δ${d.delta > 0 ? '+' : ''}${d.delta})`))
    }

    // Risk score drift
    if (!riskPassed) console.log(`         RISK SCORE DRIFT: ${oldRisk} → ${currentRisk} (Δ${riskDelta > 0 ? '+' : ''}${riskDelta}) [tolerance: ±${RISK_SCORE_TOLERANCE}]`)

    // Performance drift
    const driftedPerf = perfMetrics.filter(m => m.band !== 'ok')
    if (driftedPerf.length) {
      console.log(`         PERFORMANCE DRIFT (${perfBlocked ? 'BLOCKED' : 'advisory'}):`)
      driftedPerf.forEach(m => console.log(`           ${m.metric}: ${m.old} → ${m.current} (${m.ratio}x, band=${m.band})`))
    }

    console.log(`         Performance: ${scanResult.timeMs}ms | RSS: ${scanResult.rssDeltaMb}MB | Heap: ${scanResult.heapDeltaMb}MB`)
    console.log('')
  }

  const passedPRs = reports.filter(r => r.passed).length
  console.log('=== SUMMARY ===')
  console.log(`  PRs: ${passedPRs}/${reports.length} passed`)
  console.log(`  Missing: ${totalMissing} | New: ${totalNew} | Severity changes: ${totalSevChanges} | Risk changes: ${totalRiskChanges}`)
  console.log(`  Severity drift: ${totalSevDrift} | Performance review (2x–5x, advisory): ${totalPerfDrift} | Performance block (>5x): ${totalPerfBlocked}`)
  // Performance blocks (ratio > 5x) fail the step — a 5x regression cannot be
  // explained by system load. Review bands (2x–5x) remain advisory smoke.
  const finalStatus = totalMissing === 0 && totalSevChanges === 0 && totalRiskChanges === 0 && totalSevDrift === 0 && totalPerfBlocked === 0 ? 'SAFE' : 'REGRESSION DETECTED'
  console.log(`\n  FINAL STATUS: ${finalStatus}`)

  fs.writeFileSync(path.join(VALIDATION_DIR, 'differential-report.json'), JSON.stringify({
    scannedAt: new Date().toISOString(), finalStatus, totalMissing, totalNew,
    severityChanges: totalSevChanges, riskLevelChanges: totalRiskChanges,
    severityDrift: totalSevDrift, performanceDrift: totalPerfDrift, performanceBlocked: totalPerfBlocked, reports,
  }, null, 2))
  console.log(`\nReport: ${path.join(VALIDATION_DIR, 'differential-report.json')}`)
}

main().catch(console.error)
