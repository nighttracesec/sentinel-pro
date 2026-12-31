/**
 * Calibration Harness — scans REAL GitHub PRs with the Cloud detection engine
 * and produces ground-truth calibration data (FP per language/framework,
 * hit-rate per detector, severity usefulness).
 *
 * Usage:
 *   npx tsx scripts/ground_truth/calibration_harness.ts <owner/repo> [owner/repo...] \
 *     [--prs=N] [--output=DIR] [--token=GITHUB_TOKEN] [--persist]
 *
 * Requires GITHUB_TOKEN (env or --token) for API access.
 * Outputs to scripts/scan_results/ground_truth/{runs.json, calibration.json, calibration.md}
 * With --persist, also ingests scan_runs/scan_findings into the local DB so the
 * Cloud feedback loop (GET/POST /api/calibration) can attach human verdicts.
 */

import { createHash } from 'crypto'
import { writeFileSync, mkdirSync } from 'fs'
import { join, resolve } from 'path'
import { PRScannerService } from '../../src/core/engine/pr_scanner_service'
import type { PRFile, Finding } from '../../src/core/engine/pr_scanner_service'
import { ScanProfiler } from '../../src/core/engine/scan_profiler'
import type { ScanProfile } from '../../src/core/engine/scan_profiler'
import { SENTINEL_ENGINE_VERSION } from '../../src/core/engine/version'
import { classifyFiles } from '../../src/lib/ground_truth/classify'
import { calibrate, ingestScanData } from '../../src/lib/db/stores/calibration-store'
import { getDb } from '../../src/lib/local-db'
import { purgeExpiredRaw } from '../../src/lib/ground_truth/retention'
import type {
  ScanRun, ScanFinding, CalibrationSnapshot,
} from '../../src/lib/ground_truth/schema'

const DEFAULT_OUTPUT = resolve(__dirname, '../scan_results/ground_truth')
const SCANNER_VERSION = 'calibration-harness@1'

function sha256(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex')
}

function parseArgs(argv: string[]): { repos: string[]; prs: number; output: string; token: string; persist: boolean; retentionDays: number } {
  const repos: string[] = []
  let prs = 10
  let output = DEFAULT_OUTPUT
  let token = process.env.GITHUB_TOKEN || ''
  let persist = false
  let retentionDays = 14
  for (const arg of argv) {
    if (arg.startsWith('--prs=')) prs = Math.max(1, parseInt(arg.split('=')[1], 10) || 1)
    else if (arg.startsWith('--output=')) output = resolve(arg.split('=')[1])
    else if (arg.startsWith('--token=')) token = arg.split('=')[1]
    else if (arg.startsWith('--retention-days=')) retentionDays = Math.max(1, parseInt(arg.split('=')[1], 10) || 14)
    else if (arg === '--persist') persist = true
    else if (/^[\w.-]+\/[\w.-]+$/.test(arg)) repos.push(arg)
    else { console.error(`[calibration] Invalid argument: ${arg}`); process.exit(1) }
  }
  if (repos.length === 0) {
    console.error('[calibration] Usage: calibration_harness.ts <owner/repo> [...] [--prs=N] [--output=DIR] [--retention-days=N] [--persist]')
    process.exit(1)
  }
  if (!token) {
    console.error('[calibration] GITHUB_TOKEN required (env or --token).')
    process.exit(1)
  }
  return { repos, prs, output, token, persist, retentionDays }
}

async function fetchPRFiles(repo: string, prNumber: number, token: string): Promise<PRFile[]> {
  const files = await PRScannerService.fetchGitHub(`/repos/${repo}/pulls/${prNumber}/files?per_page=100`, token)
  return (files as Array<{ filename: string; patch?: string; status: string }>).map(f => ({
    filename: f.filename,
    patch: f.patch,
    status: f.status,
  }))
}

async function scanRepo(
  repo: string,
  prs: number,
  token: string,
): Promise<{ runs: ScanRun[]; findings: ScanFinding[]; profiles: Record<string, ScanProfile> }> {
  const runs: ScanRun[] = []
  const findings: ScanFinding[] = []
  const profiles: Record<string, ScanProfile> = {}
  const prList = await PRScannerService.fetchGitHub(`/repos/${repo}/pulls?state=all&per_page=${Math.min(prs, 100)}&sort=updated&direction=desc`, token)
  const selected = (prList as Array<Record<string, unknown>>).slice(0, prs)

  for (const pr of selected) {
    const prNumber = pr.number as number
    const headSha = (pr.head as { sha: string }).sha
    const runId = runCount(repo, prNumber)
    const started = Date.now()
    const profiler = new ScanProfiler()
    try {
      const files = await fetchPRFiles(repo, prNumber, token)
      const fileNames = files.map(f => f.filename)
      // Degraded scan: no diff or nothing parseable — INCONCLUSIVE, not PASS.
      const scanDegraded = files.length === 0 || !files.some(f => f.patch)

      // Capture manifest patches for framework classification
      const manifests: Record<string, string> = {}
      for (const f of files) {
        if (/(^|\/)package\.json$|(^|\/)pyproject\.toml$|(^|\/)requirements.*\.txt$|(^|\/)Pipfile$|(^|\/)go\.mod$|(^|\/)Cargo\.toml$/.test(f.filename) && f.patch) {
          manifests[f.filename.split('/').pop() || f.filename] = f.patch
        }
      }
      const { languages, frameworks } = classifyFiles(fileNames, manifests)

      // Detection engine: per-file static analysis + supply chain
      const runFindings: ScanFinding[] = []
      const rawFindings: Finding[] = []
      profiler.start('static_analysis')
      for (const file of files) {
        if (!file.patch) continue
        let fileFindings: Finding[]
        try {
          fileFindings = PRScannerService.analyzeFilePatch(file.filename, file.patch)
        } catch {
          continue
        }
        for (const f of fileFindings) {
          runFindings.push(toScanFinding(runId, f, file.filename))
          rawFindings.push(f)
        }
      }
      profiler.end('static_analysis')

      let supplyChain: Finding[]
      try {
        supplyChain = await PRScannerService.scanSupplyChain(repo, prNumber, files, token, rawFindings, profiler)
      } catch {
        supplyChain = []
      }
      for (const f of supplyChain) {
        runFindings.push(toScanFinding(runId, f, f._file || f._fullPath))
      }

      const run: ScanRun = {
        id: runId,
        repoFullName: repo,
        prNumber,
        prTitle: String(pr.title || ''),
        branch: String((pr.head as { ref: string }).ref || ''),
        headSha,
        authorLogin: String((pr.user as { login?: string })?.login || 'unknown'),
        languages,
        frameworks,
        filesChanged: files.length,
        locAdded: Number(pr.additions || 0),
        locDeleted: Number(pr.deletions || 0),
        scannerVersion: SCANNER_VERSION,
        engineVersion: SENTINEL_ENGINE_VERSION,
        durationMs: Date.now() - started,
        findingsTotal: runFindings.length,
        verdict: deriveVerdict(runFindings, scanDegraded),
        scanDegraded,
        scannedAt: new Date().toISOString(),
      }

      runs.push(run)
      findings.push(...runFindings)
      profiles[runId] = profiler.result(files.length, runFindings.length)
      console.log(`[calibration] ${repo} #${prNumber} (${runFindings.length} findings, [${languages.join(', ')}])`)
    } catch (err) {
      console.error(`[calibration] Skipping ${repo} #${prNumber}: ${(err as Error).message}`)
    }
  }
  return { runs, findings, profiles }
}

let _seq = 0
function runCount(repo: string, prNumber: number): string {
  _seq += 1
  return `run-${_seq}-${repo.replace('/', '-')}-${prNumber}`
}

/**
 * Deterministic per-PR verdict mirroring the engine's decision rules:
 * BLOCK on CRITICAL or a staged kill chain, REVIEW on HIGH, INCONCLUSIVE when
 * the scan was degraded (parser errors, empty diff) without CRITICAL evidence,
 * PASS otherwise.
 */
function deriveVerdict(runFindings: ScanFinding[], degraded: boolean): 'PASS' | 'REVIEW' | 'BLOCK' | 'INCONCLUSIVE' {
  if (runFindings.some(f => f.severity === 'CRITICAL' || f.detectorId === 'STAGED_KILL_CHAIN')) return 'BLOCK'
  if (degraded) return 'INCONCLUSIVE'
  if (runFindings.some(f => f.severity === 'HIGH')) return 'REVIEW'
  return 'PASS'
}

function toScanFinding(scanRunId: string, f: Finding, filePath: string): ScanFinding {
  const snippet = f.snippet || ''
  const rawConfidence = f.metadata?.confidence
  const confidence = typeof rawConfidence === 'number' && Number.isFinite(rawConfidence) && rawConfidence >= 0 && rawConfidence <= 1
    ? rawConfidence
    : undefined
  return {
    id: `f-${sha256(scanRunId + '::' + f.type + '::' + filePath + '::' + f.line_number).substring(0, 16)}`,
    scanRunId,
    detectorId: f.type,
    type: f.type,
    severity: f.severity,
    riskLevel: f.riskLevel,
    confidence,
    filePath: filePath || f._fullPath,
    lineNumber: f.line_number || 0,
    category: f.category,
    origin: f.origin,
    analysisType: f.analysis_type,
    snippetHash: sha256(snippet),
    dedupKey: `${f.type}::${filePath || f._fullPath}::${f.line_number || 0}`,
  }
}

function writeMarkdown(snapshot: CalibrationSnapshot, runFiles: string[], outDir: string) {
  const lines: string[] = []
  lines.push('# Calibration Report — Ground Truth', '')
  lines.push(`Generated: ${snapshot.generatedAt}`)
  lines.push(`Engine v${snapshot.engineVersion} — ${snapshot.totalScans} PRs, ${snapshot.totalFindings} findings, ${snapshot.decisions} human decisions`, '')
  lines.push('## Per-PR Verdict (KPI)', '')
  if (snapshot.blockedOf) lines.push(`**${snapshot.blockedOf}**`, '')
  lines.push(`| Verdict | PRs |`, `| --- | ---: |`)
  lines.push(`| BLOCK | ${snapshot.prVerdicts.block} |`)
  lines.push(`| REVIEW | ${snapshot.prVerdicts.review} |`)
  lines.push(`| INCONCLUSIVE | ${snapshot.prVerdicts.inconclusive} |`)
  lines.push(`| PASS | ${snapshot.prVerdicts.pass} |`)
  lines.push('', '## Detectors (findings per rule)', '')
  lines.push('| Detector | Findings |', '| --- | ---: |')
  for (const d of snapshot.byDetector) lines.push(`| ${d.detectorId} | ${d.total} |`)
  lines.push('', '## By Language', '')
  lines.push('| Language | Findings |', '| --- | ---: |')
  for (const l of snapshot.byLanguage) lines.push(`| ${l.language} | ${l.findings} |`)
  lines.push('', '## Severity Distribution', '')
  lines.push('| Severity | Findings |', '| --- | ---: |')
  for (const s of snapshot.severityUsefulness) lines.push(`| ${s.severity} | ${s.total} |`)
  lines.push('', '## Scanned Runs', '')
  for (const f of runFiles) lines.push(`- ${f}`)
  lines.push('', '> Findings are raw detection-engine output. Human verdicts (TP/FP/...) are attached via the Cloud feedback loop (scan_findings → finding_feedback).')
  writeFileSync(join(outDir, 'calibration.md'), lines.join('\n'), 'utf8')
}

async function main() {
  const { repos, prs, output, token, persist, retentionDays } = parseArgs(process.argv.slice(2))
  mkdirSync(output, { recursive: true })

  let allRuns: ScanRun[] = []
  let allFindings: ScanFinding[] = []
  let allProfiles: Record<string, ScanProfile> = {}
  for (const repo of repos) {
    const { runs, findings, profiles } = await scanRepo(repo, prs, token)
    allRuns.push(...runs)
    allFindings.push(...findings)
    allProfiles = { ...allProfiles, ...profiles }
  }

  if (persist) {
    const { runs, findings } = ingestScanData(allRuns, allFindings)
    console.log(`[calibration] Persisted ${runs} new runs, ${findings} new findings (local DB)`)
  }

  const snapshot = calibrate(allRuns, allFindings, [])
  const runsJsonPath = join(output, 'runs.json')
  const calJsonPath = join(output, 'calibration.json')
  const profilesPath = join(output, 'profiles.json')
  writeFileSync(runsJsonPath, JSON.stringify({ runs: allRuns, findings: allFindings, retentionDays }, null, 2), 'utf8')
  writeFileSync(calJsonPath, JSON.stringify(snapshot, null, 2), 'utf8')
  writeFileSync(profilesPath, JSON.stringify(allProfiles, null, 2), 'utf8')
  writeMarkdown(snapshot, [runsJsonPath], output)
  printProfiles(allRuns, allProfiles)

  // Three-domain model: the export above IS the client's permanent record. The
  // DB only ever holds a temporary buffer, so raw rows older than the retention
  // TTL are purged immediately after the export exists. Zero effect on the
  // engine — feedback never reaches it (see retention.ts).
  if (persist) {
    const purged = purgeExpiredRaw(getDb(), new Date())
    console.log(`[calibration] Retention: purged ${purged.scanRuns} runs / ${purged.scanFindings} findings / ${purged.feedback} feedback / ${purged.prOutcomes} outcomes (TTL ${retentionDays}d)`)
  }

  console.log('')
  console.log('[calibration] Done.')
  console.log(`[calibration]   runs.json       → ${runsJsonPath}`)
  console.log(`[calibration]   calibration.md  → ${join(output, 'calibration.md')}`)
  console.log(`[calibration]   profiles.json   → ${profilesPath}`)
  console.log(`[calibration] Summary: ${snapshot.totalScans} PRs, ${snapshot.totalFindings} findings, ${snapshot.byDetector.length} detector types`)
}

/** Per-run stage breakdown + aggregates, e.g. AST vs supply chain vs serialization cost. */
function printProfiles(runs: ScanRun[], profiles: Record<string, ScanProfile>) {
  console.log('')
  console.log('[perf] Per-PR stage profile:')
  for (const r of runs) {
    const p = profiles[r.id]
    if (!p) continue
    const stages = Object.entries(p.stages)
      .sort((a, b) => b[1].ms - a[1].ms)
      .map(([name, s]) => `  ${name}: ${s.ms.toFixed(2)} ms (${s.pct}%)`)
      .join('\n')
    console.log(`  ${r.repoFullName} #${r.prNumber} — ${p.findings} findings / ${p.filesAnalyzed} files — total ${p.totalMs.toFixed(2)} ms`)
    console.log(stages)
  }

  const runsWithProfile = runs.filter(r => profiles[r.id])
  if (runsWithProfile.length > 0) {
    console.log('')
    console.log('[perf] Aggregate (avg ms / % of total):')
    const stageTotals: Record<string, { sum: number; n: number }> = {}
    for (const r of runsWithProfile) {
      for (const [name, s] of Object.entries(profiles[r.id].stages)) {
        const agg = stageTotals[name] || { sum: 0, n: 0 }
        agg.sum += s.ms
        agg.n += 1
        stageTotals[name] = agg
      }
    }
    for (const [name, agg] of Object.entries(stageTotals).sort((a, b) => b[1].sum - a[1].sum)) {
      const avg = agg.sum / agg.n
      const avgTotal = runsWithProfile.reduce((a, r) => a + profiles[r.id].totalMs, 0) / runsWithProfile.length
      console.log(`  ${name}: ${avg.toFixed(2)} ms avg (${avgTotal > 0 ? ((avg / avgTotal) * 100).toFixed(1) : 0}% of total)`)
    }
  }
}

main().catch(err => { console.error(err); process.exit(1) })
