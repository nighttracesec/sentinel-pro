/**
 * Shadow Mode — pure-observation batch runner over merged GitHub PRs.
 *
 * Scans many real PRs across a GitHub org or user WITHOUT blocking anything,
 * producing a shadow report that answers "what WOULD the engine have said
 * about PRs that were actually merged?". All PRs are selected post-hoc
 * (state=merged), so outcomes are recorded as MERGED and never gate anything.
 *
 * Usage:
 *   npx tsx scripts/ground_truth/shadow_mode.ts <org-or-user> [--prs=N] [--repos=MAX] \
 *     [--output=DIR] [--token=GITHUB_TOKEN] [--persist]
 *
 * Requires GITHUB_TOKEN (env or --token) for API access.
 * Outputs to --output (default scripts/scan_results/ground_truth/):
 *   shadow.json — per-PR shadow report (severity counts, would-block flags)
 *   shadow.md   — human-readable totals + the WOULD-BLOCK-but-merged signal
 */

import { createHash } from 'crypto'
import { writeFileSync, mkdirSync } from 'fs'
import { join, resolve } from 'path'
import { PRScannerService } from '../../src/core/engine/pr_scanner_service'
import type { PRFile, Finding } from '../../src/core/engine/pr_scanner_service'
import { SENTINEL_ENGINE_VERSION } from '../../src/core/engine/version'
import { classifyFiles, languageOf } from '../../src/lib/ground_truth/classify'
import {
  ingestScanData, recordPrOutcome, computeCalibrationFromDb,
} from '../../src/lib/db/stores/calibration-store'
import type { ScanRun, ScanFinding } from '../../src/lib/ground_truth/schema'

const DEFAULT_OUTPUT = resolve(__dirname, '../scan_results/ground_truth')
const SCANNER_VERSION = 'shadow-mode@1'

interface ShadowPrReport {
  repo: string
  prNumber: number
  title: string
  languages: string[]
  findingsBySeverity: Record<string, number>
  topDetectors: Array<{ detectorId: string; count: number }>
  maxRiskLevel: number
  wouldBlock: boolean
}

function sha256(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex')
}

function parseArgs(argv: string[]): { owner: string; prs: number; repos: number; output: string; token: string; persist: boolean } {
  let owner = ''
  let prs = 10
  let repos = 10
  let output = DEFAULT_OUTPUT
  let token = process.env.GITHUB_TOKEN || ''
  let persist = false
  for (const arg of argv) {
    if (arg.startsWith('--prs=')) prs = Math.max(1, parseInt(arg.split('=')[1], 10) || 1)
    else if (arg.startsWith('--repos=')) repos = Math.max(1, parseInt(arg.split('=')[1], 10) || 1)
    else if (arg.startsWith('--output=')) output = resolve(arg.split('=')[1])
    else if (arg.startsWith('--token=')) token = arg.split('=')[1]
    else if (arg === '--persist') persist = true
    else if (/^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(arg) && !owner) owner = arg
    else { console.error(`[shadow] Invalid argument: ${arg}`); process.exit(1) }
  }
  if (!owner) {
    console.error('[shadow] Usage: shadow_mode.ts <org-or-user> [--prs=N] [--repos=MAX] [--output=DIR] [--token=...] [--persist]')
    process.exit(1)
  }
  if (!token) {
    console.error('[shadow] GITHUB_TOKEN required (env or --token).')
    process.exit(1)
  }
  return { owner, prs, repos, output, token, persist }
}

async function fetchPRFiles(repo: string, prNumber: number, token: string): Promise<PRFile[]> {
  const files = await PRScannerService.fetchGitHub(`/repos/${repo}/pulls/${prNumber}/files?per_page=100`, token)
  return (files as Array<{ filename: string; patch?: string; status: string }>).map(f => ({
    filename: f.filename,
    patch: f.patch,
    status: f.status,
  }))
}

async function discoverRepos(owner: string, maxRepos: number, token: string): Promise<string[]> {
  const list = await PRScannerService.fetchGitHub(`/users/${owner}/repos?per_page=100&sort=pushed&direction=desc`, token)
  const repos = (list as Array<{ full_name: string; fork: boolean }>)
    .filter(r => r.fork === false)
    .map(r => r.full_name)
    .slice(0, maxRepos)
  console.log(`[shadow] ${owner}: ${repos.length} non-fork repos (top ${maxRepos})`)
  return repos
}

async function fetchMergedPRs(repo: string, prs: number, token: string): Promise<Array<Record<string, unknown>>> {
  const list = await PRScannerService.fetchGitHub(`/repos/${repo}/pulls?state=merged&per_page=${Math.min(prs, 100)}&sort=updated&direction=desc`, token)
  return (list as Array<Record<string, unknown>>).slice(0, prs)
}

async function scanPr(repo: string, pr: Record<string, unknown>, token: string): Promise<{ run: ScanRun; findings: ScanFinding[] } | null> {
  const prNumber = pr.number as number
  const headSha = (pr.head as { sha: string }).sha
  const runId = runCount(repo, prNumber)
  const started = Date.now()
  try {
    const files = await fetchPRFiles(repo, prNumber, token)
    const fileNames = files.map(f => f.filename)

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

    let supplyChain: Finding[]
    try {
      supplyChain = await PRScannerService.scanSupplyChain(repo, prNumber, files, token, rawFindings)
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
      scannedAt: new Date().toISOString(),
    }

    // Merged PRs — the outcome is already known; shadow mode never blocks.
    recordPrOutcome({
      repoFullName: repo,
      prNumber,
      headSha,
      outcome: 'MERGED',
      reviewer: 'shadow-mode',
      reviewDurationMs: null,
    })

    return { run, findings: runFindings }
  } catch (err) {
    console.error(`[shadow] Skipping ${repo} #${prNumber}: ${(err as Error).message}`)
    return null
  }
}

let _seq = 0
function runCount(repo: string, prNumber: number): string {
  _seq += 1
  return `run-${_seq}-${repo.replace('/', '-')}-${prNumber}`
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

function buildPrReport(repo: string, pr: Record<string, unknown>, run: ScanRun, findings: ScanFinding[]): ShadowPrReport {
  const bySeverity: Record<string, number> = {}
  const detectorCounts = new Map<string, number>()
  let maxRiskLevel = 0
  let wouldBlock = false
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1
    detectorCounts.set(f.detectorId, (detectorCounts.get(f.detectorId) || 0) + 1)
    if (f.riskLevel > maxRiskLevel) maxRiskLevel = f.riskLevel
    if (String(f.severity).toUpperCase() === 'CRITICAL' || f.riskLevel >= 8) wouldBlock = true
  }
  return {
    repo,
    prNumber: run.prNumber,
    title: run.prTitle,
    languages: run.languages,
    findingsBySeverity: bySeverity,
    topDetectors: [...detectorCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([detectorId, count]) => ({ detectorId, count })),
    maxRiskLevel,
    wouldBlock,
  }
}

function fpRateByLanguageFromDb(): Map<string, number | null> {
  const map = new Map<string, number | null>()
  try {
    const snap = computeCalibrationFromDb()
    for (const l of snap.byLanguage) map.set(l.language, l.fpRate)
  } catch {
    // No ground-truth DB rows yet — the report falls back to counts only.
  }
  return map
}

function writeMarkdown(
  reports: ShadowPrReport[],
  findings: ScanFinding[],
  engineVersion: number,
  fpRateByLang: Map<string, number | null>,
  outDir: string,
) {
  const blocked = reports.filter(r => r.wouldBlock)
  const langAgg = new Map<string, { findings: number; estFpRate: number | null }>()
  for (const f of findings) {
    const lang = languageOf(f.filePath)
    const agg = langAgg.get(lang) || { findings: 0, estFpRate: fpRateByLang.get(lang) ?? null }
    agg.findings += 1
    langAgg.set(lang, agg)
  }

  const lines: string[] = []
  lines.push('# Shadow Report — Merged PRs (pure observation)', '')
  lines.push(`Generated: ${new Date().toISOString()}`)
  lines.push(`Engine v${engineVersion} — ${reports.length} merged PRs, ${findings.length} findings, ${blocked.length} WOULD-BLOCK PRs`, '')
  lines.push('## WOULD-BLOCK PRs (merged anyway)', '')
  if (blocked.length === 0) {
    lines.push('_None — every merged PR was clean._')
  } else {
    for (const r of blocked) {
      lines.push(`- ${r.repo} #${r.prNumber} — ${r.title} (max risk ${r.maxRiskLevel})`)
    }
  }
  lines.push('', '## By Language (FP-rate estimate)', '')
  lines.push('| Language | Findings | Est. FP rate |', '| --- | ---: | ---: |')
  for (const [lang, agg] of [...langAgg.entries()].sort((a, b) => b[1].findings - a[1].findings)) {
    lines.push(`| ${lang} | ${agg.findings} | ${agg.estFpRate === null ? 'n/a' : agg.estFpRate.toFixed(3)} |`)
  }
  lines.push('', '> Shadow mode never blocks: outcomes are recorded post-hoc as MERGED. "Est. FP rate" comes from the ground-truth DB calibration (n/a until human verdicts exist).')
  writeFileSync(join(outDir, 'shadow.md'), lines.join('\n'), 'utf8')
}

async function main() {
  const { owner, prs, repos, output, token, persist } = parseArgs(process.argv.slice(2))
  mkdirSync(output, { recursive: true })

  const repoList = await discoverRepos(owner, repos, token)
  const allRuns: ScanRun[] = []
  const allFindings: ScanFinding[] = []
  const reports: ShadowPrReport[] = []

  for (const repo of repoList) {
    let prList: Array<Record<string, unknown>>
    try {
      prList = await fetchMergedPRs(repo, prs, token)
    } catch (err) {
      console.error(`[shadow] Skipping repo ${repo}: ${(err as Error).message}`)
      continue
    }
    for (const pr of prList) {
      const scanned = await scanPr(repo, pr, token)
      if (!scanned) continue
      allRuns.push(scanned.run)
      allFindings.push(...scanned.findings)
      reports.push(buildPrReport(repo, pr, scanned.run, scanned.findings))
      console.log(`[shadow] ${repo} #${scanned.run.prNumber} (${scanned.findings.length} findings, [${scanned.run.languages.join(', ')}])`)
    }
  }

  if (persist && allRuns.length > 0) {
    const { runs, findings } = ingestScanData(allRuns, allFindings)
    console.log(`[shadow] Persisted ${runs} runs, ${findings} findings (local DB)`)
  }

  const blocked = reports.filter(r => r.wouldBlock)
  const json = {
    generatedAt: new Date().toISOString(),
    engineVersion: allRuns.length > 0 ? Math.max(...allRuns.map(r => r.engineVersion)) : 0,
    totalRepos: repoList.length,
    totalPRs: allRuns.length,
    totalFindings: allFindings.length,
    wouldBlockCount: blocked.length,
    prs: reports,
  }
  const shadowJsonPath = join(output, 'shadow.json')
  writeFileSync(shadowJsonPath, JSON.stringify(json, null, 2), 'utf8')
  writeMarkdown(reports, allFindings, json.engineVersion, fpRateByLanguageFromDb(), output)

  console.log('')
  console.log('[shadow] Done.')
  console.log(`[shadow]   shadow.json  → ${shadowJsonPath}`)
  console.log(`[shadow]   shadow.md   → ${join(output, 'shadow.md')}`)
  console.log(`[shadow] Summary: ${repoList.length} repos, ${allRuns.length} merged PRs, ${allFindings.length} findings, ${blocked.length} WOULD-BLOCK (${blocked.length > 0 && allRuns.length > 0 ? Math.round((blocked.length / allRuns.length) * 100) : 0}%)`)
}

main().catch(err => { console.error(err); process.exit(1) })
