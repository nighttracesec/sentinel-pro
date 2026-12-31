/**
 * PR Corpus Runner — research infrastructure, pure observation.
 *
 * Walks real GitHub PRs across one or more repos and runs the FULL product path
 * (PRScannerService.scanPR) on each, appending one JSONL record per PR to a
 * corpus file. The engine is NOT modified, and nothing here reads or writes
 * feedback / calibration / ground-truth tables (ADR-0009, ADR-0010): this is
 * measurement infrastructure only.
 *
 * Each record captures:
 *   - PR metadata (merged, created_at, changed_files, patch_bytes)
 *   - the product-visible scan result (risk, confidence, severity, findings)
 *   - per-stage latency from the engine's own ScanProfiler (fetch, baseline,
 *     analytics, supply chain, report, total) — measured, never optimized.
 *
 * Usage:
 *   npx tsx scripts/research/pr_corpus_runner.ts --repo owner/repo [--repo ...] \
 *     [--max-prs=500] [--state=closed] [--output=corpus.jsonl] [--token=...] \
 *     [--delay-ms=0] [--exact-patch-bytes] [--concurrency=1]
 *
 * Requires GITHUB_TOKEN (env or --token). The engine prints [SENTINEL] progress
 * lines per PR — expected noise in a batch research runner.
 */

import { appendFileSync, mkdirSync } from 'fs'
import { resolve } from 'path'
import { PRScannerService } from '../../src/core/engine/pr_scanner_service'
import { SENTINEL_ENGINE_VERSION } from '../../src/core/engine/version'

type PrState = 'open' | 'closed' | 'all' | 'merged'

interface Args {
  repos: string[]
  maxPrs: number
  state: PrState
  output: string
  token: string
  delayMs: number
  exactPatchBytes: boolean
  concurrency: number
}

function parseArgs(argv: string[]): Args {
  const repos: string[] = []
  let maxPrs = 500
  let state: PrState = 'closed'
  let output = resolve(__dirname, 'output', 'corpus.jsonl')
  let token = process.env.GITHUB_TOKEN || ''
  let delayMs = 0
  let exactPatchBytes = false
  let concurrency = 1
  for (const arg of argv) {
    if (arg.startsWith('--repo=')) repos.push(arg.split('=')[1])
    else if (arg.startsWith('--max-prs=')) maxPrs = Math.max(1, parseInt(arg.split('=')[1], 10) || 500)
    else if (arg.startsWith('--state=')) {
      const s = arg.split('=')[1]
      if (s !== 'open' && s !== 'closed' && s !== 'all' && s !== 'merged') {
        console.error(`[corpus] Invalid --state: ${s} (open|closed|all|merged)`); process.exit(1)
      }
      state = s
    } else if (arg.startsWith('--output=')) output = resolve(arg.split('=')[1])
    else if (arg.startsWith('--token=')) token = arg.split('=')[1]
    else if (arg.startsWith('--delay-ms=')) delayMs = Math.max(0, parseInt(arg.split('=')[1], 10) || 0)
    else if (arg === '--exact-patch-bytes') exactPatchBytes = true
    else if (arg.startsWith('--concurrency=')) concurrency = Math.max(1, parseInt(arg.split('=')[1], 10) || 1)
    else if (/^[\w.-]+\/[\w.-]+$/.test(arg)) repos.push(arg)
    else { console.error(`[corpus] Invalid argument: ${arg}`); process.exit(1) }
  }
  if (repos.length === 0) {
    console.error('[corpus] Usage: pr_corpus_runner.ts --repo owner/repo [--repo ...] [--max-prs=500] [--state=closed] [--output=...] [--token=...] [--delay-ms=0] [--exact-patch-bytes] [--concurrency=1]')
    process.exit(1)
  }
  if (!token) {
    console.error('[corpus] GITHUB_TOKEN required (env or --token).')
    process.exit(1)
  }
  return { repos, maxPrs, state, output, token, delayMs, exactPatchBytes, concurrency }
}

/** Fetch with a tiny 403 rate-limit retry; returns [] on repeated failure. */
async function gh(endpoint: string, token: string, attempts = 3): Promise<unknown[]> {
  let lastErr: unknown
  for (let i = 0; i < attempts; i++) {
    try {
      const data = await PRScannerService.fetchGitHub(endpoint, token)
      return data as unknown[]
    } catch (err) {
      lastErr = err
      const msg = (err as Error).message
      if (/403|rate limit|rate_limit/i.test(msg)) {
        console.warn(`[corpus] Rate limited on ${endpoint} — sleeping 60s (attempt ${i + 1}/${attempts})`)
        await new Promise(r => setTimeout(r, 60000))
        continue
      }
      throw err
    }
  }
  console.error(`[corpus] Giving up on ${endpoint}: ${(lastErr as Error).message}`)
  return []
}

/** Paginated PR listing for one repo. GitHub caps per_page at 100. */
async function listPRs(repo: string, state: PrState, maxPrs: number, token: string): Promise<Array<Record<string, unknown>>> {
  const prs: Array<Record<string, unknown>> = []
  const apiState = state === 'merged' ? 'closed' : state
  let page = 1
  while (prs.length < maxPrs) {
    const q = state === 'merged'
      ? `&state=closed&sort=updated&direction=desc`
      : `&state=${apiState}&sort=updated&direction=desc`
    const batch = (await gh(`/repos/${repo}/pulls?per_page=100${q}&page=${page}`, token)) as Array<Record<string, unknown>>
    if (!Array.isArray(batch) || batch.length === 0) break
    for (const pr of batch) {
      if (state === 'merged' && !pr.merged_at) continue
      prs.push(pr)
      if (prs.length >= maxPrs) break
    }
    page += 1
    if (page > 20) break // hard stop: 2000 PRs listed per repo
  }
  return prs
}

/** Exact patch bytes = sum of raw diff text lengths (one extra request per PR). */
async function patchBytesOf(repo: string, pr: number, token: string): Promise<number | null> {
  const files = (await gh(`/repos/${repo}/pulls/${pr}/files?per_page=100`, token)) as Array<Record<string, unknown>>
  if (!Array.isArray(files)) return null
  return files.reduce((sum: number, f) => sum + ((f.patch as string)?.length || 0), 0)
}

function truncate(s: string, n: number): string {
  if (s.length <= n) return s
  return s.slice(0, n) + '…'
}

interface CorpusRecord {
  repo: string
  pr: number
  title: string
  author: string
  merged: boolean
  merged_at: string | null
  created_at: string | null
  changed_files: number
  additions: number | null
  deletions: number | null
  patch_bytes: number | null
  patch_bytes_source: string
  scan: {
    risk: number
    confidence: string
    severity: string
    primary_signal: string
    risk_band: string
    finding_count: number
    evidence_count: number
    findings: unknown[]
    risk_families: unknown[]
  } | null
  latency: Record<string, number> | null
  scanned_at: string
  engine_version: number
}

async function scanOne(repo: string, pr: Record<string, unknown>, args: Args): Promise<CorpusRecord> {
  const prNumber = pr.number as number
  const started = Date.now()
  const report = await PRScannerService.scanPR(repo, prNumber, args.token)
  const level1 = report.level1 as { score: number; confidence: string; status: string; primarySignal: string; riskBandLabel: string; findingCount: number; filesAnalyzed: number }
  const level3 = report.level3 as { samples: Array<Record<string, unknown>>; riskFamilies: Array<{ family: string; count: number; maxRisk: number }>; evidenceCount: number }

  const patchBytes = args.exactPatchBytes
    ? await patchBytesOf(repo, prNumber, args.token)
    : null

  // The pulls LIST endpoint returns simple PR objects without additions/deletions
  // (those are single-PR fields). Only emit patch_bytes when we actually know it.
  const hasDiffStats = pr.additions !== undefined && pr.deletions !== undefined
  const additions = hasDiffStats ? Number(pr.additions) : 0
  const deletions = hasDiffStats ? Number(pr.deletions) : 0
  const patchBytesValue = patchBytes ?? (hasDiffStats ? additions + deletions : null)

  const profile = report.profile as { totalMs: number; stages: Record<string, { ms: number }> } | undefined
  const latency: Record<string, number> = { totalMs: profile ? profile.totalMs : Date.now() - started }
  if (profile) {
    for (const [stage, s] of Object.entries(profile.stages)) {
      latency[stage.replace(/\./g, '_')] = s.ms
    }
  }

  return {
    repo,
    pr: prNumber,
    title: String(pr.title || ''),
    author: String((pr.user as { login?: string })?.login || 'unknown'),
    merged: Boolean(pr.merged_at),
    merged_at: (pr.merged_at as string) || null,
    created_at: (pr.created_at as string) || null,
    changed_files: level1.filesAnalyzed,
    additions: hasDiffStats ? additions : null,
    deletions: hasDiffStats ? deletions : null,
    patch_bytes: patchBytesValue,
    patch_bytes_source: patchBytes !== null ? 'exact' : hasDiffStats ? 'approx_diff_lines' : 'unknown',
    scan: {
      risk: level1.score,
      confidence: level1.confidence,
      severity: level1.status,
      primary_signal: level1.primarySignal,
      risk_band: level1.riskBandLabel,
      finding_count: level1.findingCount,
      evidence_count: level3.evidenceCount,
      findings: (level3.samples || []).map(s => ({
        type: s.type,
        severity: s.severity,
        risk_level: s.riskLevel,
        file: s._file,
        line_number: s.line_number,
        analysis_type: s.analysis_type,
        category: s.category,
        snippet: truncate(String(s.snippet || ''), 120),
      })),
      risk_families: (level3.riskFamilies || []).map(f => ({ family: f.family, count: f.count, max_risk: f.maxRisk })),
    },
    latency,
    scanned_at: new Date().toISOString(),
    engine_version: SENTINEL_ENGINE_VERSION,
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  mkdirSync(resolve(__dirname, 'output'), { recursive: true })
  appendFileSync(args.output, '', { flag: 'a' }) // create if missing

  let scanned = 0
  let failed = 0

  const writeLine = (rec: unknown) => {
    appendFileSync(args.output, JSON.stringify(rec) + '\n', 'utf8')
  }

  for (const repo of args.repos) {
    let prs: Array<Record<string, unknown>>
    try {
      prs = await listPRs(repo, args.state, args.maxPrs, args.token)
    } catch (err) {
      console.error(`[corpus] Skipping repo ${repo}: ${(err as Error).message}`)
      continue
    }
    console.log(`[corpus] ${repo}: ${prs.length} PRs (state=${args.state}, max=${args.maxPrs})`)

    let i = 0
    async function worker(): Promise<void> {
      while (true) {
        const idx = i++
        if (idx >= prs.length) return
        const pr = prs[idx]
        const prNumber = pr.number as number
        try {
          const rec = await scanOne(repo, pr, args)
          writeLine(rec)
          scanned += 1
          console.log(`[corpus]   #${prNumber} risk=${rec.scan?.risk} ${rec.scan?.severity} findings=${rec.scan?.finding_count} ${rec.latency?.totalMs?.toFixed(0)}ms`)
        } catch (err) {
          failed += 1
          writeLine({ repo, pr: prNumber, error: (err as Error).message, scanned_at: new Date().toISOString() })
          console.error(`[corpus]   #${prNumber} FAILED: ${(err as Error).message}`)
        }
        if (args.delayMs > 0) await new Promise(r => setTimeout(r, args.delayMs))
      }
    }
    await Promise.all(Array.from({ length: args.concurrency }, worker))
  }

  console.log(`\n[corpus] Done. ${scanned} scanned, ${failed} failed → ${args.output}`)
}

main().catch(err => { console.error(err); process.exit(1) })
