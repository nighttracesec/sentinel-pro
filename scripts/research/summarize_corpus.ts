/**
 * Corpus Summarizer — turns corpus.jsonl (from pr_corpus_runner.ts) into
 * objective, product-visible metrics. Pure research infrastructure: reads only
 * the JSONL corpus, touches no DB, and never influences the engine (ADR-0009,
 * ADR-0010).
 *
 * Outputs (to --output-dir, default scripts/research/output/):
 *   metrics.json    — coverage, risk/confidence/severity/finding histograms,
 *                     scan duration, per-stage latency, cache-hit heuristic
 *   extremes.json   — PRs without findings, noisiest/cleanest repos,
 *                     highest/lowest confidence PRs
 *   heatmaps.json   — top files/basenames/dirs, top finding types,
 *                     top evidence families, capabilities, languages
 *   corpus.md       — human-readable summary (Fase 3)
 *
 * Usage:
 *   npx tsx scripts/research/summarize_corpus.ts [--input=corpus.jsonl]
 *     [--output-dir=scripts/research/output/] [--top=25] [--min-prs=5]
 */

import { readFileSync, writeFileSync, mkdirSync } from 'fs'
import { join, resolve } from 'path'
import { languageOf } from '../../src/lib/ground_truth/classify'

interface Args { input: string; outputDir: string; top: number; minPrs: number }

function parseArgs(argv: string[]): Args {
  let input = resolve(__dirname, 'output', 'corpus.jsonl')
  let outputDir = resolve(__dirname, 'output')
  let top = 25
  let minPrs = 5
  for (const arg of argv) {
    if (arg.startsWith('--input=')) input = resolve(arg.split('=')[1])
    else if (arg.startsWith('--output-dir=')) outputDir = resolve(arg.split('=')[1])
    else if (arg.startsWith('--top=')) top = Math.max(1, parseInt(arg.split('=')[1], 10) || 25)
    else if (arg.startsWith('--min-prs=')) minPrs = Math.max(1, parseInt(arg.split('=')[1], 10) || 5)
    else { console.error(`[summarize] Invalid argument: ${arg}`); process.exit(1) }
  }
  return { input, outputDir, top, minPrs }
}

interface CorpusRecord {
  repo: string
  pr: number
  title?: string
  merged?: boolean
  scan: {
    risk: number
    confidence: string
    severity: string
    finding_count: number
    evidence_count: number
    findings: Array<{ type: string; severity: string; file: string; risk_level: number; analysis_type: string; snippet: string }>
    risk_families: Array<{ family: string; count: number; max_risk: number }>
  } | null
  latency?: Record<string, number>
  error?: string
}

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[idx]
}

function avg(arr: number[]): number {
  return arr.length === 0 ? 0 : arr.reduce((a, b) => a + b, 0) / arr.length
}

function median(arr: number[]): number {
  return pct([...arr].sort((a, b) => a - b), 50)
}

function histogram(values: number[], edges: number[]): Array<{ range: string; count: number }> {
  const bins = edges.map((_, i) => {
    const lo = edges[i]
    const hi = i + 1 < edges.length ? edges[i + 1] - 1 : Infinity
    return { range: hi === Infinity ? `${lo}+` : `${lo}-${hi}`, count: 0 }
  })
  for (const v of values) {
    for (let i = edges.length - 1; i >= 0; i--) {
      if (v >= edges[i]) { bins[i].count += 1; break }
    }
  }
  return bins
}

function loadCorpus(input: string): { records: CorpusRecord[]; failed: number } {
  const records: CorpusRecord[] = []
  let failed = 0
  for (const line of readFileSync(input, 'utf8').split('\n')) {
    if (!line.trim()) continue
    try {
      records.push(JSON.parse(line) as CorpusRecord)
    } catch {
      failed += 1
    }
  }
  return { records, failed }
}

function main() {
  const { input, outputDir, top, minPrs } = parseArgs(process.argv.slice(2))
  const { records, failed } = loadCorpus(input)
  mkdirSync(outputDir, { recursive: true })

  const ok = records.filter(r => !r.error)
  const errs = records.filter(r => r.error)
  const scans = ok.filter(r => r.scan !== null)
  const repos = [...new Set(ok.map(r => r.repo))]

  // ─── Fase 2: metrics ──────────────────────────────────────────────────────
  const risks = scans.map(s => s.scan!.risk)
  const durations = ok.map(r => r.latency?.totalMs ?? 0).filter(ms => ms > 0)
  const findingCounts = scans.map(s => s.scan!.finding_count)
  const patchBytes = ok.map(r => (r as CorpusRecord & { patch_bytes?: number }).patch_bytes ?? 0).filter(b => b > 0)

  const confidenceDist = new Map<string, number>()
  const severityDist = new Map<string, number>()
  const merged = new Map<string, number>()
  for (const s of scans) {
    confidenceDist.set(s.scan!.confidence, (confidenceDist.get(s.scan!.confidence) || 0) + 1)
    severityDist.set(s.scan!.severity, (severityDist.get(s.scan!.severity) || 0) + 1)
    merged.set(s.merged ? 'merged' : 'not-merged', (merged.get(s.merged ? 'merged' : 'not-merged') || 0) + 1)
  }

  // Latency per stage (only stages present in at least one CorpusRecord).
  const latencyStages = new Map<string, number[]>()
  for (const r of ok) {
    if (!r.latency) continue
    for (const [stage, ms] of Object.entries(r.latency)) {
      if (stage === 'totalMs') continue
      if (!latencyStages.has(stage)) latencyStages.set(stage, [])
      latencyStages.get(stage)!.push(ms)
    }
  }
  const latencySummary: Record<string, { avg: number; p50: number; p95: number }> = {}
  for (const [stage, values] of latencyStages) {
    const sortedVals = [...values].sort((a, b) => a - b)
    latencySummary[stage] = { avg: Math.round(avg(values) * 10) / 10, p50: pct(sortedVals, 50), p95: pct(sortedVals, 95) }
  }

  // Cache-hit heuristic: author_baseline < 1ms implies the baseline was cached.
  const baselineValues = latencyStages.get('author_baseline') || []
  const cached = baselineValues.filter(ms => ms < 1).length

  const metrics = {
    generatedAt: new Date().toISOString(),
    coverage: {
      repos: repos.length,
      prsListed: records.length,
      scanned: ok.length,
      failed: errs.length + failed,
      unparsableLines: failed,
      merged: merged.get('merged') || 0,
      notMerged: merged.get('not-merged') || 0,
    },
    risk: {
      avg: Math.round(avg(risks) * 100) / 100,
      median: median(risks),
      p95: pct([...risks].sort((a, b) => a - b), 95),
      histogram: histogram(risks, [0, 10, 20, 30, 40, 50, 60, 70, 80, 90]),
    },
    confidence: {
      distribution: Object.fromEntries(confidenceDist),
    },
    severity: {
      distribution: Object.fromEntries(severityDist),
    },
    findings: {
      avgPerPr: Math.round(avg(findingCounts) * 100) / 100,
      medianPerPr: median(findingCounts),
      p95PerPr: pct([...findingCounts].sort((a, b) => a - b), 95),
      histogram: histogram(findingCounts, [0, 1, 4, 10, 20, 50]),
    },
    scanDurationMs: {
      avg: Math.round(avg(durations) * 10) / 10,
      median: median(durations),
      p95: pct([...durations].sort((a, b) => a - b), 95),
      max: durations.length ? Math.max(...durations) : 0,
      histogram: histogram(durations, [0, 500, 1000, 2000, 5000]),
    },
    latency: latencySummary,
    baselineCacheHitRate: baselineValues.length > 0 ? Math.round((cached / baselineValues.length) * 1000) / 10 : null,
    patchBytes: {
      avg: Math.round(avg(patchBytes)),
      median: median(patchBytes),
      p95: pct([...patchBytes].sort((a, b) => a - b), 95),
    },
  }

  // ─── Fase 4: extremes ─────────────────────────────────────────────────────
  const prsWithoutFindings = scans.filter(s => s.scan!.finding_count === 0)
    .map(s => ({ repo: s.repo, pr: s.pr, title: s.title, risk: s.scan!.risk, severity: s.scan!.severity }))
    .slice(0, top)
  const prsWithMostFindings = scans
    .sort((a, b) => b.scan!.finding_count - a.scan!.finding_count)
    .slice(0, top)
    .map(s => ({ repo: s.repo, pr: s.pr, title: s.title, findings: s.scan!.finding_count, risk: s.scan!.risk, severity: s.scan!.severity }))

  const perRepo = new Map<string, { count: number; findings: number[]; zero: number }>()
  for (const s of scans) {
    const agg = perRepo.get(s.repo) || { count: 0, findings: [], zero: 0 }
    agg.count += 1
    agg.findings.push(s.scan!.finding_count)
    if (s.scan!.finding_count === 0) agg.zero += 1
    perRepo.set(s.repo, agg)
  }
  const repoStats = [...perRepo.entries()]
    .filter(([, a]) => a.count >= minPrs)
    .map(([repo, a]) => ({ repo, prs: a.count, avgFindings: Math.round(avg(a.findings) * 100) / 100, zeroFindingPct: Math.round((a.zero / a.count) * 1000) / 10 }))
  const noisiestRepos = [...repoStats].sort((a, b) => b.avgFindings - a.avgFindings).slice(0, top)
  const cleanestRepos = [...repoStats].sort((a, b) => b.zeroFindingPct - a.zeroFindingPct).slice(0, top)

  const lowConfidence = scans.filter(s => String(s.scan!.confidence).toLowerCase() === 'medium')
    .map(s => ({ repo: s.repo, pr: s.pr, risk: s.scan!.risk, severity: s.scan!.severity, findings: s.scan!.finding_count }))
    .slice(0, top)
  const highRiskHighConfidence = scans.filter(s => s.scan!.risk >= 70 && String(s.scan!.confidence).toLowerCase() === 'high')
    .map(s => ({ repo: s.repo, pr: s.pr, risk: s.scan!.risk, severity: s.scan!.severity, findings: s.scan!.finding_count }))
    .slice(0, top)

  const extremes = {
    prsWithoutFindings,
    prsWithMostFindings,
    noisiestRepos,
    cleanestRepos,
    lowConfidencePRs: lowConfidence,
    highRiskHighConfidencePRs: highRiskHighConfidence,
  }

  // ─── Fase 5: heatmaps ─────────────────────────────────────────────────────
  const fileCounts = new Map<string, number>()
  const basenameCounts = new Map<string, number>()
  const dirCounts = new Map<string, number>()
  const typeCounts = new Map<string, number>()
  const familyCounts = new Map<string, number>()
  const capabilityCounts = new Map<string, number>()
  const languageCounts = new Map<string, number>()

  for (const s of scans) {
    const findings = s.scan!.findings || []
    for (const f of findings) {
      const file = f.file || 'ANALYSIS'
      fileCounts.set(file, (fileCounts.get(file) || 0) + 1)
      const base = file.split('/').pop() || file
      basenameCounts.set(base, (basenameCounts.get(base) || 0) + 1)
      const dir = file.includes('/') ? file.split('/').slice(0, -1).join('/') : '(root)'
      dirCounts.set(dir, (dirCounts.get(dir) || 0) + 1)
      typeCounts.set(f.type, (typeCounts.get(f.type) || 0) + 1)
      languageCounts.set(languageOf(file), (languageCounts.get(languageOf(file)) || 0) + 1)
    }
    for (const fam of s.scan!.risk_families || []) {
      familyCounts.set(fam.family, (familyCounts.get(fam.family) || 0) + fam.count)
    }
  }
  // Capabilities = correlation/analytics signals (origin 'pr' artifacts).
  for (const s of scans) {
    for (const f of s.scan!.findings || []) {
      if (f.analysis_type === 'heuristic' || /CHAIN|CORRELAT|DISTRIBUTED|UNCERTAINTY|EXPLOITATION/.test(f.type)) {
        capabilityCounts.set(f.type, (capabilityCounts.get(f.type) || 0) + 1)
      }
    }
  }

  const topOf = (map: Map<string, number>, n: number) =>
    [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([name, count]) => ({ name, count }))

  const heatmaps = {
    topFiles: topOf(fileCounts, top),
    filesByBasename: topOf(basenameCounts, top),
    filesByDir: topOf(dirCounts, top),
    topFindingsByType: topOf(typeCounts, top),
    topEvidenceFamilies: topOf(familyCounts, top),
    topCapabilities: topOf(capabilityCounts, top),
    findingsByLanguage: topOf(languageCounts, top),
  }

  // ─── Fase 3: corpus.md ────────────────────────────────────────────────────
  const totalFindings = scans.reduce((a, s) => a + s.scan!.finding_count, 0)
  const lines: string[] = []
  lines.push('# Corpus Summary — Real PR Measurement', '')
  lines.push(`Generated: ${new Date().toISOString()}`)
  lines.push(`Input: ${input}`)
  lines.push(`Repos: **${repos.length}** | PRs listed: **${records.length}** | Scanned: **${ok.length}** | Failed: **${errs.length + failed}**`)
  lines.push(`Findings total: **${totalFindings}** | Avg per PR: **${metrics.findings.avgPerPr}** | Median: **${metrics.findings.medianPerPr}** | p95: **${metrics.findings.p95PerPr}**`, '')

  lines.push('## Scan Outcomes', '', '| Severity | PRs |', '| --- | ---: |')
  for (const [sev, count] of Object.entries(metrics.severity.distribution)) {
    lines.push(`| ${sev} | ${count} |`)
  }
  lines.push('', '| Confidence | PRs |', '| --- | ---: |')
  for (const [c, count] of Object.entries(metrics.confidence.distribution)) {
    lines.push(`| ${c} | ${count} |`)
  }

  lines.push('', '## Risk', '', `| Avg | Median | p95 |`, `| ---: | ---: | ---: |`)
  lines.push(`| ${metrics.risk.avg} | ${metrics.risk.median} | ${metrics.risk.p95} |`)
  lines.push('', '| Range | PRs |', '| --- | ---: |')
  for (const b of metrics.risk.histogram) {
    lines.push(`| ${b.range} | ${b.count} |`)
  }

  lines.push('', '## Scan Duration', '', `| Avg | Median | p95 | Max |`, `| ---: | ---: | ---: | ---: |`)
  lines.push(`| ${metrics.scanDurationMs.avg}ms | ${metrics.scanDurationMs.median}ms | ${metrics.scanDurationMs.p95}ms | ${metrics.scanDurationMs.max}ms |`)

  lines.push('', '## Per-Stage Latency (ms)', '', '| Stage | Avg | p50 | p95 |', '| --- | ---: | ---: | ---: |')
  for (const [stage, l] of Object.entries(metrics.latency)) {
    lines.push(`| ${stage} | ${l.avg} | ${l.p50} | ${l.p95} |`)
  }
  if (metrics.baselineCacheHitRate !== null) {
    lines.push('', `Baseline cache-hit rate (author_baseline < 1ms heuristic): **${metrics.baselineCacheHitRate}%**`)
  }

  lines.push('', '## Top Findings', '', '| Type | Count |', '| --- | ---: |')
  for (const t of heatmaps.topFindingsByType) {
    lines.push(`| ${t.name} | ${t.count} |`)
  }

  lines.push('', '## Top Files', '', '| File | Count |', '| --- | ---: |')
  for (const f of heatmaps.topFiles) {
    lines.push(`| \`${f.name}\` | ${f.count} |`)
  }

  lines.push('', '## Noisiest Repos (>= ' + minPrs + ' scanned PRs)', '', '| Repo | PRs | Avg findings |', '| --- | ---: | ---: |')
  for (const r of noisiestRepos) {
    lines.push(`| ${r.repo} | ${r.prs} | ${r.avgFindings} |`)
  }

  lines.push('', '## Cleanest Repos (>= ' + minPrs + ' scanned PRs)', '', '| Repo | PRs | % zero-finding |', '| --- | ---: | ---: |')
  for (const r of cleanestRepos) {
    lines.push(`| ${r.repo} | ${r.prs} | ${r.zeroFindingPct}% |`)
  }
  lines.push('', '> Pure observation infrastructure (ADR-0009/0010). The engine was not modified; metrics come from the product-visible report + the engine\'s own debug profiler.')

  writeFileSync(join(outputDir, 'metrics.json'), JSON.stringify(metrics, null, 2), 'utf8')
  writeFileSync(join(outputDir, 'extremes.json'), JSON.stringify(extremes, null, 2), 'utf8')
  writeFileSync(join(outputDir, 'heatmaps.json'), JSON.stringify(heatmaps, null, 2), 'utf8')
  writeFileSync(join(outputDir, 'corpus.md'), lines.join('\n'), 'utf8')

  console.log('[summarize] Done.')
  console.log(`[summarize]   metrics.json   → ${join(outputDir, 'metrics.json')}`)
  console.log(`[summarize]   extremes.json  → ${join(outputDir, 'extremes.json')}`)
  console.log(`[summarize]   heatmaps.json  → ${join(outputDir, 'heatmaps.json')}`)
  console.log(`[summarize]   corpus.md      → ${join(outputDir, 'corpus.md')}`)
  console.log(`[summarize] ${ok.length} scanned (${errs.length} failed) across ${repos.length} repos`)
}

main()
