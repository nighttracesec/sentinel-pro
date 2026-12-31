/**
 * Operational Efficiency Benchmark — Sentinel Cloud PRScannerService
 *
 * Measures how much work Sentinel does before handing structured evidence to a
 * human/agent, versus the raw diff context a direct LLM analysis would consume.
 *
 * Run:  npx tsx scripts/validation/benchmark_operational.ts
 *
 * For each PR in the malicious corpus (scripts/validation/pr_definitions.ts):
 *   - raw context size (diff bytes) + estimated input tokens
 *   - sentinel duration (cold + warm), CPU time, RSS/heap
 *   - output JSON size + estimated output tokens
 *   - context reduction % and findings/risk/severity summary
 *
 * Token estimates use chars/4 (code) — marked ESTIMATE, never a live API.
 * Raw JSON is written to scripts/scan_results/benchmark_operational.json.
 */

import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import * as fs from 'fs'
import * as path from 'path'
import { PRS } from './pr_definitions'

const OUT_DIR = path.join(__dirname, '..', 'scan_results')
const OUT_FILE = path.join(OUT_DIR, 'benchmark_operational.json')
const WARM_RUNS = 10

interface RunMetrics {
  durationMs: number
  cpuMs: number
  rssDeltaMb: number
  heapDeltaMb: number
}

function runScan(pr: typeof PRS[number]): { findings: Finding[]; metrics: RunMetrics } {
  const memBefore = process.memoryUsage()
  const cpuBefore = process.cpuUsage()
  const start = performance.now()
  const allFindings: Finding[] = []
  for (const f of pr.files) {
    allFindings.push(...PRScannerService.analyzeFilePatch(f.filename, f.patch))
  }
  const elapsed = performance.now() - start
  const cpu = process.cpuUsage(cpuBefore)
  const memAfter = process.memoryUsage()
  return {
    findings: allFindings,
    metrics: {
      durationMs: elapsed,
      cpuMs: (cpu.user + cpu.system) / 1000,
      rssDeltaMb: (memAfter.rss - memBefore.rss) / 1024 / 1024,
      heapDeltaMb: (memAfter.heapUsed - memBefore.heapUsed) / 1024 / 1024,
    },
  }
}

function median(values: number[]): number {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

function pct(values: number[], p: number): number {
  if (!values.length) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)
  return sorted[idx]
}

function summarize(nums: number[]): { median: number; p95: number; min: number; max: number; mean: number } {
  return {
    median: median(nums),
    p95: pct(nums, 95),
    min: Math.min(...nums),
    max: Math.max(...nums),
    mean: nums.reduce((a, b) => a + b, 0) / (nums.length || 1),
  }
}

function estimateTokens(bytes: number): number {
  return Math.round(bytes / 4)
}

function main() {
  console.log('=== Operational Benchmark: PRScannerService vs raw diff context ===\n')

  const results: any[] = []
  const overall = { findings: 0, inputBytes: 0, outputBytes: 0 }

  for (const pr of PRS) {
    // ── Raw context (what a direct LLM analysis would receive) ──
    const rawPatch = pr.files.map((f) => f.patch).join('\n')
    const diffBytes = Buffer.byteLength(rawPatch, 'utf-8')
    const addedLines = pr.files.reduce((a, f) => a + f.additions, 0)
    const deletedLines = pr.files.reduce((a, f) => a + f.deletions, 0)
    const inputTokens = estimateTokens(diffBytes)

    // ── Sentinel: 1 cold run + WARM_RUNS warm runs ──
    const cold = runScan(pr)
    const warm: RunMetrics[] = []
    for (let i = 0; i < WARM_RUNS; i++) warm.push(runScan(pr).metrics)

    const findings = cold.findings
    const adaptive = findings.filter((f) => f.type.startsWith('Adaptive Engine'))
    const nonAdaptive = findings.filter((f) => !f.type.startsWith('Adaptive Engine'))

    // ── Output (structured evidence consumed downstream) ──
    // verbose = full report JSON (snippets, explainability, metadata)
    // compact = findings-only JSON (evidence an agent/LLM would consume)
    const verboseOutput = JSON.stringify({ pr: pr.prNumber, findings: nonAdaptive, adaptive }, null, 2)
    const verboseBytes = Buffer.byteLength(verboseOutput, 'utf-8')
    const compactFindings = nonAdaptive.map((f) => ({ type: f.type, file: f._file, line: f.line_number, severity: f.severity, risk: f.riskLevel, desc: f.description }))
    const compactOutput = JSON.stringify({ pr: pr.prNumber, findings: compactFindings, adaptive }, null, 2)
    const compactBytes = Buffer.byteLength(compactOutput, 'utf-8')
    const outputBytes = compactBytes
    const outputTokens = estimateTokens(compactBytes)

    // ── Severity distribution + risk score (differential_test conventions) ──
    const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1, INFO: 0 }
    const dist: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    for (const f of findings) dist[f.severity] = (dist[f.severity] || 0) + 1
    const riskScore = Math.round((findings.reduce((s, f) => s + (weights[f.severity] ?? 5), 0) / Math.max(findings.length, 1)) * 10)

    const reductionPct = inputTokens > 0 ? Math.round((1 - outputTokens / inputTokens) * 10000) / 100 : 0

    overall.findings += findings.length
    overall.inputBytes += diffBytes
    overall.outputBytes += outputBytes

    const d = {
      workload: `PR #${pr.prNumber} (${pr.branch})`,
      title: pr.title,
      files: pr.files.length,
      addedLines,
      deletedLines,
      diffBytes,
      inputTokens: { value: inputTokens, method: 'ESTIMATE' },

      sentinel: {
        durationMs: { cold: Math.round(cold.metrics.durationMs * 100) / 100, warm: summarize(warm.map((w) => w.durationMs)) },
        cpuMs: summarize(warm.map((w) => w.cpuMs)),
        rssPeakMb: summarize(warm.map((w) => w.rssDeltaMb)),
        heapPeakMb: summarize(warm.map((w) => w.heapDeltaMb)),
        inputBytes: diffBytes,
        outputBytes,
        outputVerboseBytes: verboseBytes,
        outputTokens: { value: outputTokens, method: 'ESTIMATE' },
        findings: findings.length,
        findingsNonAdaptive: nonAdaptive.length,
        findingsAdaptive: adaptive.length,
        severityDistribution: dist,
        riskScore,
      },

      comparison: {
        contextReductionPct: reductionPct,
        tokenReductionPct: reductionPct,
      },
    }

    results.push(d)

    console.log(`  PR #${pr.prNumber} (${pr.branch}): ${pr.title}`)
    console.log(`    diff: ${pr.files.length} files, ${addedLines}+/${deletedLines}-, ${diffBytes} bytes (~${inputTokens} tokens est.)`)
    console.log(`    sentinel: ${findings.length} findings (${nonAdaptive.length} static + ${adaptive.length} adaptive) | risk ${riskScore} | ${dist.CRITICAL} CRIT | ${dist.HIGH} HIGH | ${dist.MEDIUM} MED | ${dist.LOW} LOW`)
    console.log(`    output: ${outputBytes} bytes compact / ${verboseBytes} bytes verbose (~${outputTokens} tokens est. compact) | context reduction ${reductionPct}%`)
    console.log(`    perf warm: ${Math.round(summarize(warm.map((w) => w.durationMs)).median * 100) / 100}ms median, ${Math.round(summarize(warm.map((w) => w.durationMs)).p95 * 100) / 100}ms p95, ${Math.round(summarize(warm.map((w) => w.rssDeltaMb)).median * 1000) / 1000}MB rss (cold ${Math.round(cold.metrics.durationMs * 100) / 100}ms)`)
    console.log('')
  }

  const totalInput = overall.inputBytes
  const totalOutput = overall.outputBytes
  const aggregate = {
    prs: PRS.length,
    totalFindings: overall.findings,
    totalInputBytes: totalInput,
    totalOutputBytes: totalOutput,
    totalInputTokens: { value: estimateTokens(totalInput), method: 'ESTIMATE' },
    totalOutputTokens: { value: estimateTokens(totalOutput), method: 'ESTIMATE' },
    aggregateContextReductionPct: totalInput > 0 ? Math.round((1 - totalOutput / totalInput) * 10000) / 100 : 0,
    methodology: {
      scanner: 'PRScannerService.analyzeFilePatch (Cloud engine, golden-scanner)',
      engineVersion: 'from src/core/engine',
      warmRuns: WARM_RUNS,
      coldStart: '1 cold run per workload (module warm)',
      tokenEstimateRule: 'bytes/4 (code), marked ESTIMATE — no live LLM API',
      measured: ['durationMs', 'cpuMs', 'rssDeltaMb', 'heapDeltaMb', 'outputBytes', 'findings'],
      notInstrumented: ['IO bytes read/written (worker), network calls, per-stage timestamps', 'real LLM input/output tokens and latency'],
    },
  }

  fs.mkdirSync(OUT_DIR, { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify({ scannedAt: new Date().toISOString(), aggregate, results }, null, 2))

  console.log('=== AGGREGATE ===')
  console.log(`  Total diff context: ${totalInput} bytes (~${estimateTokens(totalInput)} tokens est.)`)
  console.log(`  Total Sentinel output: ${totalOutput} bytes (~${estimateTokens(totalOutput)} tokens est.)`)
  console.log(`  Aggregate context reduction: ${aggregate.aggregateContextReductionPct}%`)
  console.log(`  Raw JSON: ${OUT_FILE}`)
}

main()
