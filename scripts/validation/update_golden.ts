/**
 * update_golden: Regenerate golden master files from current PRScannerService output.
 * Run after intentionally improving the engine (new capabilities, better detection).
 * 
 * Usage: npm run golden:update
 *        or: tsx scripts/validation/update_golden.ts
 */

import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import * as fs from 'fs'
import * as path from 'path'
import { PRS } from './pr_definitions'

// ─── Review Gate (Anchor #4) ────────────────────────────────────────────────
// Any severity increase or newly-appearing finding type requires explicit human
// review before a golden master is overwritten. Run with `--yes` to bypass
// interactively, or `--auto` in non-interactive CI to log the delta and proceed.
const ALLOW_OVERWRITE = process.argv.includes('--yes') || process.argv.includes('--auto')
const REVIEW_LOG = path.resolve(__dirname, 'golden-review.log')

const SEVERITY_ORDER: Record<string, number> = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }

interface ReviewDelta {
  pr: number
  newFindingTypes: string[]
  severityIncreases: string[]
  riskIncreases: string[]
  classificationDrift: string[]
}

function reviewDelta(prNumber: number, previous: Finding[], next: Finding[]): ReviewDelta {
  const key = (f: Finding) => `${f.type}|${f._file}|${f.line_number}`
  const prevMap = new Map(previous.map(f => [key(f), f]))
  const newFindingTypes = new Set<string>()
  const severityIncreases = new Set<string>()
  const riskIncreases = new Set<string>()

  for (const f of next) {
    const prev = prevMap.get(key(f))
    if (!prev) {
      newFindingTypes.add(`${f.type} (${f.severity}) in ${f._file}`)
    } else if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[prev.severity]) {
      severityIncreases.add(`${prev.type}: ${prev.severity} → ${f.severity} in ${f._file}`)
    } else if (f.riskLevel > prev.riskLevel) {
      riskIncreases.add(`${prev.type}: risk ${prev.riskLevel} → ${f.riskLevel} in ${f._file}`)
    }
  }

  // ── Semantic Classification Drift (Anchor #6) ──────────────────────────────
  // Same position (file|line) was occupied by type X and now holds type(s) that
  // don't preserve X. Severity/risk may be identical — specificity was still lost
  // (e.g. UNSAFE_EVAL → GENERIC_EXECUTION). Refinements (X → X_something) and
  // additions alongside X (X → X + CAPABILITY_CHAIN) are allowed.
  const classificationDrift: string[] = []
  const prevByPos = new Map<string, Finding[]>()
  for (const f of previous) {
    const pos = `${f._file}|${f.line_number}`
    if (!prevByPos.has(pos)) prevByPos.set(pos, [])
    prevByPos.get(pos)!.push(f)
  }
  const nextByPos = new Map<string, Finding[]>()
  for (const f of next) {
    const pos = `${f._file}|${f.line_number}`
    if (!nextByPos.has(pos)) nextByPos.set(pos, [])
    nextByPos.get(pos)!.push(f)
  }
  for (const [pos, prevFindings] of prevByPos) {
    const nextFindings = nextByPos.get(pos) || []
    if (nextFindings.length === 0) continue // removal is covered by differential missing-findings
    for (const pf of prevFindings) {
      const preserved = nextFindings.some(nf => nf.type === pf.type || nf.type.startsWith(pf.type + '_'))
      if (!preserved) {
        const [file, line] = pos.split('|')
        classificationDrift.push(`${pf.type} → ${nextFindings.map(nf => nf.type).join(', ') || 'REMOVED'} in ${file}:${line}`)
      }
    }
  }

  return { pr: prNumber, newFindingTypes: [...newFindingTypes], severityIncreases: [...severityIncreases], riskIncreases: [...riskIncreases], classificationDrift }
}

function summarizeDeltas(deltas: ReviewDelta[]): void {
  if (deltas.length === 0) {
    console.log('  Review Gate: no severity increases, new finding types, or classification drift detected. Proceeding.\n')
    return
  }
  console.log('\n  ⚠  REVIEW GATE — DETECTION DELTA DETECTED (Anchor #4 + #6)')
  console.log('  Human review required before golden masters are updated.\n')
  for (const d of deltas) {
    if (d.severityIncreases.length) {
      console.log(`  PR #${d.pr} — SEVERITY INCREASES:`)
      d.severityIncreases.forEach(s => console.log(`    ~ ${s}`))
    }
    if (d.riskIncreases.length) {
      console.log(`  PR #${d.pr} — RISK INCREASES:`)
      d.riskIncreases.forEach(r => console.log(`    ~ ${r}`))
    }
    if (d.classificationDrift.length) {
      console.log(`  PR #${d.pr} — CLASSIFICATION DRIFT (same position, classification not preserved):`)
      d.classificationDrift.forEach(c => console.log(`    ≋ ${c}`))
    }
    if (d.newFindingTypes.length) {
      console.log(`  PR #${d.pr} — NEW FINDING TYPES:`)
      d.newFindingTypes.forEach(n => console.log(`    + ${n}`))
    }
    console.log('')
  }
  fs.appendFileSync(REVIEW_LOG, `[${new Date().toISOString()}] ${JSON.stringify(deltas, null, 2)}\n`)
  if (ALLOW_OVERWRITE) {
    console.log('  Overwrite authorized via flag. Delta logged to golden-review.log.\n')
  } else {
    console.log('  Run again with `--yes` to authorize overwrite, or fix the detector.\n')
    process.exit(2)
  }
}

function computeRiskScore(findings: Finding[]): number {
  const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1, INFO: 0 }
  let score = 0
  for (const f of findings) score += weights[f.severity] ?? 5
  return Math.round((score / Math.max(findings.length, 1)) * 10)
}

function computeSeverityDistribution(findings: Finding[]): Record<string, number> {
  const dist: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  for (const f of findings) dist[f.severity] = (dist[f.severity] || 0) + 1
  return dist
}

async function main() {
  console.log('=== Updating Golden Masters from current PRScannerService ===\n')

  const goldenDir = path.resolve(__dirname, 'golden')
  const deltas: ReviewDelta[] = []
  const computed: Array<{ pr: typeof PRS[number]; golden: unknown; allFindings: Finding[]; expected: unknown[]; adaptive: unknown[] }> = []

  // ── Pass 1: compute new goldens and collect review deltas (no writes yet) ──
  for (const pr of PRS) {
    const start = performance.now()
    const memBefore = process.memoryUsage()
    let totalFiles = 0, totalLoc = 0

    const allFindings: Finding[] = []
    for (const f of pr.files) {
      const findings = PRScannerService.analyzeFilePatch(f.filename, f.patch)
      allFindings.push(...findings)
      totalFiles++
      totalLoc += f.patch.split('\n').filter(l => l.startsWith('+') && !l.startsWith('+++')).length
    }

    const elapsed = performance.now() - start
    const memAfter = process.memoryUsage()

    const expected = allFindings
      .filter(f => !f.type.startsWith('Adaptive Engine'))
      .map(f => ({
        type: f.type, _file: f._file, line_number: f.line_number,
        riskLevel: f.riskLevel, severity: f.severity,
        description: f.description?.replace(/ —.*$/, '').substring(0, 60) || '',
      }))

    const adaptive = allFindings
      .filter(f => f.type.startsWith('Adaptive Engine'))
      .map(f => ({
        _file: f._file, riskLevel: f.riskLevel, severity: f.severity,
        intent_signature: (f.metadata?.intent_signature as string[]) || [],
        signal_pattern: (f.metadata?.signal_pattern as string[]) || [],
        diversity: (f.metadata?.diversity as number) || 0,
      }))

    const golden = {
      pr: pr.prNumber,
      branch: pr.branch,
      title: pr.title,
      scanner: 'Cloud PRScannerService (pre-unification)',
      engineVersion: 2,
      generatedBy: 'scripts/validation/update_golden.ts',
      generatedAt: new Date().toISOString(),
      expectedFindings: expected,
      adaptiveEngineFindings: adaptive,
      // CANONICAL count (Anchor #1): MUST equal expectedFindings + adaptiveEngineFindings.
      // differential_test.ts verifies this invariant on every run.
      totalFindingCount: expected.length + adaptive.length,
      severityDistribution: computeSeverityDistribution(allFindings),
      riskScore: computeRiskScore(allFindings),
      performance: {
        timeMs: Math.round(elapsed * 100) / 100,
        rssMb: Math.round((memAfter.rss - memBefore.rss) / 1024 / 1024 * 100) / 100,
        heapMb: Math.round((memAfter.heapUsed - memBefore.heapUsed) / 1024 / 1024 * 100) / 100,
        files: totalFiles,
        loc: totalLoc,
      },
    }

    computed.push({ pr, golden, allFindings, expected, adaptive })

    // Review gate: compare against the existing golden on disk (Anchor #4).
    // Adaptive Engine findings are excluded from the gate — they carry scores that
    // legitimately shift between runs and are already covered by differential_test.ts.
    const prevPath = path.join(goldenDir, `pr${pr.prNumber}.json`)
    if (fs.existsSync(prevPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(prevPath, 'utf-8'))
        const prevFindings = (prev.expectedFindings || []).map((f: Finding) => ({
          type: f.type, _file: f._file, line_number: f.line_number,
          riskLevel: f.riskLevel, severity: f.severity,
        }))
        const delta = reviewDelta(pr.prNumber, prevFindings, allFindings.filter(f => !f.type.startsWith('Adaptive Engine')))
        if (delta.newFindingTypes.length || delta.severityIncreases.length || delta.riskIncreases.length || delta.classificationDrift.length) deltas.push(delta)
      } catch { /* first generation or malformed golden — skip gate */ }
    }
  }

  // ── Pass 2: review gate — abort unless authorized ──
  summarizeDeltas(deltas)

  // ── Pass 3: write goldens ──
  for (const c of computed) {
    const goldenPath = path.join(goldenDir, `pr${c.pr.prNumber}.json`)
    fs.writeFileSync(goldenPath, JSON.stringify(c.golden, null, 2))
    // Log the CANONICAL count (what differential_test.ts compares), not allFindings.length
    console.log(`  PR #${c.pr.prNumber} (${c.pr.branch}): ${(c.golden as any).totalFindingCount} findings → golden/pr${c.pr.prNumber}.json (${c.expected.length} expected + ${c.adaptive.length} adaptive)`)
  }

  console.log('\nGolden masters updated. Run `npm run validate-engine` to verify.')
}

main().catch(console.error)
