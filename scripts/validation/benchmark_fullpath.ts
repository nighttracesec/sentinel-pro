/**
 * Full-Path Benchmark — Sentinel Cloud production scan path (worker)
 *
 * Runs the SAME code path Sentinel Cloud uses in production for PR scans
 * (packages/worker/core/scanner) over the malicious corpus, instead of the
 * lightweight analyzeFilePatch golden-scanner. Produces Security Outcome
 * metrics (blocked / review / escaped per PR) plus the alert signal set.
 *
 * Run:  npx tsx scripts/validation/benchmark_fullpath.ts
 *
 * NOTE: The corpus only ships unified diff patches (scripts/validation/
 * pr_definitions.ts), so the worker scans the ADDED lines of each file — the
 * only content the scanner receives for a malicious PR in production.
 */

import { createRequire } from 'module'
import * as fs from 'fs'
import * as path from 'path'
import { PRS } from './pr_definitions'

const require = createRequire(import.meta.url)
const worker = require('../../packages/worker/core/scanner/index.js')

const OUT_DIR = path.join(__dirname, '..', 'scan_results')
const OUT_FILE = path.join(OUT_DIR, 'benchmark_fullpath.json')

interface WorkerAlert {
  type: string
  riskLevel: number
  intent?: string
  line_number?: number
  evidence?: unknown
  [k: string]: unknown
}

function addedContent(patch: string): string {
  return patch
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.substring(1))
    .join('\n')
}

function verdictBand(impactScore: number): { verdict: string; outcome: string } {
  if (impactScore >= 80) return { verdict: 'BLOCK', outcome: 'blocked' }
  if (impactScore >= 50) return { verdict: 'HIGH_RISK', outcome: 'review' }
  if (impactScore >= 20) return { verdict: 'SUSPICIOUS', outcome: 'review' }
  return { verdict: 'INFO', outcome: 'escaped' }
}

async function main() {
  console.log('=== Full-Path Benchmark: worker scanFile over malicious corpus ===\n')

  const results: any[] = []

  for (const pr of PRS) {
    const alertsByFile: { file: string; alerts: WorkerAlert[] }[] = []
    for (const f of pr.files) {
      const content = addedContent(f.patch)
      const scan = await worker.scanFile(f.filename, content, null, { mode: 'PR', profile: 'balanced' })
      alertsByFile.push({ file: f.filename, alerts: scan.alerts })
    }

    const allAlerts = alertsByFile.flatMap((x) => x.alerts)
    const arbitrated = worker.finalizeVerdict(
      { filename: pr.branch, alerts: allAlerts },
      [],
      'balanced',
      { repoId: `benchmark-fullpath-pr-${pr.prNumber}`, mode: 'PR', degraded: false },
    )

    const dist: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    for (const a of allAlerts) {
      const sev = a.riskLevel >= 9 ? 'CRITICAL' : a.riskLevel >= 7 ? 'HIGH' : a.riskLevel >= 4 ? 'MEDIUM' : 'LOW'
      dist[sev] = (dist[sev] || 0) + 1
    }

    const byType: Record<string, number> = {}
    for (const a of allAlerts) byType[a.type] = (byType[a.type] || 0) + 1

    const killChains = allAlerts
      .filter((a) => /CHAIN|EXFIL|COORD|KILL|PIVOT|C2/i.test(a.type))
      .map((a) => a.type)

    const band = verdictBand(arbitrated.impactScore)
    const d = {
      pr: pr.prNumber,
      branch: pr.branch,
      title: pr.title,
      files: alertsByFile.map((x) => ({ file: x.file, alerts: x.alerts.length })),
      alertsTotal: allAlerts.length,
      severityDistribution: dist,
      alertTypes: byType,
      killChains: Array.from(new Set(killChains)),
      impactScore: arbitrated.impactScore,
      verdict: arbitrated.verdict,
      outcome: band.outcome,
      riskBand: band.verdict,
      traceId: arbitrated.traceId,
      rationale: arbitrated.rationale,
    }
    results.push(d)

    console.log(`  PR #${pr.prNumber} (${pr.branch}): ${pr.title}`)
    console.log(`    alerts: ${allAlerts.length} | impact ${arbitrated.impactScore} | verdict ${arbitrated.verdict} → ${band.outcome}`)
    console.log(`    severity: ${dist.CRITICAL} CRIT | ${dist.HIGH} HIGH | ${dist.MEDIUM} MED | ${dist.LOW} LOW`)
    console.log(`    kill chains: ${Array.from(new Set(killChains)).join(', ') || 'none'}`)
    console.log(`    types: ${Object.entries(byType).map(([t, n]) => `${t}×${n}`).join(', ')}`)
    console.log('')
  }

  const blocked = results.filter((r) => r.outcome === 'blocked').length
  const review = results.filter((r) => r.outcome === 'review').length
  const escaped = results.filter((r) => r.outcome === 'escaped').length

  const aggregate = {
    prs: PRS.length,
    securityOutcome: { blocked, review, escaped },
    blockedPct: Math.round((blocked / PRS.length) * 1000) / 10,
    totalAlerts: results.reduce((s, r) => s + r.alertsTotal, 0),
    methodology: {
      scanner: 'packages/worker/core/scanner/index.js scanFile + finalizeVerdict (production path)',
      input: 'added lines of each PR file (unified diff) — the content a PR scan receives',
      profile: 'balanced',
      verdictBands: 'impact >= 80 BLOCK · >= 50 HIGH_RISK · >= 20 SUSPICIOUS · else INFO',
    },
  }

  fs.mkdirSync(OUT_DIR, { recursive: true })
  fs.writeFileSync(OUT_FILE, JSON.stringify({ scannedAt: new Date().toISOString(), aggregate, results }, null, 2))

  console.log('=== AGGREGATE ===')
  console.log(`  Blocked: ${blocked}/${PRS.length} · Review: ${review} · Escaped: ${escaped}`)
  console.log(`  Total alerts: ${aggregate.totalAlerts}`)
  console.log(`  Raw JSON: ${OUT_FILE}`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
