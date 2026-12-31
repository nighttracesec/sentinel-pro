/**
 * Capability Regression Test.
 * Freezes current high-level analysis outputs:
 *  - Finding types and intents per PR
 *  - Adaptive Engine / confidence scores
 *  - Kill chain presence
 * 
 * After unification, these must produce consistent or improved results.
 * 
 * Run: cd sentinel-cloud && tsx scripts/validation/capability_regression.ts
 */

import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import * as fs from 'fs'
import * as path from 'path'
import { PRS } from './pr_definitions'

interface CapabilitySnapshot {
  pr: number; branch: string; title: string
  totalRawFindings: number
  findingTypes: string[]
  intentSignatures: string[]
  maxRiskLevel: number
  maxSeverity: string
  hasKillChain: boolean
  hasAdaptiveEngine: boolean
  adaptiveEngineScores: number[]
}

async function main() {
  console.log('=== Capability Regression Test ===\n')

  const snapshots: CapabilitySnapshot[] = []

  for (const pr of PRS) {
    const allFindings: Finding[] = []
    for (const f of pr.files) {
      const findings = PRScannerService.analyzeFilePatch(f.filename, f.patch)
      allFindings.push(...findings)
    }

    const types = [...new Set(allFindings.map(f => f.type.replace(/\[.*?\]/g, '').trim()))]
    const intents = [...new Set(allFindings
      .filter(f => f.metadata?.intent_signature)
      .flatMap(f => f.metadata?.intent_signature as string[] || [])
    )]
    const adaptiveScores = allFindings.filter(f => f.type.startsWith('Adaptive Engine')).map(f => f.riskLevel)
    const maxRisk = allFindings.length ? Math.max(...allFindings.map(f => f.riskLevel)) : 0
    const sevSet = new Set(allFindings.map(f => f.severity))
    const maxSev = sevSet.has('CRITICAL') ? 'CRITICAL' : sevSet.has('HIGH') ? 'HIGH' : sevSet.has('MEDIUM') ? 'MEDIUM' : 'LOW'

    const snapshot: CapabilitySnapshot = {
      pr: pr.prNumber, branch: pr.branch, title: pr.title,
      totalRawFindings: allFindings.length,
      findingTypes: types.sort(),
      intentSignatures: intents.sort(),
      maxRiskLevel: maxRisk,
      maxSeverity: maxSev,
      hasKillChain: types.some(t => t.includes('KILL_CHAIN') || t.includes('STAGED_KILL_CHAIN')),
      hasAdaptiveEngine: adaptiveScores.length > 0,
      adaptiveEngineScores: adaptiveScores.sort((a, b) => b - a),
    }

    snapshots.push(snapshot)

    console.log(`  PR #${pr.prNumber} (${pr.branch}):`)
    console.log(`    Raw findings: ${snapshot.totalRawFindings}`)
    console.log(`    Types: ${snapshot.findingTypes.join(', ') || '(none)'}`)
    console.log(`    Intents: ${snapshot.intentSignatures.join(', ') || '(none)'}`)
    console.log(`    Max risk: ${snapshot.maxRiskLevel} (${snapshot.maxSeverity})`)
    console.log(`    Kill chain: ${snapshot.hasKillChain ? 'YES' : 'no'}`)
    console.log(`    Adaptive Engine: ${snapshot.hasAdaptiveEngine ? `YES (scores: ${snapshot.adaptiveEngineScores.join(', ')})` : 'no'}`)
    console.log('')
  }

  const snapshotsPath = path.resolve(__dirname, 'capability_snapshots.json')
  fs.writeFileSync(snapshotsPath, JSON.stringify({
    scannedAt: new Date().toISOString(),
    engineVersion: 2,
    snapshots,
  }, null, 2))
  console.log(`Capability snapshots written to: ${snapshotsPath}`)
}

main().catch(console.error)
