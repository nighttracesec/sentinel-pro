/**
 * False Positive Corpus Test.
 * Runs PRScannerService on known-benign codebases and asserts
 * zero (or very few) findings. Catches detector regressions that
 * produce noise on real-world patterns.
 * 
 * Thresholds allow expected benign signals (config reading env vars,
 * frameworks making fetch calls) while rejecting regressions.
 * 
 * Run: cd sentinel-cloud && tsx scripts/validation/false_positive_test.ts
 */

import { PRScannerService } from '@/core/engine/pr_scanner_service'
import * as fs from 'fs'
import * as path from 'path'

interface BenignFixture {
  name: string
  file: string
  content: string
}

const FIXTURES_DIR = path.resolve(__dirname, 'fixtures', 'benign')

function loadFixtures(): BenignFixture[] {
  const files = fs.readdirSync(FIXTURES_DIR).filter(f => f.endsWith('.js') || f.endsWith('.tsx') || f.endsWith('.ts'))
  return files.map(f => {
    const content = fs.readFileSync(path.join(FIXTURES_DIR, f), 'utf-8').trim()
    return { name: f.replace(/\.(js|tsx|ts)$/, ''), file: f, content }
  })
}

function makePatch(content: string): string {
  const lines = content.split('\n')
  const patchLines = [`@@ -0,0 +${lines.length} @@`]
  for (const l of lines) patchLines.push(`+${l}`)
  return patchLines.join('\n')
}

async function main() {
  console.log('=== False Positive Corpus Test ===\n')

  const fixtures = loadFixtures()
  let failed = 0

  for (const f of fixtures) {
    const patch = makePatch(f.content)
    const findings = PRScannerService.analyzeFilePatch(f.file, patch)

    const critical = findings.filter(x => x.severity === 'CRITICAL').length
    const high = findings.filter(x => x.severity === 'HIGH').length
    const medium = findings.filter(x => x.severity === 'MEDIUM').length
    const low = findings.filter(x => x.severity === 'LOW').length

    // Benign fixtures allow LOW findings (env config, module imports).
    // MEDIUM allowed at low count (legitimate fetch/require calls).
    // HIGH and CRITICAL must be zero — these are never benign.
    const criticalFail = critical > 0
    const highFail = high > 0
    const mediumFail = medium > 2
    const totalFail = findings.length > 20

    const fixtureOk = !criticalFail && !highFail && !mediumFail && !totalFail

    if (!fixtureOk) failed++

    const status = fixtureOk ? 'PASS' : 'FAIL'
    console.log(`  [${status}] ${f.name} (${f.file}): ${findings.length} findings (C:${critical} H:${high} M:${medium} L:${low})`)

    if (criticalFail || highFail) {
      for (const x of findings) {
        if (x.severity === 'CRITICAL' || x.severity === 'HIGH') {
          console.log(`           ${x.severity} ${x.type}:${x.line_number} — ${x.description.substring(0, 80)}`)
        }
      }
    } else if (!fixtureOk) {
      for (const x of findings) {
        console.log(`           ${x.severity} ${x.type}:${x.line_number} — ${x.description.substring(0, 80)}`)
      }
    }
  }

  const passed = fixtures.length - failed
  const allOk = failed === 0

  console.log('\n=== SUMMARY ===')
  console.log(`  Fixtures: ${passed}/${fixtures.length} passed`)
  const status = allOk ? 'PASSED — No false positive regressions' : 'FAILED — False positive regression detected'
  console.log(`  STATUS: ${status}`)
  
  if (!allOk) process.exit(1)
}

main().catch(console.error)
