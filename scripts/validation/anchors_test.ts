/**
 * Dual-Anchor Fixtures Test (Anchor #3).
 *
 * Every NEW detector added to the engine must ship with TWO fixtures:
 *   1. A MALICIOUS fixture that MUST produce the detector's finding type(s).
 *   2. A BENIGN fixture that MUST NOT produce them.
 *
 * This prevents both silent regressions (detector stops firing) and
 * false-positive creep (detector fires on legitimate code).
 *
 * Run: npm run validate-engine  (engine step, blocking)
 *   or: npx tsx scripts/validation/anchors_test.ts
 */

import * as fs from 'fs'
import * as path from 'path'
import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'

interface Anchor {
  name: string
  detector: string
  malicious: { filename: string; content: string }
  benign: { filename: string; content: string }
  mustFire: (f: Finding) => boolean
  mustStaySilent: (f: Finding) => boolean
}

const FIXTURE_DIR = path.resolve(__dirname, 'fixtures', 'anchor')
const load = (rel: string) => fs.readFileSync(path.join(FIXTURE_DIR, rel), 'utf-8')

// Supply-chain detectors run through scanSupplyChain (raw file content, no diff prefix).
const scanSupplyChain = async (filename: string, content: string): Promise<Finding[]> => {
  const findings = await PRScannerService.scanSupplyChain('sentinel/anchors', 1, [
    { filename, patch: content, status: 'modified' },
  ])
  return findings
}

// Capability-graph detector runs through analyzeFilePatch (diff-prefixed lines).
const scanPatch = (filename: string, content: string): Finding[] =>
  PRScannerService.analyzeFilePatch(filename, content)

const ANCHORS: Anchor[] = [
  {
    name: 'Docker unpinned/latest (section 6)',
    detector: 'DOCKER_UNPINNED_LATEST',
    malicious: { filename: 'Dockerfile', content: load('malicious/Dockerfile') },
    benign: { filename: 'Dockerfile', content: load('benign/Dockerfile') },
    mustFire: f => f.type.startsWith('DOCKER_'),
    mustStaySilent: f => f.type.startsWith('DOCKER_'),
  },
  {
    name: 'Docker malicious intent (section 6)',
    detector: 'DOCKER_MALICIOUS_NAME_INTENT',
    malicious: { filename: 'Dockerfile-mimicry', content: load('malicious/Dockerfile-mimicry') },
    benign: { filename: 'Dockerfile', content: load('benign/Dockerfile') },
    mustFire: f => f.type === 'DOCKER_MALICIOUS_NAME_INTENT',
    mustStaySilent: f => f.type === 'DOCKER_MALICIOUS_NAME_INTENT',
  },
  {
    name: 'Pip typosquatting (section 7)',
    detector: 'TYPOSQUATTING_*',
    malicious: { filename: 'requirements.txt', content: load('malicious/requirements.txt') },
    benign: { filename: 'requirements.txt', content: load('benign/requirements.txt') },
    mustFire: f => f.type.startsWith('TYPOSQUATTING'),
    mustStaySilent: f => f.type.startsWith('TYPOSQUATTING'),
  },
  {
    name: 'NPM typosquatting (section 5 + shield)',
    detector: 'TYPOSQUATTING_*',
    malicious: { filename: 'package.json', content: load('malicious/package.json') },
    benign: { filename: 'package.json', content: load('benign/package.json') },
    mustFire: f => f.type.startsWith('TYPOSQUATTING'),
    mustStaySilent: f => f.type.startsWith('TYPOSQUATTING'),
  },
  {
    name: 'Capability chain SECRET→NETWORK (phase 1.7)',
    detector: 'CAPABILITY_CHAIN',
    malicious: { filename: 'src/leak.js', content: load('malicious/capability_chain.js') },
    benign: { filename: 'src/client.js', content: load('benign/capability_chain.js') },
    mustFire: f => f.type === 'CAPABILITY_CHAIN',
    mustStaySilent: f => f.type === 'CAPABILITY_CHAIN',
  },
]

async function main() {
  console.log('=== Dual-Anchor Fixtures ===\n')
  let passed = 0
  const failures: string[] = []

  for (const anchor of ANCHORS) {
    const fname = anchor.malicious.filename.split('/').pop() || ''
    // Supply-chain detectors run through scanSupplyChain; capability graph runs
    // through analyzeFilePatch. Match on prefix so 'Dockerfile-mimicry' is caught.
    const isSupplyChain = ['package.json', 'requirements.txt', 'Dockerfile'].some(p => fname === p || fname.startsWith(p))
    const maliciousFindings = isSupplyChain
      ? await scanSupplyChain(anchor.malicious.filename, anchor.malicious.content)
      : scanPatch(anchor.malicious.filename, anchor.malicious.content)
    const benignFindings = isSupplyChain
      ? await scanSupplyChain(anchor.benign.filename, anchor.benign.content)
      : scanPatch(anchor.benign.filename, anchor.benign.content)

    const fired = maliciousFindings.filter(anchor.mustFire)
    const silentLeak = benignFindings.filter(anchor.mustStaySilent)

    if (fired.length === 0) {
      failures.push(`  ✗ ${anchor.name}: MALICIOUS fixture did NOT fire '${anchor.detector}'. Types seen: ${[...new Set(maliciousFindings.map(f => f.type))].join(', ') || 'none'}`)
    } else if (silentLeak.length > 0) {
      failures.push(`  ✗ ${anchor.name}: BENIGN fixture leaked ${silentLeak.length}x '${anchor.detector}' — false positive.`)
    } else {
      passed++
      console.log(`  ✓ ${anchor.name} — fired ${fired.length}x, benign silent`)
    }
  }

  console.log(`\n=== SUMMARY ===`)
  if (failures.length === 0) {
    console.log(`  Anchors: ${passed}/${ANCHORS.length} passed.`)
    console.log('  No silent regressions. No false positives.')
    return
  }
  console.log(failures.join('\n'))
  console.log(`\n  Anchors: ${passed}/${ANCHORS.length} passed. Fix the failing anchors before continuing.`)
  process.exit(1)
}

main().catch(e => { console.error(e); process.exit(1) })
