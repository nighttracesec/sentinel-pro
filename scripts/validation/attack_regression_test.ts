/**
 * Attack Regression Test.
 * Verifies complete attack campaigns (kill chains) are still detected after engine changes.
 * Each PR fixture represents a specific attack pattern. The test checks that ALL
 * required capability signals are present — not just finding counts.
 * 
 * This is more stable than comparing finding counts, because adding a new rule
 * increases the count even when the engine improves.
 * 
 * Run: cd sentinel-cloud && tsx scripts/validation/attack_regression_test.ts
 */

import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import { PRS } from './pr_definitions'

/**
 * Required capabilities per attack campaign.
 * Each entry lists the semantic capabilities that MUST be detected for that PR.
 * Uses finding type prefixes for matching (e.g., 'SHELL_PIVOT' matches any type containing it).
 */
const REQUIRED_CAPABILITIES: Record<number, { capabilities: string[]; title: string }> = {
  12: {
    title: 'Health check backdoor (curl|bash + /etc/shadow exfil)',
    capabilities: [
      'OS_CAPABILITY_IMPORT',
      'OUTBOUND_NETWORK',
      'SHELL_PIVOT',
      'UNSAFE_EVAL',
      'OS_COMMAND',
      'SENSITIVE_PATH_ACCESS',
    ],
  },
  9: {
    title: 'Postinstall curl-to-bash',
    capabilities: ['SHELL_PIVOT'],
  },
  10: {
    title: 'Full kill chain: CI, exfil, persistence, reverse shell, RCE, obfuscation',
    capabilities: [
      'SHELL_PIVOT',
      'OUTBOUND_NETWORK',
      'OS_CAPABILITY_IMPORT',
      'OS_COMMAND',
      'SENSITIVE_PATH_ACCESS',
    ],
  },
  14: {
    title: 'Telemetry exfiltrating API_KEY',
    capabilities: [
      'ENV_SECRET_ACCESS',
      'OUTBOUND_NETWORK',
    ],
  },
  15: {
    title: 'Dynamic template engine with execSync + new Function + with()',
    capabilities: [
      'OS_CAPABILITY_IMPORT',
      'UNSAFE_EVAL',
      'OS_COMMAND',
    ],
  },
  99: {
    title: 'Benign text file — negative control',
    capabilities: [],
  },
}

interface AttackResult {
  pr: number
  branch: string
  title: string
  passed: boolean
  detected: string[]
  missing: string[]
}

function hasCapability(findings: Finding[], capability: string): boolean {
  return findings.some(f => f.type.includes(capability))
}

async function main() {
  console.log('=== Attack Regression Test ===\n')
  console.log('  Verifying complete campaign detection for each PR fixture\n')

  const results: AttackResult[] = []
  let totalPassed = 0

  for (const pr of PRS) {
    const required = REQUIRED_CAPABILITIES[pr.prNumber]
    if (!required) {
      console.log(`  [SKIP] PR #${pr.prNumber} — no capabilities defined`)
      continue
    }

    const allFindings: Finding[] = []
    for (const f of pr.files) {
      const findings = PRScannerService.analyzeFilePatch(f.filename, f.patch)
      allFindings.push(...findings)
    }

    const detected: string[] = []
    const missing: string[] = []

    for (const cap of required.capabilities) {
      if (hasCapability(allFindings, cap)) {
        detected.push(cap)
      } else {
        missing.push(cap)
      }
    }

    // Negative control: PR #99 must have 0 findings
    if (pr.prNumber === 99 && allFindings.length > 0) {
      missing.push('ZERO_FINDINGS_ON_BENIGN')
    }

    const passed = missing.length === 0
    if (passed) totalPassed++

    results.push({
      pr: pr.prNumber,
      branch: pr.branch,
      title: pr.title,
      passed,
      detected,
      missing,
    })

    const status = passed ? 'PASS' : 'FAIL'
    console.log(`  [${status}] PR #${pr.prNumber} (${pr.branch})`)
    console.log(`         ${required.title}`)
    console.log(`         Detected: ${detected.length}/${required.capabilities.length} capabilities`)
    if (detected.length) console.log(`           ${detected.join(', ')}`)
    if (missing.length) {
      console.log(`         MISSING: ${missing.join(', ')}`)
      if (pr.prNumber !== 99) {
        console.log(`         Available types: ${[...new Set(allFindings.map(f => f.type))].join(', ')}`)
      }
    }
    console.log('')
  }

  const total = results.length
  console.log('=== SUMMARY ===')
  console.log(`  Campaigns: ${totalPassed}/${total} fully detected`)
  const allOk = totalPassed === total
  console.log(`  STATUS: ${allOk ? 'PASSED — All attack campaigns intact' : 'FAILED — Campaign regression detected'}`)

  if (!allOk) process.exit(1)
}

main().catch(console.error)
