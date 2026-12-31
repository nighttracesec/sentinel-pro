/**
 * ChainDrop consumer-scenario runner.
 * A developer adds keyv@^6.0.0 to their app (the realistic ChainDrop entry
 * point). The PR diff only contains the dependency declaration + lockfile
 * entry — the malicious hook lives inside the installed package, invisible to
 * the diff. Verifies what each engine sees.
 *
 * Run: cd C:\Users\sleyt\sentinel-cloud && tsx scripts\chaindrop_consumer.ts
 */
import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import { LiteScanner, type LiteFinding } from '@/core/lite/lite_scanner'
import { analyzeLifecycleScripts, analyzeTransitiveDeps } from '@/lib/scanner/lifecycle_filter'
import * as fs from 'fs'
import * as path from 'path'

const APP = 'C:\\Users\\sleyt\\AppData\\Local\\Temp\\opencode\\consumer-app'

function buildAddPatch(content: string): string {
  const lines = content.split('\n')
  return `@@ -0,0 +1,${lines.length} @@\n` + lines.map((l) => '+' + l).join('\n')
}

async function main() {
  const packageJson = fs.readFileSync(path.join(APP, 'package.json'), 'utf8')
  const lockfile = fs.readFileSync(path.join(APP, 'package-lock.json'), 'utf8')

  // === CLOUD ENGINE ===
  console.log('=== CLOUD on consumer PR (package.json + package-lock.json) ===')
  const cloud: Finding[] = []
  for (const [file, content] of [['package.json', packageJson], ['package-lock.json', lockfile]] as const) {
    cloud.push(...PRScannerService.analyzeFilePatch(file, buildAddPatch(content)))
  }
  cloud.push(...analyzeLifecycleScripts(packageJson, null).map((a) => ({
    type: a.type, _file: 'package.json', _fullPath: 'package.json', line_number: 0,
    riskLevel: a.riskLevel, severity: a.severity === 'WARNING' ? 'MEDIUM' : a.severity,
    description: a.message, snippet: (a.evidence || '').substring(0, 150),
    origin: 'supply_chain', analysis_type: 'heuristic', category: a.category,
  })))
  cloud.push(...analyzeTransitiveDeps(lockfile, null).map((a) => ({
    type: a.type, _file: 'package-lock.json', _fullPath: 'package-lock.json', line_number: 0,
    riskLevel: a.riskLevel, severity: a.severity === 'WARNING' ? 'MEDIUM' : a.severity,
    description: a.message, snippet: (a.evidence || '').substring(0, 150),
    origin: 'supply_chain', analysis_type: 'heuristic', category: a.category,
  })))
  if (cloud.length === 0) console.log('  NO FINDINGS')
  for (const f of cloud) console.log(`  ${f.severity.padEnd(8)} ${f.type.padEnd(32)} ${f._file} :${f.line_number}  ${f.description.substring(0, 90)}`)

  // === CLI (LiteScanner) ===
  console.log('\n=== CLI/Lite on consumer PR ===')
  const cliScanner = new LiteScanner()
  const cli: LiteFinding[] = []
  for (const [file, content] of [['package.json', packageJson], ['package-lock.json', lockfile]] as const) {
    cli.push(...cliScanner.scanPatch(file, buildAddPatch(content)))
  }
  if (cli.length === 0) console.log('  NO FINDINGS')
  for (const f of cli) console.log(`  ${f.severity.padEnd(8)} ${f.type.padEnd(32)} ${f.file} :${f.line}  ${f.description.substring(0, 90)}`)

  fs.writeFileSync(
    'C:\\Users\\sleyt\\AppData\\Local\\Temp\\opencode\\chaindrop_consumer_engine.json',
    JSON.stringify({ cloud: cloud.length, cli: cli.length }, null, 2),
  )
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
