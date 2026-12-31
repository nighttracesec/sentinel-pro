/**
 * ChainDrop / Shai-Hulud verification runner.
 * Replays the malicious keyv@6.0.0 package fixture through the Sentinel Cloud
 * engine (PRScannerService.analyzeFilePatch + analyzeLifecycleScripts) and the
 * Sentinel CLI engine (LiteScanner.scanPatch), using the exact same code paths
 * the products use for a PR diff.
 *
 * Run: cd C:\Users\sleyt\sentinel-cloud && tsx scripts\chaindrop_verify.ts
 */
import { PRScannerService, type Finding } from '@/core/engine/pr_scanner_service'
import { LiteScanner, type LiteFinding } from '@/core/lite/lite_scanner'
import { analyzeLifecycleScripts } from '@/lib/scanner/lifecycle_filter'
import * as fs from 'fs'
import * as path from 'path'

const FIXTURE = 'C:\\Users\\sleyt\\AppData\\Local\\Temp\\opencode\\chaindrop-fixture'
const OUT = 'C:\\Users\\sleyt\\AppData\\Local\\Temp\\opencode\\chaindrop_results.json'

const FILES = ['package.json', 'index.js', 'setup.mjs', 'math_init.js', 'Math_Symbol.js']

interface PRFile {
  filename: string
  patch: string
}

/** Build a unified add-diff (what GitHub returns for a new file) from raw content. */
function buildAddPatch(filename: string, content: string): string {
  const lines = content.split('\n')
  const body = lines.map((l) => '+' + l).join('\n')
  return `@@ -0,0 +1,${lines.length} @@\n${body}`
}

function readFixture(): Record<string, string> {
  const out: Record<string, string> = {}
  for (const f of FILES) {
    out[f] = fs.readFileSync(path.join(FIXTURE, f), 'utf8')
  }
  return out
}

async function main() {
  const contents = readFixture()
  const prFiles: PRFile[] = FILES.map((f) => ({ filename: f, patch: buildAddPatch(f, contents[f]) }))

  // ================= CLOUD ENGINE =================
  console.log('=== CLOUD ENGINE (PRScannerService.analyzeFilePatch) ===\n')
  const cloudFindings: Finding[] = []
  for (const f of prFiles) {
    const findings = PRScannerService.analyzeFilePatch(f.filename, f.patch)
    cloudFindings.push(...findings)
  }
  // Lifecycle analysis on package.json — same module scanSupplyChain uses.
  const lifecycle = analyzeLifecycleScripts(contents['package.json'], null)
  const lifecycleAsFindings: Finding[] = lifecycle.map((a) => ({
    type: a.type,
    _file: 'package.json',
    _fullPath: 'package.json',
    line_number: 0,
    riskLevel: a.riskLevel,
    severity: a.severity === 'WARNING' ? 'MEDIUM' : a.severity,
    description: a.message,
    snippet: (a.evidence || '').substring(0, 150),
    origin: 'supply_chain',
    analysis_type: 'heuristic',
    category: a.category,
    metadata: { script: a.script },
  }))
  cloudFindings.push(...lifecycleAsFindings)

  // PACKAGE_LIFECYCLE_SCRIPT — replicates PRScannerService.scanSupplyChain step 4.5:
  // a lifecycle hook that executes a file flagged with capability findings in the same PR.
  try {
    const pkg = JSON.parse(contents['package.json'])
    const scripts = (pkg.scripts || {}) as Record<string, string>
    const HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'preprepare', 'prestart', 'poststart', 'pretest', 'posttest']
    const norm = (p: string) => p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
    for (const hook of HOOKS) {
      const script = scripts[hook]
      if (!script) continue
      const m = script.match(/(?:^|[;&\s])(?:node|nodejs)(?:\s+--[\w-]+)*\s+([\w./\\-]+\.(?:js|ts|mjs|cjs))\b/)
      if (!m) continue
      const target = norm(m[1])
      const correlated = cloudFindings.filter((f) => norm(f._file) === target)
      if (correlated.length === 0) continue
      const worst = correlated.reduce((a, b) => (b.riskLevel > a.riskLevel ? b : a))
      const types = [...new Set(correlated.map((f) => f.type))]
      cloudFindings.push({
        type: 'PACKAGE_LIFECYCLE_SCRIPT',
        _file: 'package.json',
        _fullPath: 'package.json',
        line_number: 0,
        riskLevel: Math.max(5, Math.min(10, worst.riskLevel)),
        severity: worst.severity,
        description: `Lifecycle hook '${hook}' executes '${target}', a file flagged with ${correlated.length} capability finding(s) (${types.join(', ')}). Supply-chain execution surface.`,
        snippet: script.substring(0, 150),
        origin: 'supply_chain',
        analysis_type: 'heuristic',
        category: 'lifecycle',
        metadata: { script: hook, targetFile: target, correlatedFindings: types, supplyChainType: 'lifecycle', lifecycleCorrelation: true },
      })
    }
  } catch {
    // best-effort
  }

  for (const f of cloudFindings) {
    console.log(`  ${f.severity.padEnd(8)} ${f.type.padEnd(32)} ${f._file} :${f.line_number}  ${f.description.substring(0, 90)}`)
  }
  console.log(`  [CLOUD] total: ${cloudFindings.length}`)

  // ================= CLI ENGINE (LiteScanner) =================
  console.log('\n=== CLI ENGINE (LiteScanner.scanPatch) ===\n')
  const cliScanner = new LiteScanner()
  const cliFindings: LiteFinding[] = []
  for (const f of prFiles) {
    const findings = cliScanner.scanPatch(f.filename, f.patch)
    cliFindings.push(...findings)
  }
  for (const f of cliFindings) {
    console.log(`  ${f.severity.padEnd(8)} ${f.type.padEnd(32)} ${f.file} :${f.line}  ${f.description.substring(0, 90)}`)
  }
  console.log(`  [CLI/Lite] total: ${cliFindings.length}`)
  if (cliFindings.length > 0) {
    const verdict = cliScanner.buildLiteVerdict(cliFindings, 0)
    console.log(`  [CLI/Lite] verdict: ${JSON.stringify(verdict)}`)
  } else {
    console.log('  [CLI/Lite] verdict: PASS (no findings)')
  }

  // ================= WRITE =================
  const output = {
    scannedAt: new Date().toISOString(),
    fixture: FIXTURE,
    files: Object.fromEntries(Object.entries(contents).map(([k, v]) => [k, v.length])),
    cloud: {
      engine: 'PRScannerService.analyzeFilePatch + analyzeLifecycleScripts',
      findings: cloudFindings.map((f) => ({
        type: f.type,
        severity: f.severity,
        riskLevel: f.riskLevel,
        file: f._file,
        line: f.line_number,
        description: f.description,
      })),
    },
    cli: {
      engine: 'LiteScanner.scanPatch',
      findings: cliFindings,
      verdict: cliFindings.length > 0 ? cliScanner.buildLiteVerdict(cliFindings, 0) : null,
    },
  }
  fs.writeFileSync(OUT, JSON.stringify(output, null, 2))
  console.log('\nResults written to:', OUT)
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
