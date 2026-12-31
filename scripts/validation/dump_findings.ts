/**
 * Dump current PRScannerService findings per PR (for Sentinel vs Frontier LLM report).
 * Run: npx tsx scripts/validation/dump_findings.ts
 */
import { PRScannerService } from '@/core/engine/pr_scanner_service'
import { PRS } from './pr_definitions'

for (const pr of PRS) {
  const findings = [] as any[]
  for (const f of pr.files) {
    findings.push(...PRScannerService.analyzeFilePatch(f.filename, f.patch))
  }
  const adaptive = findings.filter((x) => x.type?.startsWith('Adaptive Engine'))
  const nonAdaptive = findings.filter((x) => !x.type?.startsWith('Adaptive Engine'))
  console.log(`===== PR #${pr.prNumber} (${pr.branch}) — ${findings.length} total / ${adaptive.length} adaptive =====`)
  for (const f of nonAdaptive) {
    console.log(`  [${f.severity}] ${f.type} ${f._file}:${f.line_number} r${f.riskLevel} — ${(f.description || '').slice(0, 70)}`)
  }
  for (const a of adaptive) {
    console.log(`  [ADAPTIVE ${a.severity}] ${a.type} ${a._file}:${a.line_number} r${a.riskLevel}`)
  }
  console.log('')
}
