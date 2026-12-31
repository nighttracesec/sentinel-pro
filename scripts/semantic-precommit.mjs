#!/usr/bin/env node
/**
 * Semantic pre-commit gate for Sentinel Cloud.
 *
 * Reads `sentinel scan --staged --json` from stdin, drops false positives that
 * the lexical scanner cannot see (test fixtures, attack text inside string
 * literals / comments, detector-rule definitions, benign env reads), and exits
 * non-zero only when a real threat at/above SENTINEL_HOOK_MIN_SEVERITY survives.
 *
 * Usage (from repo root, in a pre-commit hook):
 *   sentinel scan --staged --json 2>/dev/null | node scripts/semantic-precommit.mjs
 *
 * Env:
 *   SENTINEL_HOOK_MIN_SEVERITY   CRITICAL (default) | HIGH | MEDIUM | LOW
 *
 * The lexical scanner's findings are NOT modified — this only decides whether
 * the commit gate blocks. Run `sentinel scan --staged` for the full unfiltered
 * picture.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { classifyFinding, loadFileLines } from './semantic-filter.mjs'

const MIN_SEVERITY = (process.env.SENTINEL_HOOK_MIN_SEVERITY || 'CRITICAL').toUpperCase()
const SEVERITY_ORDER = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 }
const minLevel = SEVERITY_ORDER[MIN_SEVERITY] ?? 3

const raw = readFileSync(0, 'utf8')

/** Extract the JSON object from stdin, tolerating LiveIndicator ANSI noise. */
function extractJson(text) {
  const start = text.indexOf('{')
  const end = text.lastIndexOf('}')
  if (start < 0 || end <= start) return null
  try { return JSON.parse(text.slice(start, end + 1)) } catch { return null }
}

function fallbackRun() {
  // No usable JSON (e.g. old CLI without --json): fall back to the raw
  // `sentinel scan --staged` semantics so the hook never silently weakens.
  const res = spawnSync('sentinel', ['scan', '--staged'], { stdio: 'inherit', shell: false })
  process.exit(res.status ?? 1)
}

const data = extractJson(raw)
if (!data || !Array.isArray(data.findings)) {
  console.error('[Sentinel] ⚠ No JSON findings from sentinel scan --staged --json; falling back to raw scan.')
  fallbackRun()
}

const findings = data.findings
const fileCache = new Map()
const remaining = []

for (const f of findings) {
  let srcLines = null
  if (f.file && f.line) {
    if (!fileCache.has(f.file)) fileCache.set(f.file, loadFileLines(f.file))
    srcLines = fileCache.get(f.file)
  }
  const verdict = classifyFinding(f, srcLines)
  if (!verdict.keep) continue
  const level = SEVERITY_ORDER[f.severity] ?? 0
  if (level < minLevel) continue
  remaining.push(f)
}

const dropped = findings.length - remaining.length
if (remaining.length === 0) {
  console.log(`[Sentinel] ✅ ${dropped} finding(s) filtered as false positives (semantic context); nothing to block.`)
  process.exit(0)
}

console.log(`[Sentinel] ❌ ${remaining.length} real threat(s) found (${dropped} filtered as false positives):`)
for (const f of remaining) {
  const loc = f.file && f.line ? `${f.file}:${f.line}` : f.file
  console.log(`  ■ [${f.severity}] ${f.type} in ${loc}`)
  if (f.snippet) console.log(`    Evidence: ${f.snippet}`)
}
console.log('[Sentinel] Run `sentinel scan --staged` for the full unfiltered report.')
process.exit(1)
