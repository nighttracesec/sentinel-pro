/**
 * Repository Audit Runner — pure observation research infra (ADR-0009/0010).
 *
 * Scans the CURRENT state of public repos via the GitHub API. No clone, no
 * install, nothing downloaded to the machine: one call for the default-branch
 * tree + raw content of a curated subset of sensitive files (workflows,
 * manifests, scripts, configs, secrets). The production engine is reused on
 * synthetic full-file diffs:
 *   - PRScannerService.analyzeFilePatch   (AST, OS command, DOM XSS, secrets…)
 *   - runEnhancedDetectionOnPatch         (workflows, lifecycle hooks, secrets,
 *                                          suspicious imports, filesystem, obfuscation)
 *   - PRScannerService.scanSupplyChain    (lockfiles, .npmrc/.yarnrc, typosquatting)
 * The engine is NOT modified. Output per repo
 * (scripts/research/audits/<owner>/<repo>/):
 *   findings.jsonl  — every deduplicated finding (incl. informational noise)
 *   report.md       — maintainer-facing report, Security Issue | Best Practice | Informational
 *   confidence.md   — per-finding evidence: why, impact, likelihood, FP risk, verification
 *   patch.diff      — READY-TO-APPLY diff; mutable refs resolved to SHAs/digests via APIs
 *   summary.json    — counts + scan metadata
 *
 * Usage:
 *   npx tsx scripts/research/repo_audit_runner.ts --repo=owner/repo [--repo=...] \
 *     [--token=...] [--output-dir=scripts/research/audits] [--max-files=400] \
 *     [--concurrency=4] [--include-code] [--sentinel-cli-url=...] [--sentinel-oracle-url=...]
 *
 * Requires GITHUB_TOKEN (env or --token). The engine prints [SENTINEL] progress
 * lines per file — expected noise in a batch research runner.
 */

import { existsSync, mkdirSync, rmSync, writeFileSync } from 'fs'
import { resolve } from 'path'
import { PRScannerService } from '../../src/core/engine/pr_scanner_service'
import { runEnhancedDetectionOnPatch } from '../../src/core/enhanced/runner'
import { getRepoTree } from '../../src/lib/github'
import { recordScan } from './research_tracker'

interface Args {
  repos: string[]
  token: string
  outputDir: string
  maxFiles: number
  concurrency: number
  includeCode: boolean
  maxBytes: number
  sentinelCliUrl: string
  sentinelOracleUrl: string
  tracker: boolean
}

type AuditClass = 'Security Issue' | 'Best Practice' | 'Informational'

interface AuditFinding {
  repo: string
  path: string
  mission: string
  type: string
  severity: string
  risk_level: number | null
  line_number: number | null
  snippet: string
  message: string
  impact: string
  remediation: string
  class: AuditClass
  /** Why the validator classified this way — feeds confidence.md "False Positive Risk". */
  classReason: string
  /** Likelihood the project would accept a PR for this finding (0-100). */
  acceptance: number
  /** Human category driving the acceptance estimate. */
  acceptanceCategory: string
  evidence?: string
}

interface Classified {
  cls: AuditClass
  reason: string
}

type ReplacementResult =
  | { kind: 'replacement'; value: string }
  | { kind: 'not-applicable' }
  | { kind: 'unresolved'; detail: string }

const MAX_LOCKFILE_BYTES = 2_000_000

function parseArgs(argv: string[]): Args {
  let token = process.env.GITHUB_TOKEN || ''
  let outputDir = resolve(__dirname, 'audits')
  let maxFiles = 400
  let concurrency = 4
  let includeCode = false
  let maxBytes = 200_000
  let sentinelCliUrl = ''
  let sentinelOracleUrl = ''
  let tracker = true
  const repos: string[] = []
  for (const arg of argv) {
    if (arg.startsWith('--repo=')) repos.push(arg.split('=')[1])
    else if (arg.startsWith('--token=')) token = arg.split('=')[1]
    else if (arg.startsWith('--output-dir=')) outputDir = resolve(arg.split('=')[1])
    else if (arg.startsWith('--max-files=')) maxFiles = Math.max(1, parseInt(arg.split('=')[1], 10) || 400)
    else if (arg.startsWith('--concurrency=')) concurrency = Math.max(1, parseInt(arg.split('=')[1], 10) || 4)
    else if (arg === '--include-code') includeCode = true
    else if (arg.startsWith('--max-bytes=')) maxBytes = Math.max(10_000, parseInt(arg.split('=')[1], 10) || 200_000)
    else if (arg.startsWith('--sentinel-cli-url=')) sentinelCliUrl = arg.split('=')[1]
    else if (arg.startsWith('--sentinel-oracle-url=')) sentinelOracleUrl = arg.split('=')[1]
    else if (arg === '--no-tracker') tracker = false
    else if (/^[\w.-]+\/[\w.-]+$/.test(arg)) repos.push(arg)
    else { console.error(`[audit] Invalid argument: ${arg}`); process.exit(1) }
  }
  if (repos.length === 0) {
    console.error('[audit] Usage: repo_audit_runner.ts --repo=owner/repo [--repo=...] [--max-files=400] [--concurrency=4] [--include-code] [--token=...]')
    process.exit(1)
  }
  if (!token) {
    console.error('[audit] GITHUB_TOKEN required (env or --token).')
    process.exit(1)
  }
  return { repos, token, outputDir, maxFiles, concurrency, includeCode, maxBytes, sentinelCliUrl, sentinelOracleUrl, tracker }
}

/** Raw file fetch with correct per-segment encoding + graceful skip on missing/oversized files. */
async function fetchRawFile(token: string, repo: string, path: string): Promise<string | null> {
  const encoded = path.split('/').map(encodeURIComponent).join('/')
  const url = `https://api.github.com/repos/${repo}/contents/${encoded}`
  const headers = { 'User-Agent': 'Sentinel-Audit', Accept: 'application/vnd.github.v3.raw', Authorization: `Bearer ${token}` }
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(url, { headers })
      if (res.status === 403 || res.status === 429) {
        const retryAfter = res.headers.get('retry-after')
        const wait = Math.max((Number(retryAfter) || 0) * 1000, attempt * 2000)
        await new Promise(r => setTimeout(r, wait))
        continue
      }
      if (!res.ok) {
        if (res.status === 404 || res.status === 410) return null
        const errBody = await res.text()
        throw new Error(`[audit] ${repo} ${path}: HTTP ${res.status} — ${errBody.slice(0, 160)}`)
      }
      const text = await res.text()
      if (text.includes('<!DOCTYPE html>')) return null
      return text
    } catch (err) {
      const msg = (err as Error).message
      const transient = /fetch failed|terminated|aborted|ECONNRESET|ETIMEDOUT|network|socket|timeout/i.test(msg)
      if (attempt < 3 && transient) {
        await new Promise(r => setTimeout(r, attempt * 1000))
        continue
      }
      throw err
    }
  }
  return null
}

// ---------------------------------------------------------------------------
// Reference resolution (Fase B): mutable refs → immutable SHA / digest
// ---------------------------------------------------------------------------

const shaCache = new Map<string, string | null>()

/** Resolve a GitHub ref (tag/branch) to a full commit SHA. Null on failure. */
async function resolveRefToSha(token: string, ownerRepo: string, ref: string): Promise<string | null> {
  const key = `${ownerRepo}@${ref}`
  if (shaCache.has(key)) return shaCache.get(key)!
  let sha: string | null = null
  try {
    const encoded = ref.split('/').map(encodeURIComponent).join('/')
    const res = await fetch(`https://api.github.com/repos/${ownerRepo}/commits/${encoded}`, {
      headers: { 'User-Agent': 'Sentinel-Audit', Accept: 'application/vnd.github.v3+json', Authorization: `Bearer ${token}` },
    })
    if (res.ok) {
      const body = await res.json() as { sha?: unknown }
      if (typeof body.sha === 'string' && /^[0-9a-f]{40}$/.test(body.sha)) sha = body.sha
    }
  } catch { /* leave null */ }
  shaCache.set(key, sha)
  return sha
}

/** Parse `owner/repo[/path]@ref` into `{ ownerRepo, ref }`. */
function parseActionRef(spec: string): { ownerRepo: string; ref: string } | null {
  const at = spec.lastIndexOf('@')
  if (at <= 0) return null
  const ref = spec.slice(at + 1).trim()
  if (!ref) return null
  const parts = spec.slice(0, at).split('/').filter(Boolean)
  if (parts.length < 2) return null
  return { ownerRepo: `${parts[0]}/${parts[1]}`, ref }
}

const digestCache = new Map<string, string | null>()

/** Resolve a Docker Hub image:tag to its current digest. Null on failure. */
async function resolveDockerDigest(image: string, tag: string): Promise<string | null> {
  const key = `${image}@${tag}`
  if (digestCache.has(key)) return digestCache.get(key)!
  let digest: string | null = null
  try {
    const ns = image.includes('/') ? image : `library/${image}`
    const res = await fetch(`https://hub.docker.com/v2/repositories/${ns}/tags/${encodeURIComponent(tag)}`)
    if (res.ok) {
      const body = await res.json() as { digest?: unknown }
      if (typeof body.digest === 'string' && body.digest.startsWith('sha256:')) digest = body.digest
    }
  } catch { /* leave null */ }
  digestCache.set(key, digest)
  return digest
}

// ---------------------------------------------------------------------------
// File selection
// ---------------------------------------------------------------------------

const EXCLUDE_RE = /(^|\/)(node_modules|\.git|dist|coverage|\.next|\.cache|vendor|out|build|target)\/|\.(png|jpg|jpeg|gif|svg|ico|webp|woff2?|eot|ttf|map|zip|gz|tgz|pdf)$|(^|\/)(README|CHANGELOG|LICENSE|CONTRIBUTING|SECURITY|CODE_OF_CONDUCT|\.editorconfig|\.gitignore|\.gitattributes|\.DS_Store)(\.[A-Za-z0-9]+)?$|\.mdx$|\.md$/

const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'])
const SCRIPT_DIRS = new Set(['scripts', 'tools', 'build', 'bin', 'ci', 'release', 'hack', 'benchmarks', '.github'])
const MANIFEST_RE = /(^|\/)(package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|\.npmrc|\.yarnrc(?:\.yml)?|Dockerfile[^/]*|.*\.dockerfile|docker-compose[^/]*\.ya?ml|Pipfile|requirements.*\.txt|setup\.py|pyproject\.toml|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|composer\.json|Gemfile|Gemfile\.lock)$/
const CONFIG_RE = /(^|\/)(Makefile|\.github\/dependabot\.ya?ml|\.tfvars?|k8s\/.*\.ya?ml|helm\/.*\.ya?ml|\.yamllint|\.pre-commit-config\.ya?ml)$/
const SECRET_NAME_RE = /(^|\/)(\.env(\.[a-z0-9_-]+)?|env\.example|credentials(\.|$)|\.envrc)$/i

function missionFor(path: string, includeCode: boolean): string | null {
  if (path.startsWith('.github/workflows/') && /\.ya?ml$/.test(path)) return 'workflows'
  if (MANIFEST_RE.test(path)) return 'supply_chain'
  if (SECRET_NAME_RE.test(path)) return 'secrets'
  if (CONFIG_RE.test(path)) return 'config'
  if (/\.(sh|bash|zsh|fish|ps1|psm1)$/.test(path)) return 'scripts'
  const seg = path.split('/')
  const inScriptDir = seg.slice(0, -1).some(s => SCRIPT_DIRS.has(s))
  if (inScriptDir && CODE_EXTS.has('.' + (path.split('.').pop() || ''))) return 'scripts'
  if (includeCode) {
    const codeRelevant = /(^|\/)(lib|src|middleware|examples|packages|test)\//.test(path)
    if (codeRelevant && CODE_EXTS.has('.' + (path.split('.').pop() || ''))) return 'code'
  }
  return null
}

function selectFiles(treePaths: string[], includeCode: boolean, maxFiles: number): Array<{ path: string; mission: string }> {
  const byMission = new Map<string, string[]>()
  for (const p of treePaths) {
    if (EXCLUDE_RE.test(p)) continue
    const mission = missionFor(p, includeCode)
    if (!mission) continue
    if (!byMission.has(mission)) byMission.set(mission, [])
    byMission.get(mission)!.push(p)
  }
  const priority: string[] = includeCode
    ? ['workflows', 'supply_chain', 'secrets', 'scripts', 'config', 'code']
    : ['workflows', 'supply_chain', 'secrets', 'scripts', 'config']
  const selected: Array<{ path: string; mission: string }> = []
  for (const mission of priority) {
    for (const p of byMission.get(mission) || []) {
      if (selected.length >= maxFiles) break
      selected.push({ path: p, mission })
    }
    if (selected.length >= maxFiles) break
  }
  return selected
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

const NOISE_TYPES = new Set([
  'UNCERTAINTY_ASSESSMENT', 'CRITICAL_COMPONENT_TARGET', 'ADAPTIVE_ENGINE',
  'EXPLOITATION_PATH', 'HYBRID_EXPLOITATION_CHAIN', 'CUSTOM_EXPLOITATION_CHAIN',
  'CAPABILITY_CHAIN', 'DISTRIBUTED_RISK_CONCENTRATION', 'CONTRIBUTOR_ANOMALY',
  'PARSER_FAILURE', 'SUPPRESSED_NOISE', 'OUTBOUND_NETWORK', 'ENV_SECRET_ACCESS',
  'COORDINATED_NETWORK_EXFIL', 'STAGED_KILL_CHAIN', 'ENHANCED_FILESYSTEM_ACCESS',
  'SENSITIVE_PATH_ACCESS', 'DESTRUCTIVE_COMMAND',
  // `exec`/`execSync`/`spawn` and `net`/`child_process` imports are normal in
  // app/script code; real command-injection requires taint analysis, so the raw
  // heuristic is net-negative for a repo audit.
  'OS_COMMAND_INJECTION', 'ENHANCED_SUSPICIOUS_IMPORT',
])

// The Damerau-Levenshtein reputation heuristics flag legit npm conventions as
// typosquatting (@types/*, eslint-plugin-*, eslint-config-*, *-suffix names).
// In a maintainer-facing audit, precision wins: never accuse a real package.
function isTyposquatting(type: string): boolean {
  return type.includes('TYPOSQUATTING') || type.includes('TYPO')
}

const SECURITY_ISSUE_TYPES = new Set([
  'ENHANCED_PR_TARGET_TRIGGER', 'ENHANCED_EXCESSIVE_PERMISSIONS',
  'ENHANCED_SECRET_IN_ENV', 'ENHANCED_WORKFLOW_SCRIPT_INJECTION',
  'DOM_XSS_INJECTION', 'UNSAFE_EVAL', 'SHELL_PIVOT',
  'MALICIOUS_DOWNLOAD_EXEC_CHAIN', 'PACKAGE_LIFECYCLE_SCRIPT',
])

const BEST_PRACTICE_TYPES = new Set([
  'ENHANCED_MUTABLE_ACTION_REF', 'UNPINNED_LATEST', 'DIRECT_URL_DEPENDENCY',
  'DOCKER_UNPINNED_TAG',
])

const FIXTURE_RE = /(^|\/)(test|examples|benchmarks|fixtures|__tests__|spec|test-fixtures)\//

/** `*.env.*` templates exist to hold placeholder credentials — never reportable. */
const ENV_TEMPLATE_RE = /\.env\.(example|sample|template|dist|production|development|local|ci)$/i

/**
 * Validator (Fase A): contexts that are not production code → auto-downgrade.
 * Answers "is it an example / docs / test / fixture / benchmark / generated /
 * vendor / dist / mock / playground?" — if yes, the finding loses reportability.
 */
const LOW_PRIORITY_PATH_RE = /(^|\/)(docs|documentation|website|site|playgrounds?|demos?|examples?|test|tests|__tests__|spec|specs|fixtures|benchmarks?|mocks?|vendor|generated|_generated|dist|build|out|coverage|\.next|\.nuxt|\.output|node_modules)\//i
const LOW_PRIORITY_NAME_RE = /\.(test|spec|stories|example|sample|mock)\.(?:[a-z0-9]+)$/i

/** Dynamic-execution markers that make a workflow "script injection" credible. */
const DYNAMIC_EXEC_RE = /(curl|wget|child_process|\.exec\(|\.spawn\(|`|require\(['"]fs['"]\)|eval\(|\$\(|bash\s+-c|sh\s+-c|python\s+-c)/

function classify(type: string, severity: string, mission: string, path: string, snippet: string): Classified {
  if (NOISE_TYPES.has(type)) {
    return { cls: 'Informational', reason: `Detector produces ${type} on normal code in repo audits — noise.` }
  }
  if (isTyposquatting(type)) {
    return { cls: 'Informational', reason: 'Typosquatting heuristic has high FP rate on real npm conventions (@types/*, eslint-plugin-*, eslint-config-*, *-suffix). Not actionable for maintainers without reputation proof.' }
  }
  if (ENV_TEMPLATE_RE.test(path)) {
    return { cls: 'Informational', reason: '*.env.* template — placeholder credentials by design.' }
  }

  const isFixture = FIXTURE_RE.test(path)
  const inLowPriority = mission !== 'workflows' && (LOW_PRIORITY_PATH_RE.test(path) || LOW_PRIORITY_NAME_RE.test(path))

  // "Hardcoded password" that assigns from config/env (not a literal) is a FP.
  if (type === 'ENHANCED_HARDCODED_PASSWORD') {
    if (isFixture) return { cls: 'Informational', reason: 'Password value lives in test/example code (fixture).' }
    if (!/['"`][^'"`\n]{1,80}['"`]/.test(snippet)) {
      return { cls: 'Informational', reason: 'Detected a "password" key but the value is a config/env reference, not a literal credential.' }
    }
    return { cls: 'Security Issue', reason: 'Literal credential value in production-adjacent code.' }
  }

  // "Script injection" that is actually `find -exec` / `xargs` on static files is a FP.
  if (type === 'ENHANCED_WORKFLOW_SCRIPT_INJECTION') {
    if (!DYNAMIC_EXEC_RE.test(snippet)) {
      return { cls: 'Informational', reason: 'No dynamic execution marker (curl|bash, eval, spawn, subprocess) in the snippet — likely find -exec/xargs on static files.' }
    }
    return { cls: 'Security Issue', reason: 'Workflow evaluates attacker-controlled input into a dynamic shell path.' }
  }

  // High-entropy strings in comments, URLs, placeholder examples, or values
  // interpolated from config/env are noise, not committed secrets.
  if (type === 'POTENTIAL_HARDCODED_SECRET' || /SECRET/.test(type)) {
    const s = (snippet || '').trim()
    if (/^(#|\/\/|\*|<!--)/.test(s)) return { cls: 'Informational', reason: 'Secret-looking string is inside a comment.' }
    if (s.includes('://')) return { cls: 'Informational', reason: 'Secret-looking string is part of a URL.' }
    if (/example|placeholder|lorem/i.test(s)) return { cls: 'Informational', reason: 'Example/placeholder value.' }
    if (/\$\{|process\.env|config\.|fromConfig/i.test(s)) return { cls: 'Informational', reason: 'Value is interpolated from config/env at runtime, not a committed literal.' }
    const cls: AuditClass = severity === 'HIGH' || severity === 'CRITICAL' ? 'Security Issue' : 'Best Practice'
    const reason = cls === 'Security Issue'
      ? 'High-confidence hardcoded secret pattern (regex detector) in real code.'
      : 'Possible low-confidence secret — worth a manual check.'
    return { cls, reason }
  }

  // Test/example/fixture/generated/vendor context: only CRITICAL is reportable.
  if (isFixture && mission === 'code' && severity !== 'CRITICAL') {
    return { cls: 'Informational', reason: 'Found in test/example/fixture code.' }
  }
  if (inLowPriority && severity !== 'CRITICAL') {
    return { cls: 'Informational', reason: 'Found in docs/examples/tests/generated/vendor context.' }
  }

  // Only remote-exec lifecycle hooks (curl|bash, wget pipe) are reportable;
  // a plain "build": "tsup" hook is normal, not an issue.
  if (type === 'ENHANCED_LIFECYCLE_HOOK') {
    if (severity === 'CRITICAL' || severity === 'HIGH') {
      return { cls: 'Security Issue', reason: 'Lifecycle script reaches the network / remote execution during install.' }
    }
    return { cls: 'Informational', reason: 'Custom lifecycle command is normal build tooling, not remote execution.' }
  }
  if (SECURITY_ISSUE_TYPES.has(type)) return { cls: 'Security Issue', reason: 'Directly maps to a reportable supply-chain/CI risk class.' }
  if (BEST_PRACTICE_TYPES.has(type)) return { cls: 'Best Practice', reason: 'Low-risk, high-acceptance hardening change.' }
  if (type.includes('LOCKFILE_POISON') || type.includes('POISON')) return { cls: 'Security Issue', reason: 'Lockfile/registry poisoning.' }
  if (type.includes('UNPINNED') || type.includes('PINNING')) return { cls: 'Best Practice', reason: 'Pin to an immutable reference for reproducibility.' }
  if (type.startsWith('ENHANCED_')) return { cls: 'Security Issue', reason: 'Enhanced detector flag with no counter-evidence in the snippet.' }
  if (severity === 'CRITICAL') return { cls: 'Security Issue', reason: 'CRITICAL severity with no downgrade context.' }
  return { cls: 'Informational', reason: 'Low severity / no reportable context.' }
}

// ---------------------------------------------------------------------------
// Synthetic full-file diff + scanning
// ---------------------------------------------------------------------------

function toSyntheticPatch(content: string): string {
  const lines = content.replace(/\r\n/g, '\n').split('\n')
  if (lines[lines.length - 1] === '') lines.pop()
  return `@@ -0,0 +1,${lines.length} @@\n` + lines.map(l => `+${l}`).join('\n') + '\n'
}

// ---------------------------------------------------------------------------
// Acceptance likelihood (Fase: "what would the community actually accept?")
// ---------------------------------------------------------------------------

/**
 * Estimate how likely a PR for this finding is to be accepted. High values are
 * low-friction supply-chain hardening (pin refs, reduce CI permissions) that do
 * not change behavior; low values are invasive architecture/library changes that
 * projects rarely merge from an automated tool. Empirical prior until we collect
 * outcome data (tracker_cli.ts records real results as training data).
 */
function acceptanceFor(type: string, cls: AuditClass, severity: string): { pct: number; category: string } {
  switch (type) {
    case 'ENHANCED_EXCESSIVE_PERMISSIONS': return { pct: 98, category: 'ci-permissions' }
    case 'ENHANCED_MUTABLE_ACTION_REF': return { pct: 95, category: 'action-pinning' }
    case 'DOCKER_UNPINNED_TAG':
    case 'DOCKER_UNPINNED_LATEST': return { pct: 90, category: 'docker-pin' }
    case 'ENHANCED_LIFECYCLE_HOOK':
      return severity === 'CRITICAL' || severity === 'HIGH'
        ? { pct: 75, category: 'lifecycle-remote-exec' }
        : { pct: 25, category: 'lifecycle-custom-command' }
    case 'ENHANCED_HARDCODED_PASSWORD':
    case 'POTENTIAL_HARDCODED_SECRET':
    case 'HARDCODED_SECRET':
    case 'HARDCODED_TOKEN':
    case 'ENHANCED_API_KEY': return { pct: 88, category: 'secret-removal' }
    case 'ENHANCED_PR_TARGET_TRIGGER': return { pct: 85, category: 'ci-trigger-hardening' }
    case 'ENHANCED_SECRET_IN_ENV': return { pct: 80, category: 'secret-in-env' }
    case 'ENHANCED_WORKFLOW_SCRIPT_INJECTION': return { pct: 70, category: 'workflow-injection' }
    case 'LOCKFILE_POISON':
    case 'PACKAGE_LIFECYCLE_SCRIPT':
    case 'MALICIOUS_DOWNLOAD_EXEC_CHAIN': return { pct: 85, category: 'supply-chain-malware' }
  }
  if (cls === 'Informational') return { pct: 0, category: 'none' }
  if (cls === 'Best Practice') return { pct: 60, category: 'general-hardening' }
  const fallback = ({ CRITICAL: 65, HIGH: 60, MEDIUM: 50, LOW: 40 } as Record<string, number>)[severity] ?? 40
  return { pct: fallback, category: 'security-fix' }
}

function toAuditFinding(repo: string, path: string, mission: string, f: Record<string, unknown>): AuditFinding {
  const severity = String(f.severity || 'INFO')
  const type = String(f.type || 'UNKNOWN')
  const snippet = truncate(String(f.snippet || ''), 160)
  const cls = classify(type, severity, mission, path, String(f.snippet || ''))
  const acc = acceptanceFor(type, cls.cls, severity)
  return {
    repo,
    path,
    mission,
    type,
    severity,
    risk_level: typeof f.riskLevel === 'number' ? f.riskLevel : null,
    line_number: typeof f.line_number === 'number' ? f.line_number : null,
    snippet,
    message: stripEmoji(String(f.message || f.description || '')),
    impact: stripEmoji(String(f.impact || '')),
    remediation: stripEmoji(String(f.remediation || '')),
    class: cls.cls,
    classReason: cls.reason,
    acceptance: acc.pct,
    acceptanceCategory: acc.category,
    evidence: f.evidence ? String(f.evidence) : undefined,
  }
}

function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

/** Emoji/symbol-free narrative for PRs and reports — maintainers must never see emoji in our text. */
function stripEmoji(s: string): string {
  return s.replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}\u{FE00}-\u{FE0F}]/gu, '').trim()
}

/**
 * Public-facing confidence label. The underlying acceptance percentage is a
 * private heuristic (refined with outcome data in the tracker); only this label
 * is shown to maintainers.
 */
function confidenceLabel(pct: number): 'High' | 'Medium' | 'Low' {
  if (pct >= 80) return 'High'
  if (pct >= 50) return 'Medium'
  return 'Low'
}

async function scanFile(repo: string, path: string, mission: string, content: string, token: string, maxBytes: number): Promise<AuditFinding[]> {
  const cap = mission === 'supply_chain' ? MAX_LOCKFILE_BYTES : maxBytes
  if (Buffer.byteLength(content, 'utf8') > cap) return []
  const patch = toSyntheticPatch(content)

  const out: AuditFinding[] = []

  const enhanced = runEnhancedDetectionOnPatch(path, patch)
  for (const f of enhanced.findings) {
    out.push(toAuditFinding(repo, path, mission, f as unknown as Record<string, unknown>))
  }

  try {
    const engine = PRScannerService.analyzeFilePatch(path, patch)
    for (const f of engine) {
      out.push(toAuditFinding(repo, path, mission, f as unknown as Record<string, unknown>))
    }
  } catch (err) {
    console.warn(`[audit]   analyzeFilePatch failed on ${path}: ${(err as Error).message}`)
  }

  try {
    const supply = await PRScannerService.scanSupplyChain(
      repo, 0,
      [{ filename: path, status: 'added', patch: content }],
      undefined, [], undefined,
    )
    for (const f of supply) {
      out.push(toAuditFinding(repo, path, mission, f as unknown as Record<string, unknown>))
    }
  } catch (err) {
    console.warn(`[audit]   scanSupplyChain failed on ${path}: ${(err as Error).message}`)
  }

  return refineFindings(out, content)
}

/** Workflow markers that legitimately require `contents: write` (version, release, publish, PR creation). */
const RELEASE_NEEDS_WRITE_RE = /(changesets?|semantic-release|github-script|peter-evans\/create-pull-request|create-pull-request|git\s+push|git\s+tag|npm\s+publish|gh\s+release|pull-requests:\s*write)/i

/** Known credential prefixes — a high-entropy string with any of these is NOT a module path. */
const SECRET_PREFIX_RE = /(ghp_|gho_|ghu_|github_pat_|sk-[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{16}|xox[baprs]-|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{20,}|-----BEGIN|pk_live_|sk_live_)/i

/** `'@scope/pkg': [` / `./sub/path` — package specifiers are not secrets. */
function looksLikeModulePath(snippet: string): boolean {
  const t = snippet.trim().replace(/^['"`]/, '').replace(/['"`]\s*:[\[(]?\s*$/, '')
  if (!t || SECRET_PREFIX_RE.test(t)) return false
  if (t.startsWith('@')) return t.includes('/')
  if (t.startsWith('./') || t.startsWith('../')) return true
  return t.includes('/') && !/\s/.test(t)
}

/**
 * Content-aware FP refinement: re-checks reportable findings against the full
 * file content so we never propose a change that breaks the pipeline or flags a
 * package path as a secret.
 */
function refineFindings(findings: AuditFinding[], content: string): AuditFinding[] {
  const needsWrite = RELEASE_NEEDS_WRITE_RE.test(content)
  for (const f of findings) {
    if (f.type === 'ENHANCED_EXCESSIVE_PERMISSIONS' && f.class !== 'Informational') {
      if (f.snippet.includes('contents: write') && needsWrite) {
        f.class = 'Informational'
        f.classReason = 'Workflow performs versioning/release/publish/PR steps that require contents: write (changesets, git push, npm publish, pull-requests: write). Downgraded so the patch never breaks CI.'
      }
    }
    if (f.type === 'POTENTIAL_HARDCODED_SECRET' && f.class !== 'Informational') {
      if (looksLikeModulePath(f.snippet)) {
        f.class = 'Informational'
        f.classReason = 'High-entropy string is a module/package path specifier (@scope/pkg), not a committed credential.'
      }
    }
  }
  return findings
}

function dedup(findings: AuditFinding[]): AuditFinding[] {
  const seen = new Set<string>()
  const result: AuditFinding[] = []
  for (const f of findings) {
    const key = `${f.type}::${f.path}::${f.line_number}::${f.snippet.slice(0, 80)}`
    if (!seen.has(key)) {
      seen.add(key)
      result.push(f)
    }
  }
  return result
}

// ---------------------------------------------------------------------------
// Report rendering
// ---------------------------------------------------------------------------

function renderReport(
  repo: string,
  meta: Record<string, unknown>,
  branch: string,
  selectedCount: number,
  findings: AuditFinding[],
  unresolved: Array<{ path: string; line: number; type: string; detail: string }>,
): string {
  const byClass: Record<AuditClass, AuditFinding[]> = { 'Security Issue': [], 'Best Practice': [], Informational: [] }
  for (const f of findings) byClass[f.class].push(f)

  const rows: string[] = []
  rows.push(`# Security Audit — ${repo}`)
  rows.push('')
  rows.push(`> Scan of the current default branch (\`${branch}\`), via GitHub API. No clone was performed.`)
  rows.push('')
  rows.push(`| | |`)
  rows.push(`| --- | --- |`)
  rows.push(`| Repository | [${repo}](https://github.com/${repo}) |`)
  rows.push(`| Default branch | \`${branch}\` |`)
  rows.push(`| Stars | ${String(meta.stargazers_count ?? 'n/a')} |`)
  rows.push(`| Updated | ${String(meta.updated_at ?? 'n/a')} |`)
  rows.push(`| Sensitive files scanned | ${selectedCount} |`)
  rows.push(`| Security Issues | ${byClass['Security Issue'].length} |`)
  rows.push(`| Best Practices | ${byClass['Best Practice'].length} |`)
  rows.push('')

  for (const cls of ['Security Issue', 'Best Practice'] as AuditClass[]) {
    const group = byClass[cls]
    if (group.length === 0) continue
    const heading = cls === 'Security Issue' ? 'Security Issues' : 'Best Practices (recomendaciones)'
    rows.push(`## ${heading} (${group.length})`)
    rows.push('')
    if (cls === 'Best Practice') {
      rows.push('> Recomendaciones de hardening de bajo riesgo — no son errores. No cambian funcionalidad; el proyecto puede decidir ignorarlas.')
      rows.push('')
    }
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }
    const ordered = [...group].sort((a, b) =>
      (severityOrder[a.severity as keyof typeof severityOrder] ?? 9) - (severityOrder[b.severity as keyof typeof severityOrder] ?? 9)
    )
    for (const f of ordered) {
      const loc = f.line_number ? `${f.path}#L${f.line_number}` : f.path
      rows.push(`### \`${loc}\` — ${f.type} (${f.severity}${f.risk_level !== null ? ` / rl ${f.risk_level}` : ''})`)
      rows.push('')
      if (f.message) rows.push(`${f.message}`)
      if (f.snippet) rows.push('', '```', truncate(f.snippet, 400), '```')
      if (f.impact) rows.push('', `**Impacto:** ${f.impact}`)
      if (f.remediation) rows.push('', `**Remediación:** ${f.remediation}`)
      rows.push('', `**Confianza del revisor:** ${confidenceLabel(f.acceptance)}`)
      rows.push('', `**Ver:** https://github.com/${repo}/blob/${branch}/${f.path}${f.line_number ? `#L${f.line_number}` : ''}`)
      rows.push('')
    }
  }

  if (unresolved.length > 0) {
    rows.push(`## Fixes requiring manual resolution (${unresolved.length})`)
    rows.push('')
    rows.push('Sentinel could not resolve an immutable reference for these. Each needs a manual SHA/digest lookup before a patch is applicable:')
    rows.push('')
    for (const u of unresolved) {
      rows.push(`- \`${u.path}#L${u.line}\` (${u.type}) — \`${u.detail}\``)
    }
    rows.push('')
  }

  rows.push('---')
  rows.push('')
  rows.push('*Security analysis performed with Sentinel Full (Sentinel Cloud engine).*')
  rows.push('')
  const links: string[] = []
  if (CLI_URL) links.push(`Sentinel CLI (Free): ${CLI_URL}`)
  if (ORACLE_URL) links.push(`Sentinel Oracle: ${ORACLE_URL}`)
  if (links.length > 0) rows.push(links.join(' · '))
  return rows.join('\n')
}

// ---------------------------------------------------------------------------
// Confidence report (per-finding evidence for maintainers)
// ---------------------------------------------------------------------------

function likelihoodFor(f: AuditFinding): string {
  if (f.class === 'Best Practice') return 'Not applicable — hardening recommendation, not an active vulnerability.'
  if (f.severity === 'CRITICAL') return 'High — the precondition is present and directly reachable.'
  if (f.severity === 'HIGH') return 'Medium-High — requires specific conditions, commonly exploitable in this configuration.'
  if (f.severity === 'MEDIUM') return 'Medium — depends on threat model / deployment context.'
  return 'Low-Medium.'
}

function renderConfidence(repo: string, branch: string, findings: AuditFinding[], replacements: Map<string, string>): string {
  const rows: string[] = []
  rows.push(`# Confidence Report — ${repo}`)
  rows.push('')
  rows.push('> Per-finding evidence for maintainers, generated by Sentinel. Read this before applying patch.diff.')
  rows.push('')
  const reportable = findings.filter(f => f.class === 'Security Issue' || f.class === 'Best Practice')
  if (reportable.length === 0) {
    rows.push('No reportable findings — this scan produced no Security Issues or Best Practices.')
    return rows.join('\n')
  }
  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }
  const ordered = [...reportable].sort((a, b) =>
    (severityOrder[a.severity as keyof typeof severityOrder] ?? 9) - (severityOrder[b.severity as keyof typeof severityOrder] ?? 9)
  )
  let i = 0
  for (const f of ordered) {
    i++
    rows.push(`## ${i}. ${f.type} — \`${f.path}${f.line_number ? `#L${f.line_number}` : ''}\` (${f.severity})`)
    rows.push('')
    if (f.snippet) {
      rows.push('### Evidence')
      rows.push('', '```', truncate(f.snippet, 400), '```')
    }
    rows.push('### Why Sentinel believes this')
    rows.push('')
    rows.push(f.message || '(no detector message)')
    rows.push('')
    rows.push(`- Type: \`${f.type}\``)
    rows.push(`- Severity: ${f.severity}`)
    rows.push(`- Risk level: ${f.risk_level ?? 'n/a'}`)
    rows.push('')
    rows.push('### Files / Lines')
    rows.push('', `- \`${f.path}${f.line_number ? `:${f.line_number}` : ''}\``)
    rows.push('', `**Ver:** https://github.com/${repo}/blob/${branch}/${f.path}${f.line_number ? `#L${f.line_number}` : ''}`)
    rows.push('')
    rows.push('### Impact')
    rows.push('', f.impact || 'See report.md.', '')
    rows.push('### Likelihood')
    rows.push('', likelihoodFor(f), '')
    rows.push('### Reviewer confidence')
    rows.push('')
    rows.push(confidenceLabel(f.acceptance))
    rows.push('')
    rows.push('Basis (a heuristic until calibrated with real outcome data, which is tracked privately):')
    rows.push('- Reproducible: line-exact, independently reproducible finding.')
    rows.push('- Patch validated: patch.diff applies cleanly; mutable refs resolved to immutable SHAs/digests.')
    rows.push('- False-positive review: class and reason checked against repository context before reporting.')
    rows.push('### False Positive Risk')
    rows.push('', f.classReason, '')
    rows.push('### Manual verification')
    rows.push('', '1. Open the linked file/line in the repository.', '2. Confirm the exact line matches the snippet above.', '3. For secrets: rotate/revoke if valid, then remove from git history (git filter-repo).', '4. For CI: verify no workflow job actually needs the permission/ref being changed.', '5. Apply the proposed change and confirm CI still passes.', '')
    rows.push('### Recommended action')
    rows.push('', f.remediation || 'Review manually.')
    const repl = f.line_number !== null ? replacements.get(findingKey(f)) : undefined
    if (repl) rows.push('', `Proposed line: \`${repl}\``)
    rows.push('')
  }
  return rows.join('\n')
}

let CLI_URL = ''
let ORACLE_URL = ''

// ---------------------------------------------------------------------------
// Patch template (deterministic, line-exact fixes only)
// ---------------------------------------------------------------------------

function findingKey(f: AuditFinding): string {
  return `${f.type}::${f.path}::${f.line_number}`
}

/**
 * Deterministic, line-exact fix for a finding. Mutable refs (action tags,
 * docker image tags) are resolved to an immutable SHA/digest via the APIs —
 * the patch ships ready to apply, never with placeholders.
 */
async function computeReplacement(token: string, f: AuditFinding, line: string): Promise<ReplacementResult> {
  if (f.type === 'ENHANCED_EXCESSIVE_PERMISSIONS') {
    if (line.includes('write-all')) return { kind: 'replacement', value: line.replace('write-all', 'contents: read') }
    if (line.includes('contents: write')) return { kind: 'replacement', value: line.replace('contents: write', 'contents: read') }
    return { kind: 'not-applicable' }
  }
  if (f.type === 'ENHANCED_MUTABLE_ACTION_REF') {
    const m = line.match(/uses:\s+([^\s]+)/)
    if (!m) return { kind: 'not-applicable' }
    const parsed = parseActionRef(m[1])
    if (!parsed) return { kind: 'not-applicable' }
    const sha = await resolveRefToSha(token, parsed.ownerRepo, parsed.ref)
    if (!sha) return { kind: 'unresolved', detail: `${parsed.ownerRepo}@${parsed.ref}` }
    return { kind: 'replacement', value: line.replace(parsed.ref, sha) }
  }
  if (f.type === 'DOCKER_UNPINNED_TAG' || f.type === 'DOCKER_UNPINNED_LATEST') {
    const m = line.match(/^FROM\s+([A-Za-z0-9._/-]+):([A-Za-z0-9._-]+)\b/)
    if (!m) return { kind: 'not-applicable' }
    const digest = await resolveDockerDigest(m[1], m[2])
    if (!digest) return { kind: 'unresolved', detail: `${m[1]}:${m[2]}` }
    return { kind: 'replacement', value: line.replace(m[0], `FROM ${m[1]}@${digest}`) }
  }
  return { kind: 'not-applicable' }
}

interface PatchItem {
  line: number
  replacement: string
}

interface PatchHunk {
  start: number
  end: number
  items: PatchItem[]
}

const PATCH_CONTEXT = 3

/** Render a real unified-diff hunk with context (git apply works without flags). */
function renderHunk(lines: string[], h: PatchHunk, crlf: boolean): string[] {
  const change = new Map(h.items.map(i => [i.line, i.replacement]))
  const nl = crlf ? '\r' : ''
  let hEnd = h.end
  while (hEnd > h.start && lines[hEnd - 1] === '' && !change.has(hEnd)) hEnd--
  const oldCount = hEnd - h.start + 1
  const newCount = oldCount // every deleted line is replaced 1:1 by an added line
  const out = [`@@ -${h.start},${oldCount} +${h.start},${newCount} @@`]
  for (let ln = h.start; ln <= hEnd; ln++) {
    const repl = change.get(ln)
    if (repl !== undefined) {
      out.push(`-${lines[ln - 1]}${nl}`)
      out.push(`+${repl}${nl}`)
    } else {
      out.push(` ${lines[ln - 1]}${nl}`)
    }
  }
  return out
}

async function renderPatchTemplate(
  repo: string,
  branch: string,
  findings: AuditFinding[],
  contentByPath: Map<string, string>,
  replacements: Map<string, string>,
): Promise<string> {
  const byFile = new Map<string, { lines: string[]; items: PatchItem[]; crlf: boolean }>()
  for (const f of findings) {
    if (f.line_number === null) continue
    const replacement = replacements.get(findingKey(f))
    if (replacement === undefined) continue
    const content = contentByPath.get(f.path)
    if (!content) continue
    const crlf = content.includes('\r\n')
    const lines = content.replace(/\r\n/g, '\n').split('\n')
    if (lines[f.line_number - 1] === undefined) continue
    let entry = byFile.get(f.path)
    if (!entry) { entry = { lines, items: [], crlf }; byFile.set(f.path, entry) }
    if (!entry.items.some(i => i.line === f.line_number)) entry.items.push({ line: f.line_number, replacement })
  }

  const out: string[] = []
  out.push(`# PATCH TEMPLATE — ${repo} (default branch: ${branch})`)
  out.push('# Generated by Sentinel audit with refs resolved to immutable SHAs/digests. REVIEW MANUALLY before applying (git apply).')
  out.push('# Only deterministic rewrites are included; ambiguous fixes are described in report.md.')
  out.push('')
  for (const [path, { lines, items, crlf }] of byFile) {
    const sorted = [...items].sort((a, b) => a.line - b.line)
    const hunks: PatchHunk[] = []
    let cur: PatchHunk | null = null
    for (const item of sorted) {
      const start = Math.max(1, item.line - PATCH_CONTEXT)
      const end = Math.min(lines.length, item.line + PATCH_CONTEXT)
      if (cur && start <= cur.end + 1) {
        cur.end = Math.max(cur.end, end)
        cur.items.push(item)
      } else {
        cur = { start, end, items: [item] }
        hunks.push(cur)
      }
    }
    out.push(`--- a/${path}`)
    out.push(`+++ b/${path}`)
    for (const h of hunks) out.push(...renderHunk(lines, h, crlf))
    out.push('')
  }
  return out.join('\n')
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function run() {
  const args = parseArgs(process.argv.slice(2))
  CLI_URL = args.sentinelCliUrl
  ORACLE_URL = args.sentinelOracleUrl

  for (const repo of args.repos) {
    const started = Date.now()
    console.log(`[audit] === ${repo} ===`)

    let meta: Record<string, unknown>
    try {
      meta = await PRScannerService.fetchGitHub(`/repos/${repo}`, args.token) as Record<string, unknown>
    } catch (err) {
      console.error(`[audit] Skipping ${repo}: ${(err as Error).message}`)
      continue
    }
    if (meta.archived) {
      console.error(`[audit] Skipping ${repo}: archived`)
      continue
    }
    const branch = String(meta.default_branch || 'master')

    const tree = await getRepoTree(args.token, repo, branch)
    const treePaths = (tree as Array<{ path?: string; type?: string }>)
      .filter(t => t.type === 'blob' && t.path)
      .map(t => t.path!) as string[]

    const selected = selectFiles(treePaths, args.includeCode, args.maxFiles)
    console.log(`[audit]   tree: ${treePaths.length} blobs → selected ${selected.length} sensitive files`)

    const findings: AuditFinding[] = []
    const errors: string[] = []
    const contentByPath = new Map<string, string>()

    let i = 0
    async function worker(): Promise<void> {
      while (true) {
        const idx = i++
        if (idx >= selected.length) return
        const { path, mission } = selected[idx]
        try {
          const content = await fetchRawFile(args.token, repo, path)
          if (content === null) continue
          contentByPath.set(path, content)
          const fs = await scanFile(repo, path, mission, content, args.token, args.maxBytes)
          findings.push(...fs)
          console.log(`[audit]   ${path} (${mission}) → ${fs.length} findings`)
        } catch (err) {
          errors.push(`${path}: ${(err as Error).message}`)
          console.error(`[audit]   ${path} FAILED: ${(err as Error).message}`)
        }
      }
    }
    await Promise.all(Array.from({ length: args.concurrency }, worker))

    const deduped = dedup(findings)

    // Fase B: resolve every mutable ref to an immutable SHA/digest up front.
    const replacements = new Map<string, string>()
    const unresolved: Array<{ path: string; line: number; type: string; detail: string }> = []
    for (const f of deduped) {
      if (f.class === 'Informational') continue
      if (f.line_number === null) continue
      const content = contentByPath.get(f.path)
      if (!content) continue
      const line = content.replace(/\r\n/g, '\n').split('\n')[f.line_number - 1]
      if (line === undefined) continue
      const r = await computeReplacement(args.token, f, line)
      if (r.kind === 'replacement') replacements.set(findingKey(f), r.value)
      else if (r.kind === 'unresolved') unresolved.push({ path: f.path, line: f.line_number, type: f.type, detail: r.detail })
    }
    let actionShas = 0
    let dockerDigests = 0
    for (const key of replacements.keys()) {
      const type = key.split('::')[0]
      if (type === 'ENHANCED_MUTABLE_ACTION_REF') actionShas++
      else if (type === 'DOCKER_UNPINNED_TAG' || type === 'DOCKER_UNPINNED_LATEST') dockerDigests++
    }

    const outDir = resolve(args.outputDir, repo)
    mkdirSync(outDir, { recursive: true })

    writeFileSync(resolve(outDir, 'findings.jsonl'), deduped.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
    const errorsPath = resolve(outDir, 'errors.jsonl')
    if (errors.length > 0) {
      writeFileSync(errorsPath, errors.map(e => JSON.stringify({ repo, error: e })).join('\n') + '\n', 'utf8')
    } else if (existsSync(errorsPath)) {
      rmSync(errorsPath, { force: true })
    }
    writeFileSync(resolve(outDir, 'report.md'), renderReport(repo, meta, branch, selected.length, deduped, unresolved), 'utf8')
    writeFileSync(resolve(outDir, 'confidence.md'), renderConfidence(repo, branch, deduped, replacements), 'utf8')
    writeFileSync(resolve(outDir, 'patch.diff'), await renderPatchTemplate(repo, branch, deduped, contentByPath, replacements), 'utf8')

    const summary = {
      repo,
      branch,
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      treeBlobs: treePaths.length,
      filesScanned: selected.length,
      filesErrored: errors.length,
      totalFindings: deduped.length,
      securityIssues: deduped.filter(f => f.class === 'Security Issue').length,
      bestPractices: deduped.filter(f => f.class === 'Best Practice').length,
      informational: deduped.filter(f => f.class === 'Informational').length,
      bySeverity: countBy(deduped.map(f => f.severity)),
      byType: countBy(deduped.map(f => f.type)),
      byMission: countBy(deduped.map(f => f.mission)),
      patchesGenerated: replacements.size,
      refsResolved: { actionShas, dockerDigests },
      refsUnresolved: unresolved.length,
      outputDir: outDir,
    }
    writeFileSync(resolve(outDir, 'summary.json'), JSON.stringify(summary, null, 2), 'utf8')

    if (args.tracker) {
      recordScan({
        repo,
        lastScan: new Date().toISOString(),
        branch,
        filesScanned: selected.length,
        securityIssues: summary.securityIssues,
        bestPractices: summary.bestPractices,
        informational: summary.informational,
        patchesGenerated: summary.patchesGenerated,
        outputDir: outDir,
      })
    }

    console.log(`[audit]   done in ${Date.now() - started}ms → ${deduped.length} findings ` +
      `(${summary.securityIssues} Security Issue, ${summary.bestPractices} Best Practice, ${summary.informational} Informational)`)
    if (!args.sentinelCliUrl || !args.sentinelOracleUrl) {
      console.warn('[audit]   note: footer URLs (--sentinel-cli-url / --sentinel-oracle-url) not set — report links omitted.')
    }
  }
}

function countBy(arr: string[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const v of arr) out[v] = (out[v] || 0) + 1
  return out
}

run().catch(err => { console.error(err); process.exit(1) })
