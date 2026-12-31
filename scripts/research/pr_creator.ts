/**
 * PR Creator (Fase C) — turns an audit's patch.diff into a real GitHub PR.
 *
 * Flow (uses `gh` CLI for auth/API + PR creation, git for the patch):
 *   1. resolve auth + upstream default branch
 *   2. ensure a fork exists (POST /forks, poll until ready)
 *   3. shallow-clone the UPSTREAM default branch (public read)
 *   4. `git apply patch.diff` (must be clean — abort otherwise)
 *   5. branch sentinel/security-audit-<ts>, commit, push to the fork
 *   6. generate PR body from findings.jsonl + patch.diff
 *   7. `gh pr create` against upstream
 *   8. record PR status in the LOCAL tracker (research_tracker.ts)
 *
 * The tracker (and PR state) is never committed anywhere — see AGENTS.md.
 *
 * Usage:
 *   npx tsx scripts/research/pr_creator.ts --repo=owner/repo \
 *     [--output-dir=scripts/research/audits] [--dry-run]
 */

import { execFileSync } from 'child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join, resolve } from 'path'
import { recordPr } from './research_tracker'

interface CliArgs {
  repo: string
  outputDir: string
  dryRun: boolean
  yes: boolean
  token: string
}

function fail(msg: string): never {
  console.error(`[pr] ERROR: ${msg}`)
  process.exit(1)
}

function run(cmd: string, args: string[], opts: { cwd?: string; capture?: boolean } = {}): string {
  try {
    const out = execFileSync(cmd, args, {
      cwd: opts.cwd,
      encoding: 'utf8',
      stdio: opts.capture ? 'pipe' : 'inherit',
    })
    return opts.capture ? (out ?? '').trim() : ''
  } catch (err) {
    const msg = (err as { stderr?: Buffer; message?: string }).stderr?.toString().trim()
    fail(`${cmd} ${args.join(' ')} → ${msg || (err as Error).message}`)
  }
}

function gh(args: string[], opts: { cwd?: string; capture?: boolean } = {}): string {
  return run('gh', args, { ...opts, capture: opts.capture ?? true })
}

/** GitHub API call via fetch; returns parsed JSON or null on non-2xx (used for checks). */
async function api(token: string, path: string, init?: { method?: string; body?: unknown }): Promise<Record<string, unknown> | null> {
  const res = await fetch(`https://api.github.com/${path}`, {
    method: init?.method || 'GET',
    headers: {
      'User-Agent': 'Sentinel-Audit',
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: init?.body ? JSON.stringify(init.body) : undefined,
  })
  if (!res.ok) return null
  return await res.json() as Record<string, unknown>
}

function parseArgs(argv: string[]): CliArgs {
  let repo = ''
  let outputDir = resolve(__dirname, 'audits')
  let dryRun = false
  let yes = false
  let token = process.env.GITHUB_TOKEN || ''
  for (const arg of argv) {
    if (arg.startsWith('--repo=')) repo = arg.split('=')[1]
    else if (arg.startsWith('--output-dir=')) outputDir = resolve(arg.split('=')[1])
    else if (arg.startsWith('--token=')) token = arg.split('=')[1]
    else if (arg === '--dry-run') dryRun = true
    else if (arg === '--yes') yes = true
    else fail(`unknown argument: ${arg}`)
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) fail('--repo=owner/repo is required')
  if (!token) fail('GITHUB_TOKEN required (env or --token)')
  return { repo, outputDir, dryRun, yes, token }
}

function sanitize(s: string): string {
  return s.replace(/[^\w.-]/g, '_')
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2))
  const [owner, name] = args.repo.split('/')
  const auditDir = resolve(args.outputDir, args.repo)
  const patchPath = join(auditDir, 'patch.diff')

  if (!existsSync(patchPath)) fail(`no patch.diff found at ${patchPath} — run repo_audit_runner.ts first`)
  const patch = readFileSync(patchPath, 'utf8')

  const ghUser = gh(['api', 'user', '-q', '.login'])
  const upstream = await api(args.token, `repos/${args.repo}`)
  const defaultBranch = upstream && upstream.default_branch ? String(upstream.default_branch) : fail('could not resolve default branch')

  // Human gate: never open a PR automatically. Generate the body, print the plan,
  // and require an explicit --yes to fork/push/create. Enough false-positive noise
  // can burn the project's reputation, so a human confirms first.
  const body = buildPrBody(auditDir)
  const bodyPath = join(auditDir, 'PR_BODY.md')
  writeFileSync(bodyPath, body, 'utf8')
  const title = prTitle(auditDir)

  if (!args.yes || args.dryRun) {
    console.log(`[pr] PLAN (no PR opened)`)
    console.log(`[pr]   target:  ${args.repo} (base ${defaultBranch})`)
    console.log(`[pr]   fork:    ${ghUser}/${name}`)
    console.log(`[pr]   title:   ${title}`)
    console.log(`[pr]   body:    ${bodyPath}`)
    console.log(`[pr]   insertions: ${patch.split('\n').filter(l => l.startsWith('+') && !l.startsWith('+++')).length}`)
    console.log(`[pr] REVIEW ${bodyPath} and report.md/confidence.md. Re-run with --yes to open the PR.`)
    return
  }

  // 1. Ensure fork
  let forkExists = await api(args.token, `repos/${ghUser}/${name}`) !== null
  if (!forkExists) {
    console.log(`[pr] forking ${args.repo} → ${ghUser}/${name}`)
    await api(args.token, `repos/${args.repo}/forks`, { method: 'POST', body: { name } })
    for (let i = 0; i < 30; i++) {
      if (await api(args.token, `repos/${ghUser}/${name}`) !== null) { forkExists = true; break }
      await new Promise(r => setTimeout(r, 2000))
    }
    if (!forkExists) fail('fork did not become ready in time')
  }

  // 2. Clone upstream default branch (public read); work in temp dir
  const tmpDir = join(tmpdir(), `sentinel-pr-${sanitize(name)}-${Date.now()}`)
  mkdirSync(tmpDir, { recursive: true })
  try {
    console.log(`[pr] cloning ${args.repo}@${defaultBranch} (shallow)`)
    // autocrlf=false keeps the working tree identical to the stored blob, so the
    // LF/CRLF-aware patch.diff (generated from the same bytes) applies cleanly.
    run('git', ['clone', '-c', 'core.autocrlf=false', '--depth=1', '--branch', defaultBranch, `https://github.com/${args.repo}.git`, tmpDir])

    console.log('[pr] applying patch.diff')
    run('git', ['apply', patchPath], { cwd: tmpDir })

    run('git', ['config', 'user.name', 'Sentinel Security Research'], { cwd: tmpDir })
    run('git', ['config', 'user.email', `${ghUser}@users.noreply.github.com`], { cwd: tmpDir })

    const ts = new Date().toISOString().replace(/[-:TZ]/g, '').slice(0, 12)
    const branchName = `sentinel/security-audit-${ts}`
    run('git', ['switch', '-c', branchName], { cwd: tmpDir })
    run('git', ['add', '-A'], { cwd: tmpDir })

    run('git', ['commit', '-m', `${title}\n\nGenerated by Sentinel security research. Evidence in the PR description.`], { cwd: tmpDir })

    console.log(`[pr] pushing ${ghUser}:${branchName}`)
    gh(['auth', 'setup-git'], { capture: false })
    run('git', ['push', '-u', `https://github.com/${ghUser}/${name}.git`, branchName], { cwd: tmpDir })

    // 3. Create PR
    const prUrl = gh(['pr', 'create', '--repo', args.repo, '--base', defaultBranch, '--head', `${ghUser}:${branchName}`, '--title', title, '--body-file', bodyPath])
    const prMatch = prUrl.match(/\/pull\/(\d+)$/)
    const prNumber = prMatch ? parseInt(prMatch[1], 10) : 0

    recordPr(args.repo, {
      number: prNumber,
      url: prUrl,
      title,
      status: 'opened',
      createdAt: new Date().toISOString(),
    })

    console.log(`[pr] PR created: ${prUrl}`)
    console.log(`[pr] tracker updated (local): %USERPROFILE%\\.sentinel\\research-tracker.json`)
  } finally {
    rmSync(tmpDir, { recursive: true, force: true })
  }
}

function prTitle(auditDir: string): string {
  try {
    const findings = readFindings(auditDir)
    const actionable = findings.filter(f => f.class === 'Security Issue' || f.class === 'Best Practice')
    const pinsOnly = actionable.length > 0 && actionable.every(f => f.type === 'ENHANCED_MUTABLE_ACTION_REF')
    if (pinsOnly) return 'Pin GitHub Actions to immutable SHAs'
    const total = actionable.length
    return total > 0 ? `Harden CI/CD supply chain (${total} ${total === 1 ? 'recommendation' : 'recommendations'})` : 'Harden CI/CD supply chain'
  } catch {
    return 'Harden CI/CD supply chain'
  }
}

function buildPrBody(auditDir: string): string {
  const findings = readFindings(auditDir)
  const files = [...new Set(findings.map(f => f.path))].sort()
  const pinsOnly = findings.length > 0 && findings.every(f => f.type === 'ENHANCED_MUTABLE_ACTION_REF')
  const workflowsOnly = files.length > 0 && files.every(f => f.startsWith('.github/workflows/'))

  const lines: string[] = []
  if (pinsOnly) {
    lines.push(`This PR replaces mutable GitHub Action tags with immutable commit SHAs across ${files.length} workflow files.`)
  } else {
    lines.push('This PR applies deterministic supply-chain hardening to the CI/CD workflows: immutable action refs and least-privilege permissions. No functional changes are intended.')
  }
  lines.push('')
  lines.push(workflowsOnly ? 'Affected workflows:' : 'Files modified:')
  lines.push('')
  for (const f of files) lines.push(`- \`${f}\``)
  lines.push('')
  lines.push('No behavioral changes expected. Only immutable SHA pinning and hardening fixes.')
  lines.push('')
  lines.push('---')
  lines.push('')
  lines.push('Prepared with Sentinel after manual review.')
  return lines.join('\n')
}

function readFindings(auditDir: string): Array<{ path: string; line_number: number | null; type: string; severity: string; class: string; acceptance: number | null; message: string; remediation: string }> {
  const p = join(auditDir, 'findings.jsonl')
  if (!existsSync(p)) return []
  const out: Array<{ path: string; line_number: number | null; type: string; severity: string; class: string; acceptance: number | null; message: string; remediation: string }> = []
  for (const line of readFileSync(p, 'utf8').split('\n')) {
    if (!line.trim()) continue
    try {
      const f = JSON.parse(line)
      if (f.class === 'Security Issue' || f.class === 'Best Practice') out.push(f)
    } catch { /* skip malformed line */ }
  }
  return out
}

main().catch(err => { console.error(err); process.exit(1) })
