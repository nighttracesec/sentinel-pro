/**
 * Tracker CLI — local stats + outcome capture (training data).
 *
 * The tracker itself is PRIVATE and lives outside the repo (see AGENTS.md).
 *
 * Usage:
 *   --show                                   print local table + stats
 *   --refresh [--token=...]                  pull PR states from GitHub, update tracker
 *   --mark=owner/repo --pr=N --state=...     manual outcome (merged|closed|opened) [--note=...]
 *
 * Maintainer reactions recorded here become the training data that refines the
 * per-finding acceptance estimates (repo_audit_runner.ts, acceptanceFor).
 */

import { readFileSync } from 'fs'
import { loadTracker, recordOutcome, updatePrFromGitHub, type PrStatus, type ResearchTracker } from './research_tracker'

interface CliArgs {
  show: boolean
  refresh: boolean
  metrics: boolean
  markRepo: string
  prNumber: number
  state: PrStatus
  note: string
  fp: number
  token: string
}

function parseArgs(argv: string[]): CliArgs {
  const a: CliArgs = { show: false, refresh: false, metrics: false, markRepo: '', prNumber: 0, state: 'opened', note: '', fp: 0, token: process.env.GITHUB_TOKEN || '' }
  for (const arg of argv) {
    if (arg === '--show') a.show = true
    else if (arg === '--refresh') a.refresh = true
    else if (arg === '--metrics') a.metrics = true
    else if (arg.startsWith('--mark=')) a.markRepo = arg.split('=')[1]
    else if (arg.startsWith('--pr=')) a.prNumber = parseInt(arg.split('=')[1], 10)
    else if (arg.startsWith('--state=')) a.state = arg.split('=')[1] as PrStatus
    else if (arg.startsWith('--note=')) a.note = arg.split('=')[1]
    else if (arg.startsWith('--fp=')) a.fp = parseInt(arg.split('=')[1], 10)
    else if (arg.startsWith('--token=')) a.token = arg.split('=')[1]
    else { console.error(`[tracker] unknown argument: ${arg}`); process.exit(1) }
  }
  return a
}

async function api(token: string, path: string): Promise<Record<string, unknown>[] | Record<string, unknown> | null> {
  try {
    const res = await fetch(`https://api.github.com/${path}`, {
      headers: { 'User-Agent': 'Sentinel-Audit', Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}` },
    })
    if (!res.ok) return null
    return await res.json() as Record<string, unknown>[] | Record<string, unknown>
  } catch {
    return null
  }
}

async function refreshAll(token: string): Promise<void> {
  if (!token) { console.error('[tracker] --refresh requires GITHUB_TOKEN (env or --token)'); process.exit(1) }
  const t = loadTracker()
  let updated = 0
  for (const [repo, p] of Object.entries(t.projects)) {
    if (!p.pr) continue
    const pr = p.pr
    const [owner, name] = repo.split('/')
    const pull = await api(token, `repos/${repo}/pulls/${pr.number}`) as Record<string, unknown> | null
    if (!pull) { console.log(`[tracker]   ${repo}#${pr.number}: no data (skip)`); continue }

    const mergedAt = typeof pull.merged_at === 'string' ? pull.merged_at : null
    const authorLogin = typeof pull.user === 'object' && pull.user !== null && typeof (pull.user as { login?: unknown }).login === 'string'
      ? (pull.user as { login: string }).login
      : ''

    type HumanItem = { user?: { type?: string; login?: string }; created_at?: string; submitted_at?: string; state?: string }
    const humans = (arr: unknown): HumanItem[] => {
      const list = Array.isArray(arr) ? arr as HumanItem[] : []
      return list.filter(c => c?.user?.type === 'User' && (!authorLogin || c.user.login !== authorLogin))
    }

    const issueComments = humans(await api(token, `repos/${repo}/issues/${pr.number}/comments`))
    const reviewComments = humans(await api(token, `repos/${repo}/pulls/${pr.number}/comments`))
    const reviews = humans(await api(token, `repos/${repo}/pulls/${pr.number}/reviews`))

    const allTimes = [
      ...issueComments.map(c => c.created_at || ''),
      ...reviewComments.map(c => c.created_at || ''),
      ...reviews.map(c => c.submitted_at || ''),
    ].filter(Boolean).sort()
    const firstResponseAt = allTimes.length ? allTimes[0] : null
    const reviewTimes = reviews.map(c => c.submitted_at || '').filter(Boolean).sort()
    const firstReviewAt = reviewTimes.length ? reviewTimes[0] : null
    const commentsCount = issueComments.length + reviewComments.length + reviews.length

    let state: PrStatus = mergedAt ? 'merged' : pull.state === 'closed' ? 'closed' : 'opened'
    if (state === 'opened' && reviews.length) {
      const latest = reviews[reviews.length - 1]
      if (latest.state === 'CHANGES_REQUESTED') state = 'changes_requested'
      else if (latest.state === 'APPROVED') state = 'approved'
    }

    if (updatePrFromGitHub(repo, pr, {
      state, mergedAt, firstResponseAt, firstReviewAt, commentsCount,
      title: typeof pull.title === 'string' ? pull.title : null,
    })) {
      updated++
      console.log(`[tracker]   ${repo}#${pr.number}: ${state}${mergedAt ? ` (merged ${mergedAt})` : ''}${firstReviewAt ? ` (first review ${firstReviewAt})` : ''}${firstResponseAt ? ` (first response ${firstResponseAt})` : ''} (${commentsCount} human comments)`)
    } else {
      console.log(`[tracker]   ${repo}#${pr.number}: no change`)
    }
  }
  console.log(`[tracker] refresh done — ${updated} PR(s) updated`)
}

function printMetrics(t: ResearchTracker): void {
  const s = t.stats
  console.log('Sentinel Security Research — metrics')
  console.log('')
  console.log(`  Repositorios auditados                  ${s.reposScanned}`)
  console.log(`  Pull Requests enviados                  ${s.prsSent}`)
  console.log(`  PRs aceptados (merged)                  ${s.prsMerged}`)
  console.log(`  PRs approved                            ${s.prsApproved}`)
  console.log(`  PRs changes requested                   ${s.prsChangesRequested}`)
  console.log(`  PRs rechazados/cerrados                 ${s.prsRejected}`)
  if (s.avgTimeToResponseDays !== undefined) console.log(`  Tiempo medio al primer comentario        ${s.avgTimeToResponseDays.toFixed(1)} días`)
  if (s.avgTimeToFirstReviewDays !== undefined) console.log(`  Tiempo medio a la primera review         ${s.avgTimeToFirstReviewDays.toFixed(1)} días`)
  if (s.avgTimeToMergeDays !== undefined) console.log(`  Tiempo medio al merge                    ${s.avgTimeToMergeDays.toFixed(1)} días`)
  console.log(`  Comentarios humanos totales             ${s.totalComments}`)
  console.log(`  Security Issues encontrados             ${s.securityIssuesFound}`)
  console.log(`  Security Issues corregidos              ${s.securityIssuesFixed}`)
  console.log(`  Best Practices encontradas              ${s.bestPracticesFound}`)
  console.log(`  Best Practices corregidas               ${s.bestPracticesFixed}`)
  console.log(`  False Positives confirmados             ${s.fpsConfirmed}`)
  console.log('')
  console.log('Historial')
  for (const repo of Object.keys(t.projects).sort()) {
    const p = t.projects[repo]
    const pr = p.pr
    const mark = pr?.status === 'merged' ? '✓' : pr?.status === 'approved' ? '▲' : pr?.status === 'changes_requested' ? '✎' : pr?.status === 'closed' ? '✗' : '…'
    console.log(`  ${mark} ${repo}` + (pr ? ` — PR #${pr.number} (${pr.status})` + (pr.notes?.length ? ` — ${pr.notes.join('; ')}` : '') : ' — auditado, sin PR'))
  }
}

function main(): void {
  const a = parseArgs(process.argv.slice(2))
  const t = loadTracker()

  if (a.markRepo) {
    if (!a.prNumber || !['merged', 'closed', 'opened', 'changes_requested', 'approved'].includes(a.state)) {
      console.error('[tracker] --mark requires --pr=N and --state=merged|closed|opened|changes_requested|approved'); process.exit(1)
    }
    recordOutcome(a.markRepo, a.prNumber, a.state, a.note || undefined, a.fp)
    console.log(`[tracker] recorded ${a.markRepo}#${a.prNumber} → ${a.state}${a.fp ? ` (${a.fp} FP(s))` : ''}${a.note ? ` (${a.note})` : ''}`)
    return
  }

  if (a.refresh) {
    void refreshAll(a.token).catch(err => { console.error(err); process.exit(1) })
    return
  }

  if (a.metrics) {
    printMetrics(t)
    return
  }

  if (a.show) {
    const stats = t.stats
    console.log(`Repos escaneados: ${stats.reposScanned}`)
    console.log(`PRs enviados: ${stats.prsSent} (open ${stats.prsOpen} · approved ${stats.prsApproved} · changes ${stats.prsChangesRequested} · merged ${stats.prsMerged} · closed/rejected ${stats.prsRejected})`)
    if (stats.avgTimeToResponseDays !== undefined) console.log(`Tiempo medio hasta respuesta: ${stats.avgTimeToResponseDays.toFixed(1)} días`)
    if (stats.avgTimeToFirstReviewDays !== undefined) console.log(`Tiempo medio hasta primera review: ${stats.avgTimeToFirstReviewDays.toFixed(1)} días`)
    if (stats.avgTimeToMergeDays !== undefined) console.log(`Tiempo medio hasta merge: ${stats.avgTimeToMergeDays.toFixed(1)} días`)
    console.log('')
    for (const repo of Object.keys(t.projects).sort()) {
      const p = t.projects[repo]
      const pr = p.pr
      console.log(`  ${repo}: ${p.securityIssues} issues / ${p.bestPractices} BP` +
        (pr ? ` → PR #${pr.number} ${pr.status}` + (pr.notes?.length ? ` (${pr.notes.join('; ')})` : '') : ' → audit done, no PR'))
    }
    return
  }

  console.error('[tracker] usage: --show | --metrics | --refresh [--token] | --mark=repo --pr=N --state=merged|closed|opened|changes_requested|approved [--note] [--fp=N]')
  process.exit(1)
}

main()
