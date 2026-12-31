/**
 * Local Security Research tracker (Fase D data source) — PRIVATE.
 *
 * This data feeds the future "Security Research" page on the Sentinel website
 * (projects, findings, PR status) plus the acceptance/outcome statistics used to
 * refine recommendation quality. It lives OUTSIDE this repository on purpose:
 *   %USERPROFILE%\.sentinel\research-tracker.json   (see trackerDir())
 * and must NEVER be committed. See AGENTS.md "Sentinel Security Research".
 */

import { homedir } from 'os'
import { mkdirSync, readFileSync, writeFileSync } from 'fs'
import { join } from 'path'

export type PrStatus = 'opened' | 'changes_requested' | 'approved' | 'merged' | 'closed'

export interface TrackerPr {
  number: number
  url: string
  title: string
  status: PrStatus
  createdAt: string
  mergedAt?: string
  firstResponseAt?: string
  firstReviewAt?: string
  /** Total human comments (issue + review comments + reviews). */
  commentsCount?: number
  /** Maintainer-confirmed false positives in this PR (training data). */
  confirmedFps?: number
  /** Maintainer reactions — training data for acceptance estimates. */
  notes?: string[]
}

export interface TrackerProject {
  repo: string
  lastScan: string
  branch: string
  filesScanned: number
  securityIssues: number
  bestPractices: number
  informational: number
  patchesGenerated: number
  outputDir: string
  pr?: TrackerPr
}

export interface TrackerStats {
  reposScanned: number
  prsSent: number
  prsOpen: number
  prsMerged: number
  prsClosed: number
  prsRejected: number
  prsChangesRequested: number
  prsApproved: number
  securityIssuesFound: number
  bestPracticesFound: number
  securityIssuesFixed: number
  bestPracticesFixed: number
  fpsConfirmed: number
  totalComments: number
  avgTimeToMergeDays?: number
  avgTimeToResponseDays?: number
  avgTimeToFirstReviewDays?: number
}

export interface ResearchTracker {
  version: 1
  updatedAt: string
  stats: TrackerStats
  projects: Record<string, TrackerProject>
}

export function trackerDir(): string {
  return join(homedir(), '.sentinel')
}

export function trackerPath(): string {
  return join(trackerDir(), 'research-tracker.json')
}

export function tablePath(): string {
  return join(trackerDir(), 'research-table.md')
}

export function loadTracker(): ResearchTracker {
  try {
    const raw = readFileSync(trackerPath(), 'utf8')
    const parsed = JSON.parse(raw) as ResearchTracker
    if (parsed.version === 1 && parsed.projects) {
      if (!parsed.stats) parsed.stats = computeStats(parsed)
      return parsed
    }
  } catch { /* fresh tracker */ }
  return { version: 1, updatedAt: new Date().toISOString(), stats: emptyStats(), projects: {} }
}

function emptyStats(): TrackerStats {
  return {
    reposScanned: 0, prsSent: 0, prsOpen: 0, prsMerged: 0, prsClosed: 0, prsRejected: 0,
    prsChangesRequested: 0, prsApproved: 0, totalComments: 0,
    securityIssuesFound: 0, bestPracticesFound: 0, securityIssuesFixed: 0, bestPracticesFixed: 0,
    fpsConfirmed: 0,
  }
}

export function computeStats(t: ResearchTracker): TrackerStats {
  const projects = Object.values(t.projects)
  const prs = projects.map(p => p.pr).filter((p): p is TrackerPr => !!p)
  const merged = prs.filter(p => p.status === 'merged')
  const closed = prs.filter(p => p.status === 'closed')
  const open = prs.filter(p => p.status === 'opened')
  const mergeTimes = merged
    .map(p => p.mergedAt && p.createdAt ? (new Date(p.mergedAt).getTime() - new Date(p.createdAt).getTime()) : null)
    .filter((x): x is number => x !== null)
  const responseTimes = prs
    .map(p => p.firstResponseAt && p.createdAt ? (new Date(p.firstResponseAt).getTime() - new Date(p.createdAt).getTime()) : null)
    .filter((x): x is number => x !== null)
  const reviewTimes = prs
    .map(p => p.firstReviewAt && p.createdAt ? (new Date(p.firstReviewAt).getTime() - new Date(p.createdAt).getTime()) : null)
    .filter((x): x is number => x !== null)
  const mergedProjects = projects.filter(p => p.pr?.status === 'merged')
  return {
    reposScanned: projects.length,
    prsSent: prs.length,
    prsOpen: open.length,
    prsMerged: merged.length,
    prsClosed: closed.length,
    prsRejected: closed.length,
    prsChangesRequested: prs.filter(p => p.status === 'changes_requested').length,
    prsApproved: prs.filter(p => p.status === 'approved').length,
    securityIssuesFound: projects.reduce((a, p) => a + (p.securityIssues || 0), 0),
    bestPracticesFound: projects.reduce((a, p) => a + (p.bestPractices || 0), 0),
    securityIssuesFixed: mergedProjects.reduce((a, p) => a + (p.securityIssues || 0), 0),
    bestPracticesFixed: mergedProjects.reduce((a, p) => a + (p.bestPractices || 0), 0),
    fpsConfirmed: prs.reduce((a, p) => a + (p.confirmedFps || 0), 0),
    totalComments: prs.reduce((a, p) => a + (p.commentsCount || 0), 0),
    avgTimeToMergeDays: mergeTimes.length ? avg(mergeTimes) / 86400000 : undefined,
    avgTimeToResponseDays: responseTimes.length ? avg(responseTimes) / 86400000 : undefined,
    avgTimeToFirstReviewDays: reviewTimes.length ? avg(reviewTimes) / 86400000 : undefined,
  }
}

function avg(nums: number[]): number {
  return nums.reduce((a, b) => a + b, 0) / nums.length
}

export function saveTracker(t: ResearchTracker): void {
  mkdirSync(trackerDir(), { recursive: true })
  t.stats = computeStats(t)
  t.updatedAt = new Date().toISOString()
  writeFileSync(trackerPath(), JSON.stringify(t, null, 2) + '\n', 'utf8')
  writeFileSync(tablePath(), renderTable(t), 'utf8')
}

/** Upsert the scan result for one repo (preserves PR info across rescans). */
export function recordScan(p: TrackerProject): void {
  const t = loadTracker()
  const prev = t.projects[p.repo]
  if (prev?.pr && !p.pr) p.pr = prev.pr
  t.projects[p.repo] = p
  saveTracker(t)
}

/** Attach / update PR info for a repo. */
export function recordPr(repo: string, pr: TrackerPr): void {
  const t = loadTracker()
  const p = t.projects[repo]
  if (!p) {
    t.projects[repo] = {
      repo, lastScan: new Date().toISOString(), branch: '', filesScanned: 0,
      securityIssues: 0, bestPractices: 0, informational: 0, patchesGenerated: 0,
      outputDir: '', pr,
    }
  } else {
    p.pr = pr
  }
  saveTracker(t)
}

/** Manual outcome recording (maintainer reaction as training data). */
export function recordOutcome(repo: string, prNumber: number, status: PrStatus, note?: string, fpCount = 0): void {
  const t = loadTracker()
  const p = t.projects[repo]
  if (!p?.pr) return
  if (p.pr.number !== prNumber) return
  p.pr.status = status
  if (status === 'merged') p.pr.mergedAt = p.pr.mergedAt || new Date().toISOString()
  if (fpCount > 0) p.pr.confirmedFps = (p.pr.confirmedFps || 0) + fpCount
  if (note) {
    p.pr.notes = p.pr.notes || []
    p.pr.notes.push(note)
  }
  saveTracker(t)
}

/** Auto-refresh from GitHub: state, mergedAt, firstResponseAt, firstReviewAt, comments, title. Returns changed PRs. */
export function updatePrFromGitHub(repo: string, pr: TrackerPr, data: {
  state: PrStatus
  mergedAt?: string | null
  firstResponseAt?: string | null
  firstReviewAt?: string | null
  commentsCount?: number | null
  title?: string | null
}): boolean {
  const t = loadTracker()
  const p = t.projects[repo]
  if (!p?.pr || p.pr.number !== pr.number) return false
  let changed = false
  if (data.state && p.pr.status !== data.state) {
    p.pr.status = data.state
    changed = true
  }
  if (typeof data.title === 'string' && data.title !== p.pr.title) {
    p.pr.title = data.title
    changed = true
  }
  if (data.commentsCount !== undefined && data.commentsCount !== null && p.pr.commentsCount !== data.commentsCount) {
    p.pr.commentsCount = data.commentsCount
    changed = true
  }
  if (data.mergedAt) {
    p.pr.mergedAt = data.mergedAt
    changed = true
  }
  if (data.firstResponseAt !== undefined) {
    if (data.firstResponseAt === null) {
      if (p.pr.firstResponseAt !== undefined) {
        p.pr.firstResponseAt = undefined
        changed = true
      }
    } else if (!p.pr.firstResponseAt || data.firstResponseAt < p.pr.firstResponseAt) {
      p.pr.firstResponseAt = data.firstResponseAt
      changed = true
    }
  }
  if (data.firstReviewAt !== undefined) {
    if (data.firstReviewAt === null) {
      if (p.pr.firstReviewAt !== undefined) {
        p.pr.firstReviewAt = undefined
        changed = true
      }
    } else if (!p.pr.firstReviewAt || data.firstReviewAt < p.pr.firstReviewAt) {
      p.pr.firstReviewAt = data.firstReviewAt
      changed = true
    }
  }
  if (changed) saveTracker(t)
  return changed
}

export function renderTable(t: ResearchTracker): string {
  const rows: string[] = []
  rows.push('# Sentinel Security Research — local tracker')
  rows.push('')
  rows.push('> PRIVATE. This file is generated locally and must never be committed or published.')
  rows.push(`> Updated: ${t.updatedAt}`)
  rows.push('')
  rows.push('## Stats')
  rows.push('')
  rows.push(`- Repos escaneados: ${t.stats.reposScanned}`)
  rows.push(`- PRs enviados: ${t.stats.prsSent}`)
  rows.push(`- PRs abiertos: ${t.stats.prsOpen}`)
  rows.push(`- PRs changes requested: ${t.stats.prsChangesRequested}`)
  rows.push(`- PRs approved: ${t.stats.prsApproved}`)
  rows.push(`- PRs merged: ${t.stats.prsMerged}`)
  rows.push(`- PRs rechazados/cerrados: ${t.stats.prsRejected}`)
  rows.push(`- Security Issues encontrados: ${t.stats.securityIssuesFound}`)
  rows.push(`- Best Practices encontradas: ${t.stats.bestPracticesFound}`)
  rows.push(`- Security Issues corregidos (PRs merged): ${t.stats.securityIssuesFixed}`)
  rows.push(`- Best Practices corregidas (PRs merged): ${t.stats.bestPracticesFixed}`)
  rows.push(`- FPs confirmados por mantenedores: ${t.stats.fpsConfirmed}`)
  rows.push(`- Comentarios humanos totales: ${t.stats.totalComments}`)
  if (t.stats.avgTimeToMergeDays !== undefined) rows.push(`- Tiempo medio hasta merge: ${t.stats.avgTimeToMergeDays.toFixed(1)} días`)
  if (t.stats.avgTimeToResponseDays !== undefined) rows.push(`- Tiempo medio hasta respuesta: ${t.stats.avgTimeToResponseDays.toFixed(1)} días`)
  if (t.stats.avgTimeToFirstReviewDays !== undefined) rows.push(`- Tiempo medio hasta primera review: ${t.stats.avgTimeToFirstReviewDays.toFixed(1)} días`)
  rows.push('')
  rows.push('## Projects')
  rows.push('')
  rows.push('| Proyecto | Hallazgo | Estado |')
  rows.push('| --- | --- | --- |')
  const repos = Object.keys(t.projects).sort()
  for (const repo of repos) {
    const p = t.projects[repo]
    const finding = p.securityIssues > 0
      ? `${p.securityIssues} issue(s)`
      : p.bestPractices > 0
        ? `${p.bestPractices} best practice(s)`
        : '0 issues'
    const status = p.pr
      ? `PR #${p.pr.number} ${p.pr.status} ([link](${p.pr.url}))${p.pr.notes?.length ? ` — ${p.pr.notes.join('; ')}` : ''}`
      : 'Audit completed (no PR yet)'
    rows.push(`| ${repo} | ${finding} | ${status} |`)
  }
  rows.push('')
  return rows.join('\n')
}
