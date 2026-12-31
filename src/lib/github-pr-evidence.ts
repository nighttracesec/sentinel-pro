export interface GitHubPrEvidence {
  schemaVersion: 1;
  source: 'github';
  fetchedAt: string;
  commitSha: string;
  availability: 'available' | 'partial' | 'unavailable';
  unavailableSources: string[];
  checks: Array<{
    name: string;
    status: string;
    conclusion: string | null;
    detailsUrl: string | null;
    annotations: Array<{ path: string; line: number | null; level: string; message: string }>;
  }>;
  codeScanningAlerts: Array<{
    number: number;
    rule: string;
    severity: string | null;
    state: string;
    htmlUrl: string | null;
    locations: Array<{ path: string; line: number | null }>;
  }>;
}

export interface GitHubSentinelCorrelation {
  source: 'presentation_only';
  status: 'MATCHES_FOUND' | 'NO_MATCHES' | 'NO_SENTINEL_FINDINGS';
  matches: Array<{ githubSource: 'check_annotation' | 'code_scanning_alert'; githubLabel: string; path: string; sentinelFindingIndex: number }>;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {};
}

function safeText(value: unknown, max = 500): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\r\n\t]+/g, ' ')
    .replace(/\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [REDACTED]')
    .replace(/\b(token|secret|password|api[_-]?key)\b(\s*[:=]\s*)[^\s,;]+/gi, '$1$2[REDACTED]')
    .slice(0, max);
}

function safePath(value: unknown): string {
  return safeText(value, 300).replace(/^\/+/, '');
}

async function githubJson<T>(url: string, token: string): Promise<T> {
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
    signal: AbortSignal.timeout(7000),
  });
  if (!response.ok) throw new Error(`GitHub API ${response.status}`);
  return response.json() as Promise<T>;
}

/** Collects bounded, structured GitHub evidence. It never fetches workflow logs or secret values. */
export async function collectGitHubPrEvidence(repo: string, prNumber: number, sha: string, token?: string): Promise<GitHubPrEvidence> {
  const evidence: GitHubPrEvidence = {
    schemaVersion: 1, source: 'github', fetchedAt: new Date().toISOString(), commitSha: sha,
    availability: 'unavailable', unavailableSources: [], checks: [], codeScanningAlerts: [],
  };
  if (!token) {
    evidence.unavailableSources.push('check_runs', 'code_scanning_alerts');
    return evidence;
  }
  const base = `https://api.github.com/repos/${repo}`;
  const [checksResult, alertsResult] = await Promise.allSettled([
    githubJson<{ check_runs?: unknown[] }>(`${base}/commits/${encodeURIComponent(sha)}/check-runs?per_page=100`, token),
    githubJson<unknown[]>(`${base}/code-scanning/alerts?ref=${encodeURIComponent(`refs/pull/${prNumber}/head`)}&state=open&per_page=100`, token),
  ]);
  if (checksResult.status === 'rejected') evidence.unavailableSources.push('check_runs');
  else {
    const runs = Array.isArray(checksResult.value.check_runs) ? checksResult.value.check_runs.slice(0, 25) : [];
    evidence.checks = await Promise.all(runs.map(async (raw) => {
      const run = asRecord(raw);
      let annotations: GitHubPrEvidence['checks'][number]['annotations'] = [];
      const id = run.id;
      if (typeof id === 'number' && asRecord(run.output).annotations_count && run.conclusion === 'failure') {
        try {
          const rows = await githubJson<unknown[]>(`${base}/check-runs/${id}/annotations?per_page=25`, token);
          annotations = (Array.isArray(rows) ? rows.slice(0, 25) : []).map((item) => {
            const a = asRecord(item);
            return { path: safePath(a.path), line: typeof a.start_line === 'number' ? a.start_line : null, level: safeText(a.annotation_level, 30), message: safeText(a.message) };
          });
        } catch { /* Check summary remains usable when annotation access is denied. */ }
      }
      return { name: safeText(run.name, 120) || 'Check', status: safeText(run.status, 30), conclusion: typeof run.conclusion === 'string' ? safeText(run.conclusion, 30) : null, detailsUrl: typeof run.html_url === 'string' ? run.html_url : null, annotations };
    }));
  }
  if (alertsResult.status === 'rejected') evidence.unavailableSources.push('code_scanning_alerts');
  else {
    evidence.codeScanningAlerts = (Array.isArray(alertsResult.value) ? alertsResult.value.slice(0, 100) : []).map((raw) => {
      const alert = asRecord(raw), rule = asRecord(alert.rule), instance = asRecord(asRecord(alert.most_recent_instance).location);
      const locations = [instance].filter((x) => Object.keys(x).length).map((x) => ({ path: safePath(x.path), line: typeof x.start_line === 'number' ? x.start_line : null }));
      return { number: typeof alert.number === 'number' ? alert.number : 0, rule: safeText(rule.id, 120) || 'Code scanning alert', severity: typeof rule.severity === 'string' ? safeText(rule.severity, 30) : null, state: safeText(alert.state, 30), htmlUrl: typeof alert.html_url === 'string' ? alert.html_url : null, locations };
    });
  }
  const successes = Number(checksResult.status === 'fulfilled') + Number(alertsResult.status === 'fulfilled');
  evidence.availability = successes === 2 ? 'available' : successes === 1 ? 'partial' : 'unavailable';
  return evidence;
}

/** Explain same-file overlap for the UI only; never call this from scanner/scoring code. */
export function correlateGitHubEvidenceForDisplay(evidence: GitHubPrEvidence, findings: unknown[]): GitHubSentinelCorrelation {
  if (!findings.length) return { source: 'presentation_only', status: 'NO_SENTINEL_FINDINGS', matches: [] };
  const matches: GitHubSentinelCorrelation['matches'] = [];
  const addMatch = (path: string, label: string, source: GitHubSentinelCorrelation['matches'][number]['githubSource']) => {
    if (!path) return;
    findings.forEach((raw, sentinelFindingIndex) => {
      const finding = asRecord(raw);
      const sentinelPath = safePath(finding.file ?? finding._file);
      if (sentinelPath && sentinelPath.toLowerCase() === path.toLowerCase()) matches.push({ githubSource: source, githubLabel: label, path, sentinelFindingIndex });
    });
  };
  for (const check of evidence.checks) for (const annotation of check.annotations) addMatch(annotation.path, check.name, 'check_annotation');
  for (const alert of evidence.codeScanningAlerts) for (const location of alert.locations) addMatch(location.path, alert.rule, 'code_scanning_alert');
  return { source: 'presentation_only', status: matches.length ? 'MATCHES_FOUND' : 'NO_MATCHES', matches };
}
