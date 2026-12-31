import { describe, expect, it } from 'vitest';
import { correlateGitHubEvidenceForDisplay, type GitHubPrEvidence } from './github-pr-evidence';

const baseEvidence: GitHubPrEvidence = {
  schemaVersion: 1,
  source: 'github',
  fetchedAt: '2026-10-25T00:00:00.000Z',
  commitSha: 'abc123',
  availability: 'available',
  unavailableSources: [],
  checks: [{ name: 'CodeQL', status: 'completed', conclusion: 'failure', detailsUrl: null, annotations: [{ path: 'src/auth.ts', line: 12, level: 'failure', message: 'unsafe input' }] }],
  codeScanningAlerts: [],
};

describe('GitHub PR evidence display correlation', () => {
  it('keeps GitHub evidence visible when Sentinel has no findings', () => {
    expect(correlateGitHubEvidenceForDisplay(baseEvidence, [])).toEqual({
      source: 'presentation_only', status: 'NO_SENTINEL_FINDINGS', matches: [],
    });
    expect(baseEvidence.checks).toHaveLength(1);
  });

  it('reports same-file overlap without changing the supplied findings', () => {
    const findings = [{ file: 'src/auth.ts', type: 'TEST_RULE' }];
    const before = JSON.stringify(findings);
    const correlation = correlateGitHubEvidenceForDisplay(baseEvidence, findings);
    expect(correlation.status).toBe('MATCHES_FOUND');
    expect(correlation.matches[0]).toMatchObject({ path: 'src/auth.ts', sentinelFindingIndex: 0 });
    expect(JSON.stringify(findings)).toBe(before);
  });

  it('does not infer a correlation from matching words in different files', () => {
    expect(correlateGitHubEvidenceForDisplay(baseEvidence, [{ file: 'src/other.ts' }]).status).toBe('NO_MATCHES');
  });
});
