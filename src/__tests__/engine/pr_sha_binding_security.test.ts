/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * B1 regression — SHA↔checkout binding (Decision Integrity).
 *
 * Exploit scenario: webhook records the PR head at SHA A and the worker creates
 * a check-run labelled with head_sha A. Before the worker claims the job, the
 * PR is force-pushed so `pull/{n}/head` now points at SHA B (attacker cleanup).
 * The worker clones the branch tip, checks out B, scans B, and concludes the
 * check-run on SHA A with evidence from SHA B — a conclusion about a commit the
 * check-run was never labelled for.
 *
 * Safe properties (enforced by `bindPrHead`, the only PR materialization path):
 *   - the analyzed tree is ALWAYS the recorded pr_commit_sha, or
 *   - the job fails CLOSED with a mismatch message (no analysis of B, no
 *     conclusion posted on a mismatched check-run).
 *
 * Regression of exploit-probe B1.
 */
import { describe, it, expect, vi } from 'vitest';
import { bindPrHead } from '../../../packages/worker/pr-checkout.js';

const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);
const SHA_C = 'c'.repeat(40);

interface MockExec {
  calls: { command: string; options: any }[];
  revParsePrBranch: string;
  revParseHead: string;
  fetchOldSha: boolean;
}

function makeExec(cfg: Partial<MockExec> = {}) {
  const state: MockExec = {
    calls: [],
    revParsePrBranch: SHA_B,
    revParseHead: SHA_C,
    fetchOldSha: false,
    ...cfg,
  };
  const execFn = vi.fn(async (command: string, options: any) => {
    state.calls.push({ command, options });
    if (command.startsWith('git rev-parse pr-branch')) return { stdout: state.revParsePrBranch + '\n' };
    if (command.startsWith('git rev-parse HEAD')) return { stdout: state.revParseHead + '\n' };
    if (command.startsWith('git fetch origin ' + SHA_A)) {
      if (!state.fetchOldSha) throw new Error('fatal: couldn\'t find remote ref ' + SHA_A);
      return { stdout: '' };
    }
    if (command.startsWith('git fetch origin pull/')) return { stdout: '' };
    if (command.startsWith('git clone')) return { stdout: '' };
    if (command.startsWith('git checkout')) return { stdout: '' };
    throw new Error('unexpected command: ' + command);
  });
  return { execFn, state };
}

function ran(execFn: ReturnType<typeof vi.fn>, prefix: string): boolean {
  return execFn.mock.calls.some((c) => String(c[0]).startsWith(prefix));
}

describe('B1 regression: analyzed tree must equal recorded pr_commit_sha', () => {
  it('fails CLOSED when the recorded SHA is gone after force-push (no analysis of the moved head)', async () => {
    const { execFn, state } = makeExec({ revParsePrBranch: SHA_B, fetchOldSha: false });
    const result = await bindPrHead({
      cloneDir: '/tmp/x',
      repoFullName: 'victim/repo',
      prNumber: 7,
      prCommitSha: SHA_A,
      execFn,
    });

    expect(result.ok).toBe(false);
    expect(result.message).toContain(SHA_A);
    expect(ran(execFn, 'git checkout pr-branch')).toBe(false);
    expect(state.calls.some((c) => c.command.includes(SHA_B))).toBe(false);
    expect(result.sha).toBeNull();
  });

  it('binds the EXACT recorded SHA when it is still fetchable after force-push', async () => {
    const { execFn, state } = makeExec({ revParsePrBranch: SHA_B, fetchOldSha: true });
    const result = await bindPrHead({
      cloneDir: '/tmp/x',
      repoFullName: 'victim/repo',
      prNumber: 7,
      prCommitSha: SHA_A,
      execFn,
    });

    expect(result.ok).toBe(true);
    expect(result.sha).toBe(SHA_A);
    expect(ran(execFn, `git checkout ${SHA_A}`)).toBe(true);
    expect(ran(execFn, 'git checkout pr-branch')).toBe(false);
    expect(state.calls.some((c) => c.command.includes(SHA_B))).toBe(false);
  });

  it('checks out the branch head normally when it still equals the recorded SHA', async () => {
    const { execFn } = makeExec({ revParsePrBranch: SHA_A });
    const result = await bindPrHead({
      cloneDir: '/tmp/x',
      repoFullName: 'victim/repo',
      prNumber: 7,
      prCommitSha: SHA_A,
      execFn,
    });

    expect(result.ok).toBe(true);
    expect(result.sha).toBe(SHA_A);
    expect(ran(execFn, 'git checkout pr-branch')).toBe(true);
  });

  it('legacy jobs without pr_commit_sha report the checked-out HEAD', async () => {
    const { execFn } = makeExec({ revParseHead: SHA_C });
    const result = await bindPrHead({
      cloneDir: '/tmp/x',
      repoFullName: 'victim/repo',
      prNumber: 7,
      prCommitSha: null,
      execFn,
    });

    expect(result.ok).toBe(true);
    expect(result.sha).toBe(SHA_C);
    expect(ran(execFn, 'git checkout pr-branch')).toBe(true);
  });

  it('INVARIANT: any ok result resolves exactly to the recorded SHA', async () => {
    for (const cfg of [
      { revParsePrBranch: SHA_A },
      { revParsePrBranch: SHA_B, fetchOldSha: true },
    ]) {
      const { execFn } = makeExec(cfg);
      const result = await bindPrHead({
        cloneDir: '/tmp/x',
        repoFullName: 'victim/repo',
        prNumber: 7,
        prCommitSha: SHA_A,
        execFn,
      });
      expect(result.ok).toBe(true);
      expect(result.sha).toBe(SHA_A);
    }
  });
});
