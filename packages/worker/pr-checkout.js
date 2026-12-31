/**
 * PR checkout — the ONLY way the worker materializes a PR head for scanning.
 *
 * Decision Integrity: the check-run is labelled (and created) with the
 * webhook-time `pr_commit_sha`. The tree we analyze MUST be that exact commit.
 * A force-push between webhook and claim must never let a check-run on SHA A be
 * backed by evidence from SHA B.
 *
 * Contract:
 *   - `prCommitSha` is the recorded head_sha from the pull_request webhook.
 *   - We clone, fetch `pull/{pr}/head`, and verify the fetched HEAD.
 *   - If the branch head moved (force-push) we try to bind the EXACT recorded
 *     sha; if it is no longer available we fail CLOSED (ok:false) — we refuse to
 *     analyze a different tree and never conclude on mismatched evidence.
 */
export async function bindPrHead({ cloneDir, repoFullName, prNumber, prCommitSha, execFn }) {
  await execFn(`git clone --depth 50 https://github.com/${repoFullName} ${cloneDir}`);
  await execFn(`git fetch origin pull/${prNumber}/head:pr-branch`, { cwd: cloneDir });

  if (!prCommitSha) {
    await execFn(`git checkout pr-branch`, { cwd: cloneDir });
    const { stdout } = await execFn(`git rev-parse HEAD`, { cwd: cloneDir });
    return { ok: true, sha: stdout.trim(), message: null };
  }

  const { stdout: headRef } = await execFn(`git rev-parse pr-branch`, { cwd: cloneDir });
  if (headRef.trim() === prCommitSha) {
    await execFn(`git checkout pr-branch`, { cwd: cloneDir });
    return { ok: true, sha: prCommitSha, message: null };
  }

  try {
    await execFn(`git fetch origin ${prCommitSha}`, { cwd: cloneDir });
    await execFn(`git checkout ${prCommitSha}`, { cwd: cloneDir });
    return { ok: true, sha: prCommitSha, message: null };
  } catch (err) {
    return {
      ok: false,
      sha: null,
      message: `Commit mismatch: recorded pr_commit_sha ${prCommitSha} is no longer available (force-push?). Refusing to analyze a different tree.`,
    };
  }
}
