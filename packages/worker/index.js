import express from "express";
import cors from "cors";
import { exec } from "child_process";
import { promisify } from "util";
import { createRequire } from "module";
import fs from "fs";
import crypto from "crypto";

const require = createRequire(import.meta.url);
const execAsync = promisify(exec);

const { SupabaseJobQueue } = require('./queue/job-queue.cjs');
const {
  formatCheckRunInProgress,
  formatCheckRunQueued,
  formatCheckRunFailed,
} = require('./check-run-formatter.js');
const {
  checkRunOutcomeForCompletion,
  checkRunOutcomeForError,
} = require('./outcome.js');
const {
  createCheckRun: ghCreateCheckRun,
  updateCheckRun: ghUpdateCheckRun,
} = require('./github-check-run.cjs');
const { resolveBillingContext } = require('./billing-context.cjs');
const { isScanEnabled, isSafeRepoName, isSafePrNumber } = require('./plan-gate.js');
const { bindPrHead } = require('./pr-checkout.js');
const { RepositoryScanQueue } = require('./queue/repository-scan-queue.js');
const { processRepositoryScan } = require('./repository-scan-processor.js');
const { extractArchive } = require('./core/intake/secure-archive.js');
const { assertServiceRoleKey } = require('./require-service-role.js');

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !supabaseKey) {
  console.error("FATAL: Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY");
  process.exit(1);
}

// Refuse to run blind.
//
// Every queue this worker owns is gated on RLS: repository_scans has no
// anon/authenticated policy, so only a role that bypasses RLS can see the
// pending rows, and claim/heartbeat/complete/recover are revoked from PUBLIC.
// A key that is present but is not the service role therefore produces a
// worker that boots healthy, connects Realtime, reports "no pending jobs
// found", and then silently discards every scan it is handed — the only
// symptom being scans stuck in PENDING.
//
// That misconfiguration went unnoticed for a long time because a missing key
// fails loudly and a wrong one does not. Verify the role locally, before any
// client is created, so the deployment fails at boot with a precise message
// instead of degrading into a no-op worker.
const keyInfo = assertServiceRoleKey(supabaseKey);
console.log(`[SUPABASE] worker key accepted (kind=${keyInfo.kind}, role=${keyInfo.role})`);

const queue = new SupabaseJobQueue(supabaseUrl, supabaseKey);

const repositoryQueue = new RepositoryScanQueue(supabaseUrl, supabaseKey);
const repositoryScanDeps = {
  queue: repositoryQueue,
  extractArchive,
  scanDirectory: (dir, repoHash, depth, options) =>
    require('./scan-bridge.cjs').scanDirectory(dir, repoHash, depth, options),
};
const runRepositoryScan = () =>
  processRepositoryScan(repositoryScanDeps).catch((err) => {
    console.error('[REPO-SCAN] unhandled error:', err);
  });

const app = express();
const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000,http://localhost:3001').split(',');
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
}));
app.use(express.json());

app.get("/", (req, res) => {
  res.send("Sentinel Engine: ONLINE & LISTENING");
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", uptime: process.uptime() });
});

function hasCheckRunCapability(job) {
  return !!(job.installation_id && job.pr_commit_sha && process.env.GITHUB_APP_ID && process.env.GITHUB_APP_PRIVATE_KEY);
}

async function ensureCheckRun(job) {
  if (!hasCheckRunCapability(job)) return null;

  let checkRunId = job.metadata?.check_run_id || null;

  if (!checkRunId) {
    const queuedOutput = formatCheckRunQueued(job);
    try {
      const cr = await ghCreateCheckRun(job.installation_id, job.repo_full_name, job.pr_commit_sha, 'Sentinel Cloud', {
        status: 'queued',
        output: {
          title: queuedOutput.title,
          summary: queuedOutput.summary,
          text: queuedOutput.text,
        },
      });
      checkRunId = cr.id;
      await queue.updateMetadata(job.id, { check_run_id: cr.id });
      job.metadata = { ...job.metadata, check_run_id: cr.id };
      console.log(`[JOB ${job.id}] Check Run created: #${cr.id} (queued)`);
    } catch (err) {
      console.error(`[JOB ${job.id}] Failed to create Check Run:`, err.message);
      return null;
    }
  }

  return checkRunId;
}

async function updateCheckRunStatus(job, checkRunId, formatterFn, status, extraMeta) {
  if (!checkRunId) return;
  const output = formatterFn(job);
  try {
    await ghUpdateCheckRun(job.installation_id, job.repo_full_name, checkRunId, {
      status,
      conclusion: output.conclusion,
      output: {
        title: output.title,
        summary: output.summary,
        text: output.text,
      },
    });
    if (extraMeta) {
      await queue.updateMetadata(job.id, extraMeta);
    }
    console.log(`[JOB ${job.id}] Check Run #${checkRunId} updated: ${status}`);
  } catch (err) {
    console.error(`[JOB ${job.id}] Failed to update Check Run #${checkRunId}:`, err.message);
  }
}

async function processJob() {
  const job = await queue.dequeue();
  if (!job) return false;

  if (!isSafeRepoName(job.repo_full_name) || !isSafePrNumber(job.pr_number)) {
    console.error(`[JOB ${job.id}] Rejecting job with malformed repo_full_name or pr_number:`, job.repo_full_name, job.pr_number);
    await queue.fail(job.id, 'Invalid repository reference.');
    return true;
  }

  const startTime = Date.now();
  const logPrefix = `[JOB ${job.id}]`;
  let heartbeatInterval = null;

  try {
    console.log(`${logPrefix} Processing ${job.repo_full_name}...`);

    // GitHub App jobs must have an installation_id
    if (job.user_id === 'github-app' && !job.installation_id) {
      console.error(`${logPrefix} GitHub App job missing installation_id. Failing.`);
      await queue.fail(job.id, 'Missing installation_id — cannot resolve billing plan.');
      return true;
    }

    const { tier } = await resolveBillingContext(queue, job);

    // BASELINE scans are always free. PR scans require a recognized paid plan.
    const scanDisabled = !isScanEnabled(tier, job.scan_type);

    if (scanDisabled) {
      console.log(`${logPrefix} Tier ${tier} does not include PR scans. Skipping.`);
      await queue.fail(job.id, 'Your plan does not include PR scans. Upgrade to ENTERPRISE.');
      return true;
    }

    const checkRunId = await ensureCheckRun(job);

    if (checkRunId) {
      await updateCheckRunStatus(job, checkRunId, formatCheckRunInProgress, 'in_progress');
    }

    await queue.heartbeat(job.id);

    const heartbeatInterval = setInterval(() => {
      queue.heartbeat(job.id).catch(err => {
        console.error(`${logPrefix} Heartbeat failed:`, err.message);
      });
    }, 30000);

    const tmpDir = `/tmp/repo_${job.id}`;
    console.log(`${logPrefix} Cloning repository ${job.repo_full_name}...`);
    const cloneDir = fs.existsSync('/tmp') ? tmpDir : `./tmp_repo_${job.id}`;

    let authorFetch = Promise.resolve(null);
    const { getInstallationToken } = require('./github-check-run.cjs');

    if (job.pr_number && job.installation_id) {
      const token = await getInstallationToken(job.installation_id);
      if (token) {
        authorFetch = fetchAuthorInfo(job.repo_full_name, job.pr_number, token);
      }
    }

    try {
      if (job.pr_number) {
        const bind = await bindPrHead({
          cloneDir,
          repoFullName: job.repo_full_name,
          prNumber: job.pr_number,
          prCommitSha: job.pr_commit_sha,
          execFn: execAsync,
        });
        if (!bind.ok) {
          clearInterval(heartbeatInterval);
          console.error(`${logPrefix} ${bind.message}`);
          await queue.fail(job.id, bind.message);
          if (checkRunId) {
            await updateCheckRunStatus(job, checkRunId, (j) => formatCheckRunFailed(j, bind.message), 'completed');
          }
          return true;
        }
        console.log(`${logPrefix} Checked out PR #${job.pr_number} at ${bind.sha}`);

        const { stdout: diffStat } = await execAsync(`git diff --shortstat origin/main...HEAD`, { cwd: cloneDir }).catch(() => ({ stdout: '' }));
        job.metadata = { ...job.metadata, diff_stats: diffStat.trim() };

        const { stdout: largeLines } = await execAsync(`git diff origin/main...HEAD | grep "^+" | awk 'length > 35000' | wc -l`, { cwd: cloneDir }).catch(() => ({ stdout: '0' }));
        job.metadata = { ...job.metadata, large_lines_detected: parseInt(largeLines.trim()) || 0 };
      } else {
        await execAsync(`git clone --depth 1 https://github.com/${job.repo_full_name} ${cloneDir}`);
      }
    } catch (cloneErr) {
      clearInterval(heartbeatInterval);
      console.error(`${logPrefix} Clone failed:`, cloneErr.message);
      throw new Error(`Failed to clone repository: ${cloneErr.message}`);
    }

    const authorInfo = await authorFetch;

    const scanType = job.scan_type || (job.metadata?.action === 'BASELINE_RADIOGRAPHY' ? 'BASELINE' : 'PR');
    console.log(`${logPrefix} Starting ${scanType} scan on ${cloneDir}...`);

    const bridge = require('./scan-bridge.cjs');
    const scanResults = await bridge.scanDirectory(cloneDir, job.repo_hash, 5, {
      mode: 'cloud',
      profile: 'DEFAULT',
      scanType: scanType,
    });

    scanResults.execution_time_ms = Date.now() - startTime;

    const vulnerabilitiesFound = scanResults.threats || 0;
    const riskScore = scanResults.riskScore || 0;
    const topAlerts = scanResults.rawAlerts ? scanResults.rawAlerts.slice(0, 50) : [];

    console.log(`${logPrefix} Cleaning up ${cloneDir}...`);
    try {
      fs.rmSync(cloneDir, { recursive: true, force: true });
    } catch (e) {
      console.error(`${logPrefix} Warning: Could not delete temp dir:`, e);
    }

    const eventHash = `evt_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const { error: insertError } = await queue.supabase
      .from('intelligence_events')
      .insert({
        user_id: job.user_id,
        repo_hash: job.repo_hash || 'unknown',
        event_hash: eventHash,
        category: 'FORENSIC_SCAN',
        pattern: 'core_ast_scan',
        risk_score: riskScore,
        confidence: 0.98,
        is_baseline: scanType === 'BASELINE',
        origin: scanType,
        metadata: {
          filesScanned: scanResults.filesScanned,
          verdict: scanResults.verdict,
          topAlerts: topAlerts,
          author: authorInfo,
          diff_stats: job.metadata?.diff_stats,
          large_lines: job.metadata?.large_lines_detected,
          github_repo_url: `https://github.com/${job.repo_full_name}`,
        },
      });

    if (insertError) {
      console.error(`${logPrefix} Failed to insert telemetry:`, insertError);
    }

    if (scanType === 'BASELINE') {
      console.log(`${logPrefix} Finalizing BASELINE. Updating repository risk level...`);
      await queue.supabase
        .from('repositories')
        .update({
          baseline_risk: riskScore,
          baseline_breakdown: {
            verdict: scanResults.verdict,
            files_scanned: scanResults.filesScanned,
            findings: vulnerabilitiesFound,
            scanned_at: new Date().toISOString(),
          },
        })
        .eq('id', job.repo_hash);
    }

    const executionTime = Date.now() - startTime;
    const completionWon = await queue.complete(job.id, {
      status: 'COMPLETED',
      metadata: {
        ...job.metadata,
        vulnerabilities: vulnerabilitiesFound,
        execution_time_ms: executionTime,
        risk_score: riskScore,
        verdict: scanResults.verdict,
        topAlerts: topAlerts,
        filesScanned: scanResults.filesScanned,
        large_lines: job.metadata?.large_lines_detected || 0,
        scan_type: scanType,
      },
    }, job.metadata?.worker_lease);

    if (checkRunId) {
      // G3-B/G3-A: only the worker that WON the completion transition may
      // publish a verdict. If we lost (cancelled / lease reassigned), close the
      // check-run as cancelled — never publish this scan's verdict.
      const outcome = checkRunOutcomeForCompletion(completionWon, scanResults);
      await updateCheckRunStatus(job, checkRunId, outcome.formatter, outcome.status);
      if (completionWon) {
        console.log(`${logPrefix} Check Run completed (score: ${riskScore})`);
      } else {
        console.log(`${logPrefix} Job no longer owned by this worker (cancelled/reassigned); check-run closed as cancelled, no verdict published.`);
      }
    }

    clearInterval(heartbeatInterval);
    console.log(`${logPrefix} Completed successfully in ${executionTime}ms. Vulns: ${vulnerabilitiesFound}, Score: ${riskScore}`);
    return true;

  } catch (error) {
    clearInterval(heartbeatInterval);
    console.error(`${logPrefix} FAILED:`, error);

    const checkRunId = job.metadata?.check_run_id;
    const ownsExecution = await queue.isProcessing(job.id, job.metadata?.worker_lease);

    if (!ownsExecution) {
      // G3-B: we lost execution authority (job cancelled or lease reassigned).
      // Do not retry/fail a job another process owns, and do not publish a
      // FAILED verdict — close the check-run as cancelled instead.
      console.warn(`${logPrefix} Lost execution authority; skipping retry/fail and closing check-run as cancelled.`);
      if (checkRunId) {
        const outcome = checkRunOutcomeForError(ownsExecution, error);
        await updateCheckRunStatus(job, checkRunId, outcome.formatter, outcome.status);
      }
      return true;
    }

    try {
      await queue.retry(job.id);
      console.log(`${logPrefix} Queued for retry`);
    } catch (e) {
      try {
        await queue.fail(job.id, error.message || 'Unknown error during execution');
      } catch (e2) {
        console.error(`${logPrefix} Failed to update job status:`, e2);
      }
    }

    if (checkRunId) {
      await updateCheckRunStatus(job, checkRunId, () => formatCheckRunFailed(job, error.message), 'completed');
    }

    return true;
  }
}

async function fetchAuthorInfo(repoFullName, prNumber, token) {
  try {
    const prRes = await fetch(`https://api.github.com/repos/${repoFullName}/pulls/${prNumber}`, {
      headers: { 'Authorization': `Bearer ${token}` }
    });
    if (prRes.ok) {
      const prData = await prRes.json();
      const userRes = await fetch(prData.user.url, { headers: { 'Authorization': `Bearer ${token}` } });
      if (userRes.ok) {
        const userData = await userRes.json();
        return {
          login: userData.login,
          avatar_url: userData.avatar_url,
          html_url: userData.html_url,
          created_at: userData.created_at,
          public_repos: userData.public_repos,
          followers: userData.followers,
        };
      }
    }
  } catch (e) {
    console.error(`[JOB] Failed to fetch author info:`, e);
  }
  return null;
}

const unsubscribe = queue.onJob(() => {
  processJob();
});

const unsubscribeRepository = repositoryQueue.onJob(() => {
  runRepositoryScan();
});

const port = process.env.PORT || 8080;
app.listen(port, async () => {
  console.log(`Sentinel Worker HTTP listening on port ${port}`);

  console.log("Draining existing PENDING jobs...");
  try {
    const count = await queue.replayPending();
    if (count > 0) {
      console.log(`Found ${count} existing PENDING jobs. Draining...`);
      let drained = 0;
      while (await processJob()) {
        drained++;
      }
      console.log(`Drained ${drained}/${count} jobs (rest taken by other workers).`);
    } else {
      console.log("No pending jobs found.");
    }
  } catch (err) {
    console.error("Error draining pending jobs:", err);
  }

  console.log("Draining existing PENDING repository scans...");
  try {
    // Claim until empty rather than gating on a PENDING count: the count is an
    // RLS-scoped SELECT, so a key without service_role sees zero and would skip
    // the drain even though rows are waiting.
    let drainedRepo = 0;
    while (await processRepositoryScan(repositoryScanDeps)) {
      drainedRepo++;
    }
    console.log(`Drained ${drainedRepo} repository scan(s).`);
  } catch (err) {
    console.error("Error draining repository scans:", err.message);
  }
});

// ---------------------------------------------------------------------------
// Periodic sweep
//
// Queuing must not depend on the Realtime INSERT event. Two independent reasons:
//
//  1. repository_scans was never added to the supabase_realtime publication, so
//     the subscription reported SUBSCRIBED and then never delivered a single
//     row. The migration that publishes the table fixes the listener, but a
//     listener that silently stops delivering must never be the only trigger.
//  2. This worker runs on Render's free tier and sleeps after ~15 minutes idle.
//     A row enqueued during sleep has no listener alive to see it, and the
//     wake-up race means the boot drain can run before the row is committed.
//
// The sweep makes delivery eventually consistent regardless of either failure.
// The lease-guarded claim keeps it safe to run alongside the Realtime listener:
// two callers racing on the same row produce exactly one winner.
// ---------------------------------------------------------------------------

const SWEEP_INTERVAL_MS = Number(process.env.SWEEP_INTERVAL_MS || 30_000);
const SWEEP_REAP_EVERY = Number(process.env.SWEEP_REAP_EVERY || 20);

let repoSweepInFlight = false;
let jobSweepInFlight = false;
let sweepTicks = 0;

async function sweepRepositoryScans() {
  if (repoSweepInFlight) return;
  repoSweepInFlight = true;
  let drained = 0;
  let claimError = null;
  try {
    const recovered = await repositoryQueue.recoverStuck();
    if (recovered > 0) console.log(`[REPO-SCAN] sweep: recovered ${recovered} stuck scan(s)`);

    // Claim until the queue reports empty. This deliberately does NOT gate on
    // replayPending(): that count is an ordinary RLS-scoped SELECT, so a worker
    // whose key lacks service_role sees zero rows and would skip claiming
    // entirely, while claim_repository_scan (SECURITY DEFINER) is the
    // authoritative answer. Trusting the RPC removes that whole failure mode.
    try {
      while (await processRepositoryScan(repositoryScanDeps)) {
        drained++;
      }
    } catch (err) {
      claimError = err.message;
    }

    const visible = await repositoryQueue.replayPending().catch(() => -1);
    console.log(
      `[REPO-SCAN] sweep: drained=${drained} pendingVisible=${visible}` +
        (claimError ? ` claimError="${claimError}"` : ''),
    );
  } catch (err) {
    console.error("[REPO-SCAN] sweep error:", err.message);
  } finally {
    if (drained > 0) console.log(`[REPO-SCAN] sweep: drained ${drained} scan(s)`);
    sweepTicks++;
    if (SWEEP_REAP_EVERY > 0 && sweepTicks % SWEEP_REAP_EVERY === 0) {
      await repositoryQueue.reapOrphanArchives().catch((err) => {
        console.error('[REPO-SCAN] orphan archive reap failed:', err.message);
      });
    }
    repoSweepInFlight = false;
  }
}

async function sweepJobs() {
  if (jobSweepInFlight) return;
  jobSweepInFlight = true;
  try {
    const count = await queue.replayPending();
    if (count > 0) {
      let drained = 0;
      while (await processJob()) {
        drained++;
      }
      if (drained > 0) console.log(`[JOB-QUEUE] sweep: drained ${drained} job(s)`);
    }
  } catch (err) {
    console.error("[JOB-QUEUE] sweep error:", err.message);
  } finally {
    jobSweepInFlight = false;
  }
}

const sweepTimer = setInterval(() => {
  sweepRepositoryScans();
  sweepJobs();
}, SWEEP_INTERVAL_MS);
// Do not let the sweep keep the process alive during shutdown.
if (typeof sweepTimer.unref === 'function') sweepTimer.unref();
console.log(
  `[REPO-SCAN] periodic sweep every ${SWEEP_INTERVAL_MS}ms (realtime-independent queue drain)`,
);
