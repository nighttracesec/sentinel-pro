import { NextRequest, NextResponse } from "next/server";
import { PRScannerService } from "@/core/engine/pr_scanner_service";
import { SENTINEL_ENGINE_VERSION } from "@/core/engine/version";
import {
  getAuthUser,
  getEffectivePlan,
  checkCapability,
  getUserPlanFromSupabase,
  getLocalUserPlan,
} from "@/lib/plan-gate";
import type { AuthUser } from "@/lib/plan-gate";
import { getDb } from "@/lib/local-db";
import { csrfGuard } from "@/lib/csrf";
import { assertRemoteScanCapability, resolveIntelligenceCallerSafe } from "@/lib/auth/intelligence-auth";
import {
  getDailyScanCount,
  getThrottlingStatusForUser,
} from "@/lib/usage-meter";
import { withScanQuota } from "@/lib/http/scan-quota";
import { getCapabilities } from "@/utils/planFeatures";
import { getSupabaseAdmin } from "@/lib/admin";
import { resolveScanBillingContext } from "@/lib/groups/billing-context";
import { resolveOwnedRepo } from "@/lib/repo-ownership";
import { fetchOwnedRepoScans } from "@/lib/repo-scan-scope";
import {
  validateContract,
  getActiveContract,
  buildContractSummary,
} from "@/lib/security-contract-validator";
import {
  scanFilesForAIPatterns,
  getAIPatternSummary,
} from "@/lib/ai-pattern-detector";
import { computeSecurityDiff } from "@/lib/security-diff";
import { correlateFindings } from "@/lib/correlated-findings";
import { runEnhancedDetection } from "@/core/enhanced/runner";
import { getCachedScan, putCachedScan } from "@/lib/db/stores/scan-cache-store";
import { collectGitHubPrEvidence, correlateGitHubEvidenceForDisplay } from "@/lib/github-pr-evidence";
import type {
  SecurityContract,
  ContractViolation,
  ForensicFinding,
} from "@/types";

interface ScanReportLevel1 {
  status?: string;
  why?: string;
  confidence?: string;
  recommendedAction?: string;
  score?: number;
  filesAnalyzed?: number;
  files_analyzed?: number;
  [key: string]: unknown;
}

interface ScanReport {
  level1?: ScanReportLevel1;
  level3?: { samples?: ForensicFinding[] };
  breakdown?: {
    secrets: number;
    injections: number;
    vulnerable_deps: number;
    files_analyzed: number;
  };
  contract?: Record<string, unknown>;
  scan_degraded?: boolean;
  degraded_reasons?: string[];
  differential?: unknown;
  correlation?: unknown;
  enhanced?: unknown;
  [key: string]: unknown;
}

export async function POST(request: NextRequest) {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > 64 * 1024) {
    return NextResponse.json({ error: "Request body too large." }, { status: 413 });
  }
  const authorization = request.headers.get("authorization") ?? "";
  const bearerToken = authorization.startsWith("Bearer ") ? authorization.slice("Bearer ".length).trim() : null;
  const sessionUser = await getAuthUser();
  let user: AuthUser | null = sessionUser;
  let caller: { subjectId: string; mode: "session" | "token" | "group"; scopes?: string[] } | null = sessionUser
    ? { subjectId: sessionUser.subjectId, mode: "session" }
    : null;
  if (!user && bearerToken) {
    const resolution = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken });
    if (!resolution.ok) return NextResponse.json({ error: resolution.error }, { status: resolution.status });
    caller = resolution.caller;
    user = { provider: "SUPABASE", subjectId: caller.subjectId };
  }
  if (!user) {
    return NextResponse.json(
      { error: "Authentication required." },
      { status: 401 },
    );
  }
  if (caller?.mode === "token") {
    const capability = await assertRemoteScanCapability(caller.subjectId, caller);
    if (!capability.ok) return NextResponse.json({ error: capability.error, code: capability.code }, { status: capability.status });
  } else {
    const csrf = csrfGuard(request);
    if (csrf) return csrf;
  }

  let admissionBody: unknown;
  try { admissionBody = await request.clone().json(); }
  catch { return NextResponse.json({ error: "Invalid request body." }, { status: 400 }); }
  const admission = admissionBody as { groupId?: unknown; repositoryId?: unknown };
  const groupId = typeof admission.groupId === "string" ? admission.groupId : null;
  const repositoryId = typeof admission.repositoryId === "string" ? admission.repositoryId : null;
  const billing = await resolveScanBillingContext({ actorUserId: user.subjectId, groupId, repositoryId });
  if (!billing.ok) return NextResponse.json({ error: "Scan is not authorized for this billing context.", code: billing.code }, { status: billing.status });
  const { billingOwnerId, plan: effectivePlan } = billing.context;

  const supabasePlan = await getUserPlanFromSupabase(billingOwnerId);
  const gate = await checkCapability(
    billingOwnerId,
    "prScanning",
    user.email,
    supabasePlan,
  );
  if (!gate.allowed) {
    return NextResponse.json(
      { error: `Upgrade required: ${gate.reason}` },
      { status: 403 },
    );
  }

  // Pulse quota: the monthly allowance (usage_logs.api_calls keyed by
  // subject+month) is the SAME pool CLI and Oracle consume from. Enforce
  // the ceiling BEFORE burning a pulse so a web PR scan can never exceed
  // the plan limit that the consumer endpoints already enforce.
  //
  // Reserved at admission; the wrapper refunds any >=400 below. The plan is
  // resolved before the try because the reservation has to sit outside it.
  const activePlan = await getEffectivePlan(billingOwnerId);
  if (!activePlan || activePlan !== effectivePlan) {
    return NextResponse.json(
      {
        error: "No active subscription. Choose a plan to continue.",
        code: "NO_ACTIVE_SUBSCRIPTION",
      },
      { status: 403 },
    );
  }

  return withScanQuota({
    billingOwnerId,
    actorUserId: user.subjectId,
    plan: effectivePlan,
    idempotencyKey: request.headers.get("idempotency-key") ?? "",
    groupId: billing.context.groupId ?? undefined,
    repositoryId: billing.context.repositoryId ?? undefined,
  }, async () => {
    try {
      const body = await request.json();
      const { repo: rawRepo, prNumber, provider_token, expectedHeadSha } = body;
      const repo = (rawRepo || "").toLowerCase();
      const safeProviderToken =
        typeof provider_token === "string" &&
        provider_token.trim().length <= 512
          ? provider_token.trim()
          : undefined;

      if (!repo || !prNumber) {
        return NextResponse.json(
          { error: "Missing repo or prNumber parameter." },
          { status: 400 },
        );
      }

      // Verify repo ownership/access before scanning
      // SQLite is an operational cache; Supabase is the authority. On Vercel serverless,
      // better-sqlite3 native binary is disabled — guard getDb() accordingly.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      let db: any = null;
      try {
        db = getDb();
      } catch {
        db = null;
      }

      let owned: { id: string | number } | null;
      if (billing.context.groupId && billing.context.repositoryId) {
        const { data: sharedRepository, error: sharedError } = await getSupabaseAdmin().from("repositories")
          .select("id,github_id,github_full_name").eq("id", billing.context.repositoryId).eq("owner_id", billingOwnerId).maybeSingle();
        if (sharedError || !sharedRepository || sharedRepository.github_full_name.toLowerCase() !== repo) {
          return NextResponse.json({ error: "Repository is not shared with this group." }, { status: 403 });
        }
        const verified = safeProviderToken ? await PRScannerService.fetchGitHub(`/repos/${repo}`, safeProviderToken) : null;
        if (!verified?.id || String(verified.id) !== String(sharedRepository.github_id)) {
          return NextResponse.json({ error: "GitHub token cannot access the selected group repository." }, { status: 403 });
        }
        owned = { id: sharedRepository.id };
      } else {
        owned = await resolveOwnedRepo(repo, user.subjectId, safeProviderToken);
      }
      if (!owned) {
        return NextResponse.json(
          { error: "Repository not found or not owned by you" },
          { status: 403 },
        );
      }

      // Fetch PR head SHA for cache check
      const prMeta = await PRScannerService.fetchGitHub(
        `/repos/${repo}/pulls/${prNumber}`,
        safeProviderToken,
      );
      const headSha = prMeta?.head?.sha;
      if (!headSha) {
        return NextResponse.json(
          { error: "Could not extract head SHA for this PR." },
          { status: 400 },
        );
      }
      if (typeof expectedHeadSha === "string" && expectedHeadSha !== headSha) {
        return NextResponse.json(
          { error: "The pull request head changed before the scan started.", code: "PR_HEAD_CHANGED", expectedHeadSha, actualHeadSha: headSha },
          { status: 409 },
        );
      }

      // Load Security Contracts (before cache to prevent bypass)
      let contracts: SecurityContract[] = [];
      if (db) {
        try {
          contracts = db
            .prepare("SELECT * FROM security_contracts WHERE user_id = ?")
            .all(user.subjectId) as SecurityContract[];
        } catch {
          contracts = [];
        }
      }
      const parsedContracts = contracts.map((c) => ({
        ...c,
        rules: JSON.parse(c.rules as unknown as string),
      }));
      const activeContract = getActiveContract(parsedContracts, repo);
      const contractHasRules =
        activeContract && Object.values(activeContract.rules).some(Boolean);

      // Load AI Pattern Detection settings
      let aiPatternsEnabled = false;
      if (db) {
        try {
          const settingsRow = db
            .prepare("SELECT settings FROM user_settings WHERE user_id = ?")
            .get(user.subjectId) as { settings: string } | undefined;
          const userSettings = settingsRow
            ? JSON.parse(settingsRow.settings)
            : {};
          aiPatternsEnabled = userSettings?.enabled === true;
        } catch {
          aiPatternsEnabled = false;
        }
      }

      // Check scan cache (skip if contract is active with rules — prevent cache bypass)
      if (!contractHasRules) {
        const cached = await getCachedScan(repo, headSha, user.subjectId);
        if (cached) {
          const cacheAge = Date.now() - new Date(cached.created_at).getTime();
          if (cacheAge < 24 * 60 * 60 * 1000) {
            console.log(
              `[CACHE] Returning cached scan for ${repo} PR #${prNumber} @ ${headSha}`,
            );
            const cachedReport = JSON.parse(cached.report_json) as ScanReport;
            const cachedFindings = cachedReport.level3?.samples || [];
            const githubEvidence = await collectGitHubPrEvidence(repo, Number(prNumber), headSha, safeProviderToken);
            (cachedReport as Record<string, unknown>).githubEvidence = githubEvidence;
            (cachedReport as Record<string, unknown>).githubSentinelCorrelation = correlateGitHubEvidenceForDisplay(githubEvidence, cachedFindings);
            cachedReport.contract = activeContract
              ? {
                  enabled: true,
                  violations: [],
                  summary: {
                    total: 0,
                    critical: 0,
                    high: 0,
                    medium: 0,
                    blocked: false,
                  },
                }
              : { enabled: false };
            return NextResponse.json(cachedReport, {
              status: 200,
              headers: { "x-cache": "HIT" },
            });
          }
        }
      }

      // Daily throttling check
      const dailyCount = await getDailyScanCount(user.subjectId);
      console.log(
        `[METER] Daily scan count for ${user.subjectId}: ${dailyCount}`,
      );
      const throttleStatus = await getThrottlingStatusForUser(user.subjectId);
      const responseHeaders: Record<string, string> = {
        "x-scan-priority": throttleStatus.mode.toLowerCase(),
        "x-cache": "MISS",
      };
      if (throttleStatus.warning) {
        responseHeaders["x-scan-warning"] = throttleStatus.warning;
      }

      // Apply throttling delay based on mode
      if (throttleStatus.mode === "LOW_PRIORITY") {
        console.log(
          `[THROTTLE] Low priority mode — applying 200ms delay for ${user.subjectId}`,
        );
        await new Promise((resolve) => setTimeout(resolve, 200));
      } else if (throttleStatus.mode === "DEGRADED_MODE") {
        console.log(
          `[THROTTLE] Degraded mode — applying 1000ms delay for ${user.subjectId}`,
        );
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }

      console.log(
        `[PIPELINE] Initializing Single PR Scan for ${repo} PR #${prNumber}`,
      );
      const report = (await PRScannerService.scanPR(
        repo,
        prNumber,
        safeProviderToken,
      )) as unknown as ScanReport;

      // Fail-closed bookkeeping: track whether the scan actually analyzed code.
      // A scan that analyzed zero files is incomplete and must never pass.
      const filesAnalyzed =
        report.level1?.filesAnalyzed ?? report.level1?.files_analyzed ?? 0;
      const scanDegraded =
        typeof filesAnalyzed === "number" && filesAnalyzed === 0;
      const degradedReasons: string[] = [];
      if (scanDegraded) {
        degradedReasons.push("no_files_analyzed");
      }

      // AI Pattern Detection
      if (aiPatternsEnabled) {
        console.log(
          `[AI-PATTERNS] Detection enabled for user ${user.subjectId} — analyzing file patches`,
        );
        try {
          const prFiles = (await PRScannerService.fetchGitHub(
            `/repos/${repo}/pulls/${prNumber}/files`,
            safeProviderToken,
          )) as Array<{ filename: string; patch?: string; status: string }>;
          const fileContents = prFiles
            .filter((f) => f.patch)
            .map((f) => ({ content: f.patch!, filename: f.filename }));

          const { findings: aiFindings, riskScore } =
            scanFilesForAIPatterns(fileContents);
          const summary = getAIPatternSummary(aiFindings);

          report.aiPatterns = {
            enabled: true,
            findings: aiFindings,
            riskScore,
            summary,
          };

          if (aiFindings.length > 0) {
            console.log(
              `[AI-PATTERNS] Found ${aiFindings.length} AI pattern indicators (score: ${riskScore})`,
            );
          }
        } catch (err) {
          console.error(`[AI-PATTERNS] Detection failed:`, err);
          report.aiPatterns = {
            enabled: true,
            error: "AI pattern detection failed",
            findings: [],
          };
          degradedReasons.push("ai_pattern_detection_failed");
        }
      } else {
        report.aiPatterns = { enabled: false };
      }

      // Enhanced Detection (patrones que Cloud no cubre: secretos, obfuscacion, workflows, imports, filesystem, lifecycle)
      console.log(
        `[ENHANCED] Running enhanced detection for ${repo} PR #${prNumber}`,
      );
      try {
        const prFiles = (await PRScannerService.fetchGitHub(
          `/repos/${repo}/pulls/${prNumber}/files`,
          safeProviderToken,
        )) as Array<{ filename: string; patch?: string; status: string }>;
        const enhancedFiles = prFiles
          .filter((f) => f.patch)
          .map((f) => ({ filename: f.filename, patch: f.patch }));
        const enhancedResult = runEnhancedDetection(enhancedFiles);
        report.enhanced = enhancedResult;
        if (enhancedResult.totalFindings > 0) {
          console.log(
            `[ENHANCED] Found ${enhancedResult.totalFindings} enhanced findings (C:${enhancedResult.totalCritical} H:${enhancedResult.totalHigh} M:${enhancedResult.totalMedium} L:${enhancedResult.totalLow})`,
          );
        }
      } catch (err) {
        console.error(`[ENHANCED] Detection failed:`, err);
        report.enhanced = {
          error: "Enhanced detection failed",
          totalFindings: 0,
          categories: [],
          scannedAt: new Date().toISOString(),
          totalCritical: 0,
          totalHigh: 0,
          totalMedium: 0,
          totalLow: 0,
        };
        degradedReasons.push("enhanced_detection_failed");
      }

      // Fail-closed: an incomplete/degraded analysis must never be reported as
      // a green PASS. Escalate the status and mark the payload explicitly.
      if (scanDegraded || degradedReasons.length > 0) {
        const lvl1: ScanReportLevel1 = report.level1 || {};
        lvl1.status = "DEGRADED";
        lvl1.why =
          degradedReasons.length > 0
            ? `Scan analysis incomplete: ${degradedReasons.join("; ")}. No clean verdict can be issued — manual review required.`
            : "Scan analysis incomplete — no files could be analyzed. No clean verdict can be issued — manual review required.";
        lvl1.confidence = "Low";
        lvl1.recommendedAction = "MANUAL_REVIEW_REQUIRED";
        report.level1 = lvl1;
        report.scan_degraded = true;
        report.degraded_reasons = degradedReasons;
        console.warn(
          `[PIPELINE] DEGRADED scan for ${repo} PR #${prNumber}: ${degradedReasons.join(", ") || "no_files_analyzed"}`,
        );
      } else {
        report.scan_degraded = false;
      }

      // Security Contract validation
      let contractViolations: ContractViolation[] = [];
      if (activeContract) {
        const findings = report.level3?.samples || [];
        contractViolations = validateContract(activeContract, findings);
        const summary = buildContractSummary(contractViolations);
        report.contract = {
          enabled: true,
          violations: contractViolations,
          summary,
        };
        if (summary.blocked && report.level1) {
          report.level1.status = "BLOCKED";
          report.level1.why = `Security Contract blocked: ${summary.critical} critical violation(s) found.`;
          console.log(
            `[CONTRACT] PR #${prNumber} BLOCKED by Security Contract — ${summary.critical} critical violation(s)`,
          );
        }
      } else {
        report.contract = { enabled: false };
      }

      // GitHub evidence is an additive presentation context. Keep it outside the
      // scan report's engine inputs, findings, scoring, and verdict calculation.
      const githubEvidence = await collectGitHubPrEvidence(repo, Number(prNumber), headSha, safeProviderToken);
      const githubSentinelCorrelation = correlateGitHubEvidenceForDisplay(githubEvidence, report.level3?.samples || []);
      (report as Record<string, unknown>).githubEvidence = githubEvidence;
      (report as Record<string, unknown>).githubSentinelCorrelation = githubSentinelCorrelation;

      // Store in scan cache
      await putCachedScan(
        repo,
        headSha,
        prNumber,
        JSON.stringify(report),
        user.subjectId,
      );

      // Compute Security Diff against previous scan
      try {
        const supabase = getSupabaseAdmin();
        const prevScans = await fetchOwnedRepoScans(
          supabase,
          "repo_full_name",
          repo,
          user.subjectId,
          2,
        );
        if (prevScans.length === 2) {
          const fallbackBreakdown = {
            secrets: 0,
            injections: 0,
            vulnerable_deps: 0,
            files_analyzed:
              report.level1?.filesAnalyzed ??
              report.level1?.files_analyzed ??
              0,
          };
          const currentMeta = {
            risk_score: report.level1?.score || 0,
            findings: report.level3?.samples || [],
            breakdown: report.breakdown || fallbackBreakdown,
          };
          const prevMeta =
            typeof prevScans[1].metadata === "string"
              ? JSON.parse(prevScans[1].metadata)
              : prevScans[1].metadata;
          const prevFindings: ForensicFinding[] =
            prevMeta.findings || prevMeta.topAlerts || [];
          const diff = computeSecurityDiff(
            { ...currentMeta, topAlerts: currentMeta.findings },
            {
              findings: prevFindings,
              topAlerts: prevMeta.topAlerts,
              breakdown: prevMeta.breakdown || {
                secrets: 0,
                injections: 0,
                vulnerable_deps: 0,
                files_analyzed: 0,
              },
              risk_score: prevMeta.risk_score || 0,
              created_at: prevScans[1].created_at,
            },
          );
          report.differential = diff;
        }
      } catch {
        // Diff computation is non-critical — skip on failure
      }

      // Compute Correlated Findings
      try {
        const supabase = getSupabaseAdmin();
        const historyScans = await fetchOwnedRepoScans(
          supabase,
          "repo_full_name",
          repo,
          user.subjectId,
          10,
        );
        if (historyScans.length >= 2) {
          const currentMeta = { findings: report.level3?.samples || [] };
          const currentFindings: ForensicFinding[] = currentMeta.findings;
          const historicalScans = historyScans
            .slice(1)
            .map(
              (s: { id: string; created_at: string; metadata: unknown }) => ({
                id: s.id,
                created_at: s.created_at,
                findings: ((typeof s.metadata === "string"
                  ? JSON.parse(s.metadata)
                  : s.metadata
                )?.findings || []) as ForensicFinding[],
              }),
            );
          const settingsRow = db
            ? (db
                .prepare("SELECT settings FROM user_settings WHERE user_id = ?")
                .get(user.subjectId) as { settings: string } | undefined)
            : undefined;
          const userSettings = settingsRow
            ? JSON.parse(settingsRow.settings)
            : {};
          if (userSettings?.correlation_enabled !== false) {
            const correlation = correlateFindings(
              currentFindings,
              historicalScans,
            );
            report.correlation = correlation;
          }
        }
      } catch {
        // Correlation is non-critical — skip on failure
      }

      // Plan analysis settings are independent of billing. One successful
      // hosted run consumes one monthly scan run; API request allowance stays
      // a separate entitlement.
      const plan = await getLocalUserPlan(user.subjectId);
      const caps = getCapabilities(plan);

      const retentionHeaders: Record<string, string> = {
        "x-retention-days": String(caps.RETENTION_DAYS),
        "x-data-expires": new Date(
          Date.now() + caps.RETENTION_DAYS * 86400000,
        ).toISOString(),
      };

      // Persist scan to Supabase scan_jobs table using Service Role admin (bypassing client RLS)
      let savedJobId: string | null = null;
      try {
        const supabase = getSupabaseAdmin();
        const riskScore = report.level1?.score || 0;
        const verdict =
          riskScore >= 80 ? "CRITICAL" : riskScore >= 40 ? "REVIEW" : "CLEAN";
        const samples = report.level3?.samples || [];

        const breakdownForPr = (items: Array<{ type?: string }>) => {
          let secrets = 0;
          let injections = 0;
          let vulnerableDeps = 0;
          for (const f of items) {
            const t = String(f?.type || "").toUpperCase();
            if (
              /(SECRET|CREDENTIAL|ENV_FILE|PASSWORD|API_KEY|PRIVATE_KEY|TOKEN)/.test(
                t,
              )
            )
              secrets++;
            else if (
              /(INJECTION|XSS|EVAL|DYNAMIC_EXEC|OS_COMMAND|PROTOTYPE_POLLUTION|EXECUTION)/.test(
                t,
              )
            )
              injections++;
            else if (
              /(DEPENDENCY|SUPPLY|LIFECYCLE|LOCKFILE|TYPO|REGISTRY|PACKAGE|SBOM)/.test(
                t,
              )
            )
              vulnerableDeps++;
          }
          return {
            secrets,
            injections,
            vulnerable_deps: vulnerableDeps,
            files_analyzed: filesAnalyzed,
          };
        };

        const targetRepoHash =
          body.repo_hash || body.repoId || (owned ? String(owned.id) : null);
        const scanMetadata: Record<string, unknown> = {
          scan_type: "PR",
          engine_version: SENTINEL_ENGINE_VERSION,
          verdict: report.scan_degraded ? "DEGRADED" : verdict,
          filesScanned: filesAnalyzed,
          risk_score: riskScore,
          large_lines: 0,
          large_lines_detail: [],
          breakdown: report.breakdown || breakdownForPr(samples),
          topAlerts: samples,
          findings: samples,
          githubEvidence,
          githubSentinelCorrelation,
          content_hash: headSha,
          aiPatterns: report.aiPatterns || { enabled: false },
          differential: report.differential || null,
          correlation: report.correlation || null,
          contract: report.contract || { enabled: false },
          enhanced: report.enhanced || null,
          status: report.level1?.status,
          why: report.level1?.why,
          confidence: report.level1?.confidence,
          enginePosture: report.level1?.enginePosture,
          primarySignal: report.level1?.primarySignal,
          recommendedAction: report.level1?.recommendedAction,
          riskFamilies: (report.level3 as Record<string, unknown> | undefined)
            ?.riskFamilies,
          engineCoverage:
            (report.level2 as Record<string, unknown> | undefined)
              ?.engineCoverage ||
            (report as Record<string, unknown>).engineCoverage,
        };

        const { data: jobRow, error: jobErr } = await supabase
          .from("scan_jobs")
          .insert({
            user_id: user.subjectId,
            repo_full_name: repo,
            repo_hash: targetRepoHash,
            pr_number: prNumber,
            status: "COMPLETED",
            metadata: scanMetadata,
          })
          .select("id")
          .maybeSingle();

        if (!jobErr && jobRow) {
          savedJobId = jobRow.id;
        }
      } catch (jobErr) {
        console.error("[PIPELINE] Error saving scan_job to Supabase:", jobErr);
      }

      if (billing.context.groupId) {
        try {
          await getSupabaseAdmin().from("collaboration_group_activity").insert({
            group_id: billing.context.groupId,
            actor_user_id: user.subjectId,
            platform: "CLOUD",
            event_type: "SCAN_COMPLETED",
            resource_type: "REPOSITORY",
            resource_id: billing.context.repositoryId,
            status: report.scan_degraded ? "DEGRADED" : "COMPLETED",
            provenance: "SERVER_VERIFIED",
            scan_id: typeof savedJobId === "string" && /^[0-9a-f-]{36}$/i.test(savedJobId) ? savedJobId : null,
            metadata: { findingsCount: (report.level3?.samples || []).length, degraded: Boolean(report.scan_degraded), quota: "one hosted run" },
          });
        } catch { /* scan result and quota settlement must not depend on activity logging */ }
      }

      return NextResponse.json(
        {
          ...report,
          jobId: savedJobId,
          engine_version: SENTINEL_ENGINE_VERSION,
        },
        { status: 200, headers: { ...responseHeaders, ...retentionHeaders } },
      );
    } catch (e: unknown) {
      const message = e instanceof Error ? e.message : "Unknown error";
      console.error(`[PIPELINE ERROR] Scan failed:`, message);
      return NextResponse.json(
        { error: `Scan processing failed: ${message}`, details: message },
        { status: 500 },
      );
    }
  });
}
