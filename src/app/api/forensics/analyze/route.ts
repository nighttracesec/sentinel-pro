import { NextRequest, NextResponse } from "next/server";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { createClient as createSupabaseServer } from "@/utils/supabase/server";
import { getDb, randomId } from "@/lib/local-db";
import { localIdToUuid } from "@/lib/db";
import { analyze } from "@/lib/scanner/ast_inspector";
import {
  getPRFiles,
  getRepoTree,
  getFileContent,
  getRawFileContent,
  verifyRepoAccess,
} from "@/lib/github";
import { ForensicFinding, ContractViolation } from "@/types";
import type { SecurityContract } from "@/types";
import { signReport } from "@/lib/reportSigning";
import {
  getAuthUser,
  getEffectivePlan,
  checkCapability,
  getUserPlanFromSupabase,
} from "@/lib/plan-gate";
import { normalizeStoredTier } from "@/lib/db/stores/profile-store";
import type { SignatureBlock } from "@/lib/reportSigning";
import { csrfGuard } from "@/lib/csrf";
import { withApiQuota } from "@/lib/http/quota";
import { syncThreatIntel } from "@/lib/threat-intel-sync";
import {
  validateContract,
  getActiveContract,
  buildContractSummary,
} from "@/lib/security-contract-validator";

function createOptionalSupabaseAdmin(): SupabaseClient | null {
  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceRoleKey) {
    console.warn(
      "[FORENSICS] Supabase admin credentials missing; continuing with local scan ledger only.",
    );
    return null;
  }

  return createClient(supabaseUrl, serviceRoleKey);
}

function getPublicErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  if (/FOREIGN KEY constraint failed/i.test(message)) {
    return "Scan ledger initialization failed. Please retry the baseline scan.";
  }
  if (/GitHub API|fetch file|repo tree|repository/i.test(message)) {
    return message;
  }
  return "Internal server error";
}

async function getPRHeadSha(
  token: string | undefined,
  repoFullName: string,
  prNumber: number,
): Promise<string | null> {
  try {
    const headers: Record<string, string> = {
      Accept: "application/vnd.github.v3+json",
    };
    if (token) headers["Authorization"] = `token ${token}`;
    const response = await fetch(
      `https://api.github.com/repos/${repoFullName}/pulls/${prNumber}`,
      { headers },
    );
    if (!response.ok) return null;
    const data = (await response.json()) as { head?: { sha?: string } };
    return data.head?.sha ?? null;
  } catch {
    return null;
  }
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json(
      { error: "Authentication required." },
      { status: 401 },
    );
  }

  const supabasePlan = await getUserPlanFromSupabase(user.subjectId);
  const gate = await checkCapability(
    user.subjectId,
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

  const supabase = createOptionalSupabaseAdmin();

  // Get the user's GitHub OAuth token from the Supabase session
  let githubToken: string | undefined;
  try {
    const serverSupabase = await createSupabaseServer();
    const {
      data: { session },
    } = await serverSupabase.auth.getSession();
    githubToken = session?.provider_token ?? undefined;
  } catch {
    /* token not available, will use unauthenticated requests */
  }

  // Pulse quota: same subject+month pool as the CLI/Oracle consumer endpoints.
  // Enforce the ceiling BEFORE burning a pulse (fail-closed on missing plan).
  const effectivePlan = await getEffectivePlan(user.subjectId);
  if (!effectivePlan) {
    return NextResponse.json(
      {
        error: "No active subscription. Choose a plan to continue.",
        code: "NO_ACTIVE_SUBSCRIPTION",
      },
      { status: 403 },
    );
  }
  // Reserved at admission; the wrapper refunds any >=400 below, including the
  // validation failures below that the old code had already charged for.
  return withApiQuota(user.subjectId, effectivePlan, async () => {
    const {
      scanType,
      repoFullName,
      prNumber: rawPrNumber,
      provider_token: providerToken,
    } = await request.json();
    if (
      !githubToken &&
      typeof providerToken === "string" &&
      providerToken.length > 0
    ) {
      githubToken = providerToken;
    }

    if (!repoFullName) {
      return NextResponse.json(
        { error: "Missing repository" },
        { status: 400 },
      );
    }

    // Validate prNumber is a positive integer if provided
    const prNumber =
      rawPrNumber !== undefined ? Number(rawPrNumber) : undefined;
    if (
      rawPrNumber !== undefined &&
      (!Number.isInteger(prNumber) || (prNumber as number) < 1)
    ) {
      return NextResponse.json(
        { error: "Invalid prNumber: must be a positive integer" },
        { status: 400 },
      );
    }

    try {
      // Sync threat intelligence before scan
      syncThreatIntel().catch(() => {});

      const db = getDb();
      const userId = user.subjectId;

      // Verify repository access via GitHub API (supports both public & private repos with OAuth token)
      let githubRepoId: number;
      let repoVisibility: string;
      try {
        const verified = await verifyRepoAccess(githubToken, repoFullName);
        githubRepoId = verified.id;
        repoVisibility = verified.visibility;
      } catch {
        return NextResponse.json(
          { error: "Repository not found or not owned by you" },
          { status: 403 },
        );
      }

      // Look up or create repositories row, using UUID as repoHash for Realtime compatibility.
      // P0.2: scope the lookup to the caller's tenant. Resolving by github_id alone
      // let a second tenant reuse the first tenant's repository row (and therefore
      // its repo_hash), collapsing per-tenant scan history into one bucket.
      let repoUuid = db
        .prepare(
          "SELECT id FROM repositories WHERE github_id = ? AND owner_id = ?",
        )
        .get(githubRepoId, userId) as { id: string } | undefined;
      if (!repoUuid) {
        const newId = randomId();
        db.prepare(
          "INSERT OR IGNORE INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES (?, ?, ?, ?, ?)",
        ).run(newId, githubRepoId, repoFullName, userId, repoVisibility);
        const created = db
          .prepare(
            "SELECT id FROM repositories WHERE github_id = ? AND owner_id = ?",
          )
          .get(githubRepoId, userId) as { id: string } | undefined;
        repoUuid = created ?? { id: newId };
      }
      const repoHash = repoUuid.id;

      db.prepare(
        `
      INSERT INTO profiles (id, tier, updated_at)
      VALUES (?, ?, datetime('now'))
      ON CONFLICT(id) DO UPDATE SET
        tier = excluded.tier,
        updated_at = datetime('now')
    `,
      ).run(userId, normalizeStoredTier(gate.plan ?? supabasePlan ?? "FREE"));

      // Upsert into Supabase repositories table (best-effort)
      try {
        if (!supabase) throw new Error("Supabase admin unavailable");
        const { data: existingRemote } = await supabase
          .from("repositories")
          .select("id")
          .eq("github_id", githubRepoId)
          .eq("owner_id", userId)
          .maybeSingle();
        if (!existingRemote) {
          await supabase.from("repositories").insert({
            id: localIdToUuid(repoUuid.id),
            github_id: githubRepoId,
            github_full_name: repoFullName,
            owner_id: userId,
            visibility: repoVisibility,
          });
        }
      } catch {
        /* best-effort sync to Supabase */
      }

      const scanStartTime = Date.now();
      let allFindings: ForensicFinding[] = [];
      let filesAnalyzed = 0;
      let totalJsFiles = 0;

      const CONCURRENCY = 10;
      const MAX_FILES = 100;

      const scanJobId = randomId();

      let commitSha: string | null = null;
      let dedupKey: string | null = null;
      if (scanType === "PR" && prNumber) {
        commitSha = await getPRHeadSha(githubToken, repoFullName, prNumber);
        dedupKey = commitSha
          ? `${repoFullName}#${prNumber}@${commitSha}`
          : `${repoFullName}#${prNumber}`;
      }

      try {
        db.prepare(
          `INSERT INTO scan_jobs (id, user_id, repo_full_name, repo_hash, pr_number, pr_commit_sha, dedup_key, scan_priority, scan_type, status, metadata, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'P2', ?, 'PROCESSING', ?, datetime('now'))`,
        ).run(
          scanJobId,
          userId,
          repoFullName,
          repoHash,
          scanType === "PR" ? prNumber : null,
          commitSha,
          dedupKey,
          scanType,
          JSON.stringify({
            scan_type: scanType,
            risk_score: 0,
            execution_time_ms: 0,
            breakdown: {
              secrets: 0,
              injections: 0,
              vulnerable_deps: 0,
              files_analyzed: 0,
              total_files: 0,
            },
            findings: [],
            totalFiles: 0,
            filesAnalyzed: 0,
          }),
        );
      } catch (insertError) {
        if (
          insertError instanceof Error &&
          /UNIQUE|constraint/i.test(insertError.message)
        ) {
          const existingJob = db
            .prepare(
              "SELECT id, status FROM scan_jobs WHERE dedup_key = ? AND user_id = ?",
            )
            .get(dedupKey, userId) as
            { id: string; status: string } | undefined;
          if (existingJob) {
            return NextResponse.json(
              {
                success: true as const,
                alreadyQueued: true,
                scanJobId: existingJob.id,
                message: "A scan for this PR is already queued or in progress.",
                summary: {
                  scan_status: existingJob.status || "PROCESSING",
                  risk_score: 0,
                  severity_band: "INFO",
                  findings_count: 0,
                  production_findings: 0,
                  test_findings: 0,
                  files_analyzed: 0,
                  total_files: 0,
                },
                findings: [],
                sandbox_findings: [],
                differential: {
                  new_findings: 0,
                  resolved_findings: 0,
                  changed_findings: 0,
                  prev_scan_date: null,
                },
                riskScore: 0,
                breakdown: {
                  secrets: 0,
                  injections: 0,
                  vulnerable_deps: 0,
                  files_analyzed: 0,
                },
                filesAnalyzed: 0,
                totalFiles: 0,
                contract: { enabled: false },
              },
              { status: 200 },
            );
          }
        }
        throw insertError;
      }

      try {
        if (!supabase) throw new Error("Supabase admin unavailable");
        await supabase.from("scan_jobs").insert({
          id: localIdToUuid(scanJobId),
          user_id: userId,
          repo_full_name: repoFullName,
          repo_hash: repoHash,
          pr_number: scanType === "PR" ? prNumber : null,
          pr_commit_sha: commitSha,
          dedup_key: dedupKey,
          scan_priority: "P2",
          scan_type: scanType,
          status: "PROCESSING",
          created_at: new Date().toISOString(),
          metadata: {
            scan_type: scanType,
            risk_score: 0,
            execution_time_ms: 0,
            breakdown: {
              secrets: 0,
              injections: 0,
              vulnerable_deps: 0,
              files_analyzed: 0,
              total_files: 0,
            },
            findings: [],
            totalFiles: 0,
            filesAnalyzed: 0,
          },
        });
      } catch (_ignore) {
        /* best-effort sync to Supabase */
      }

      const updateProgress = (analyzed: number, total: number) => {
        db.prepare(
          `UPDATE scan_jobs SET metadata = ?, updated_at = datetime('now') WHERE id = ?`,
        ).run(
          JSON.stringify({
            scan_type: scanType,
            risk_score: 0,
            execution_time_ms: 0,
            breakdown: {
              secrets: 0,
              injections: 0,
              vulnerable_deps: 0,
              files_analyzed: analyzed,
              total_files: total,
            },
            findings: [],
            totalFiles: total,
            filesAnalyzed: analyzed,
          }),
          scanJobId,
        );
      };

      let prevFindings: ForensicFinding[] = [];
      let prevScanDate: string | null = null;
      if (scanType === "BASELINE") {
        const prevScan = db
          .prepare(
            `SELECT metadata, created_at FROM scan_jobs WHERE repo_hash = ? AND user_id = ? AND scan_type = 'BASELINE' AND status = 'COMPLETED' ORDER BY created_at DESC LIMIT 1`,
          )
          .get(repoHash, userId) as
          { metadata: string; created_at: string } | undefined;
        if (prevScan) {
          const parsed = JSON.parse(prevScan.metadata);
          if (parsed.findings) prevFindings = parsed.findings;
          prevScanDate = prevScan.created_at;
        }
      }

      if (scanType === "PR") {
        const files = await getPRFiles(githubToken, repoFullName, prNumber!);
        const ALLOWED_EXTS = [
          ".js",
          ".ts",
          ".jsx",
          ".tsx",
          ".mjs",
          ".cjs",
          ".json",
          ".yml",
          ".yaml",
          ".env",
          ".sh",
          ".ps1",
          ".py",
          ".go",
          "Dockerfile",
        ];
        const jsFiles = files.filter(
          (f) =>
            ALLOWED_EXTS.some((ext) => f.filename.endsWith(ext)) ||
            f.filename === "Dockerfile" ||
            f.filename === ".env" ||
            f.filename === "Jenkinsfile" ||
            /\.gitlab-ci|\.circleci\//.test(f.filename),
        );
        totalJsFiles = jsFiles.length;
        updateProgress(0, Math.min(totalJsFiles, MAX_FILES));

        const filesToProcess = jsFiles.slice(0, MAX_FILES);
        for (let i = 0; i < filesToProcess.length; i += CONCURRENCY) {
          const chunk = filesToProcess.slice(i, i + CONCURRENCY);
          await Promise.all(
            chunk.map(async (file) => {
              try {
                const content = await getRawFileContent(
                  githubToken,
                  file.raw_url,
                );
                filesAnalyzed++;
                const fileFindings = analyze(content, file.filename);
                allFindings = [...allFindings, ...fileFindings];
              } catch (e) {
                console.error(`Error analyzing ${file.filename}`, e);
              }
            }),
          );
          updateProgress(filesAnalyzed, Math.min(totalJsFiles, MAX_FILES));
        }
      } else if (scanType === "BASELINE") {
        const tree = await getRepoTree(githubToken, repoFullName);
        const ALLOWED_EXTS = [
          ".js",
          ".ts",
          ".jsx",
          ".tsx",
          ".mjs",
          ".cjs",
          ".json",
          ".yml",
          ".yaml",
          ".env",
          ".sh",
          ".ps1",
          ".py",
          ".go",
        ];
        const jsFiles = tree.filter(
          (f) =>
            f.type === "blob" &&
            (ALLOWED_EXTS.some((ext) => f.path.endsWith(ext)) ||
              f.path.includes("Dockerfile") ||
              f.path.includes(".env") ||
              f.path.includes("package-lock.json") ||
              f.path.includes("yarn.lock") ||
              f.path.includes("Jenkinsfile") ||
              /\.gitlab-ci|\.circleci\//.test(f.path)),
        );
        totalJsFiles = jsFiles.length;

        jsFiles.sort((a, b) => {
          const aScore =
            a.path.includes("static") ||
            a.path.includes("test") ||
            a.path.includes("public")
              ? 1
              : 0;
          const bScore =
            b.path.includes("static") ||
            b.path.includes("test") ||
            b.path.includes("public")
              ? 1
              : 0;
          return bScore - aScore;
        });

        const filesToProcess = jsFiles.slice(0, MAX_FILES);
        updateProgress(0, Math.min(totalJsFiles, MAX_FILES));

        for (let i = 0; i < filesToProcess.length; i += CONCURRENCY) {
          const chunk = filesToProcess.slice(i, i + CONCURRENCY);
          await Promise.all(
            chunk.map(async (file) => {
              try {
                const content = await getFileContent(
                  githubToken,
                  repoFullName,
                  file.path,
                );
                filesAnalyzed++;
                const fileFindings = analyze(content, file.path);
                allFindings = [...allFindings, ...fileFindings];
              } catch (e) {
                console.error(`Error analyzing ${file.path}`, e);
              }
            }),
          );
          updateProgress(filesAnalyzed, Math.min(totalJsFiles, MAX_FILES));
        }
      }

      const deduped: ForensicFinding[] = [];
      const seen = new Map<string, ForensicFinding>();
      for (const f of allFindings) {
        const fileMatch = f.message.match(/'([^']+)'$/);
        const filePath = fileMatch ? fileMatch[1] : "unknown";
        const key = `${filePath}::${f.type}::${f.source_engine || "UNKNOWN"}`;
        const existing = seen.get(key);
        if (!existing || (f.riskLevel || 0) > (existing.riskLevel || 0)) {
          seen.set(key, f);
        }
      }
      deduped.push(...seen.values());

      const productionFindings = deduped.filter(
        (f) => f.context === "PRODUCTION" || !f.context,
      );
      const testFindings = deduped.filter(
        (f) => f.context === "TEST_FIXTURE" || f.context === "SANDBOX",
      );

      const LAMBDA = 2.0;
      const findingsByFile: Record<string, ForensicFinding[]> = {};
      for (const finding of productionFindings) {
        const fileMatch = finding.message.match(/'([^']+)'$/);
        const filePath = fileMatch ? fileMatch[1] : "unknown";
        if (!findingsByFile[filePath]) findingsByFile[filePath] = [];
        findingsByFile[filePath].push(finding);
      }

      const fileRisks: number[] = [];
      for (const [filePath, findings] of Object.entries(findingsByFile)) {
        const depth = filePath.split("/").length;
        const d_path = Math.max(0.5, 1.2 - depth * 0.05);
        let p_survival = 1.0;
        for (const f of findings) {
          const s_i = (f.riskLevel || 0) / 10.0;
          let w_ctx = 1.0;
          if (f.type === "MALICIOUS_DOWNLOAD_EXEC_CHAIN") w_ctx = 1.5;
          else if (f.type === "OS_COMMAND_INJECTION") w_ctx = 1.2;
          else if (f.type === "SENSITIVE_PATH_ACCESS") w_ctx = 1.1;
          const i_i = Math.min(0.99, s_i * w_ctx * d_path);
          p_survival *= 1 - i_i;
        }
        const risk_file = 1 - Math.exp(-LAMBDA * (1 - p_survival));
        fileRisks.push(risk_file);
      }

      let riskScore = 0;
      let jitter = 0;
      let oracle_trace: Record<string, number> | null = null;

      if (fileRisks.length > 0) {
        const max_risk = Math.max(...fileRisks);
        const avg_risk =
          fileRisks.reduce((sum, r) => sum + r, 0) / fileRisks.length;
        const gamma = 0.25;
        const raw_global = max_risk + gamma * avg_risk;
        const lambda = scanType === "PR" ? 2.5 : 2.1;
        const score_global = 1 - Math.exp(-lambda * raw_global);
        const alpha = 0.03;
        const j_seed =
          repoFullName.length * 31 +
          productionFindings.length * 13 +
          (scanType === "PR" ? 101 : 7);
        const j_byte = j_seed % 255;
        jitter = (j_byte / 255) * 2 * alpha - alpha;
        const r_final = score_global + jitter;
        riskScore = Math.min(100, Math.max(0, Math.round(r_final * 100)));
        const confidence_score = Math.min(
          0.99,
          max_risk * 0.7 + Math.min(productionFindings.length, 5) * 0.06,
        );
        oracle_trace = {
          max_risk,
          avg_risk,
          raw_global,
          dampened_score: score_global,
          jitter_applied: jitter,
          final_score: r_final,
          lambda_used: lambda,
          gamma_used: gamma,
          confidence_score,
        };
      }

      const secrets = productionFindings.filter(
        (f) =>
          f.type === "SENSITIVE_PATH_ACCESS" ||
          f.type === "CREDENTIAL_EXFILTRATION" ||
          f.type === "HARDCODED_SECRET" ||
          f.type === "ENV_FILE_LEAK",
      ).length;
      const injections = productionFindings.filter(
        (f) =>
          f.type === "UNSAFE_EVAL" ||
          f.type === "OS_COMMAND_INJECTION" ||
          f.type === "MALICIOUS_DOWNLOAD_EXEC_CHAIN" ||
          f.type === "SQL_INJECTION_RISK" ||
          f.type === "DOM_XSS_INJECTION" ||
          f.type === "BEHAVIOR_GRAPH",
      ).length;
      const vulnerable_deps = productionFindings.filter(
        (f) =>
          f.type === "MALICIOUS_LIFECYCLE_SCRIPT" ||
          f.type === "MALICIOUS_DEPENDENCY",
      ).length;
      const breakdown = {
        secrets,
        injections,
        vulnerable_deps,
        files_analyzed: filesAnalyzed,
      };
      const totalToScan = Math.min(totalJsFiles, MAX_FILES);

      const topAlerts = productionFindings.map((f) => {
        const fileMatch = f.message.match(/'([^']+)'$/);
        const _file = fileMatch ? fileMatch[1] : "unknown";
        const highConfidenceTypes = [
          "SENSITIVE_PATH_ACCESS",
          "CREDENTIAL_EXFILTRATION",
          "HARDCODED_SECRET",
          "ENV_FILE_LEAK",
          "UNSAFE_EVAL",
          "OS_COMMAND_INJECTION",
          "MALICIOUS_DOWNLOAD_EXEC_CHAIN",
          "MALICIOUS_LIFECYCLE_SCRIPT",
          "MALICIOUS_DEPENDENCY",
        ];
        const mediumConfidenceTypes = [
          "BEHAVIOR_GRAPH",
          "SQL_INJECTION_RISK",
          "DOM_XSS_INJECTION",
        ];
        const confidence = highConfidenceTypes.includes(f.type)
          ? "HIGH"
          : mediumConfidenceTypes.includes(f.type)
            ? "MEDIUM"
            : "LOW";
        return {
          type: f.type,
          _file,
          riskLevel: f.riskLevel || 0,
          description: f.message,
          snippet: f.evidence || "",
          pr_url:
            scanType === "PR"
              ? `https://github.com/${repoFullName}/pull/${prNumber}/files`
              : "",
          line_number: f.evidence ? 1 : undefined,
          source_engine: f.source_engine || "UNKNOWN",
          context: f.context || "PRODUCTION",
          metadata: { ...f.metadata, confidence },
        };
      });

      const severityBand =
        riskScore >= 80
          ? "CRITICAL"
          : riskScore >= 50
            ? "HIGH"
            : riskScore >= 20
              ? "SUSPICIOUS"
              : "INFO";
      let scanStatus = "COMPLETED";
      if (filesAnalyzed === 0) scanStatus = "SCAN_ABORTED";
      else if (scanType === "BASELINE" && filesAnalyzed < totalJsFiles)
        scanStatus = "PARTIAL_SCAN";
      else if (deduped.some((f) => f.type === "PARSER_FAILURE"))
        scanStatus = "PARSER_FAILURE";
      else if (riskScore === 0) scanStatus = "CLEAN";

      const differential = {
        new_findings: 0,
        resolved_findings: 0,
        changed_findings: 0,
        prev_scan_date: prevScanDate,
      };
      if (scanType === "BASELINE" && prevFindings.length > 0) {
        const prevKeys = new Set(
          prevFindings.map(
            (f) =>
              `${f.message.match(/'([^']+)'$/)?.[1] || "unknown"}::${f.type}`,
          ),
        );
        const currKeys = new Set(
          deduped.map(
            (f) =>
              `${f.message.match(/'([^']+)'$/)?.[1] || "unknown"}::${f.type}`,
          ),
        );
        differential.new_findings = [...currKeys].filter(
          (k) => !prevKeys.has(k),
        ).length;
        differential.resolved_findings = [...prevKeys].filter(
          (k) => !currKeys.has(k),
        ).length;
        let changed = 0;
        for (const f of deduped) {
          const fKey = `${f.message.match(/'([^']+)'$/)?.[1] || "unknown"}::${f.type}`;
          const prev = prevFindings.find((p) => {
            const pKey = `${p.message.match(/'([^']+)'$/)?.[1] || "unknown"}::${p.type}`;
            return pKey === fKey;
          });
          if (prev && Math.abs((prev.riskLevel || 0) - (f.riskLevel || 0)) >= 2)
            changed++;
        }
        differential.changed_findings = changed;
      }

      const metadata = {
        scan_type: scanType,
        risk_score: riskScore,
        execution_time_ms: Date.now() - scanStartTime,
        breakdown: { ...breakdown, total_files: totalToScan },
        findings: topAlerts,
        oracle_trace,
        totalFiles: totalToScan,
        filesAnalyzed,
        differential,
        prev_scan_date: prevScanDate,
      };

      db.prepare(
        `UPDATE scan_jobs SET status = ?, metadata = ?, updated_at = datetime('now') WHERE id = ?`,
      ).run(scanStatus, JSON.stringify(metadata), scanJobId);

      try {
        if (!supabase) throw new Error("Supabase admin unavailable");
        await supabase
          .from("scan_jobs")
          .update({
            status: scanStatus,
            metadata: JSON.stringify(metadata),
            updated_at: new Date().toISOString(),
          })
          .eq("id", scanJobId);
      } catch (_ignore) {
        /* best-effort sync to Supabase */
      }

      // Security Contract validation
      let contractViolations: ContractViolation[] = [];
      let activeContract: SecurityContract | null = null;
      try {
        const contracts = db
          .prepare("SELECT * FROM security_contracts WHERE user_id = ?")
          .all(userId) as SecurityContract[];
        const parsedContracts = contracts.map((c) => ({
          ...c,
          rules: JSON.parse(c.rules as unknown as string),
        }));
        activeContract = getActiveContract(parsedContracts, repoFullName);
        if (activeContract) {
          contractViolations = validateContract(activeContract, topAlerts);
          const summary = buildContractSummary(contractViolations);
          if (summary.blocked) {
            const blockedMessage = `Security Contract blocked: ${summary.critical} critical violation(s) found.`;
            console.error(
              `[CONTRACT] Forensics scan blocked for ${repoFullName} — ${blockedMessage}`,
            );
            return NextResponse.json(
              {
                error: blockedMessage,
                contract: {
                  enabled: true,
                  violations: contractViolations,
                  summary,
                },
              },
              { status: 403 },
            );
          }
        }
      } catch (e) {
        console.error("[CONTRACT] Validation error:", e);
      }

      const contractBlock = activeContract
        ? {
            enabled: true,
            violations: contractViolations,
            summary: buildContractSummary(contractViolations),
          }
        : { enabled: false };

      const responseBody = {
        success: true as const,
        summary: {
          scan_status: scanStatus,
          risk_score: riskScore,
          severity_band: severityBand,
          findings_count: topAlerts.length,
          production_findings: productionFindings.length,
          test_findings: testFindings.length,
          files_analyzed: filesAnalyzed,
          total_files: totalToScan,
        },
        findings: topAlerts,
        sandbox_findings: testFindings,
        differential,
        riskScore,
        breakdown: {
          secrets: breakdown.secrets,
          injections: breakdown.injections,
          vulnerable_deps: breakdown.vulnerable_deps,
          files_analyzed: breakdown.files_analyzed,
        },
        filesAnalyzed,
        totalFiles: totalToScan,
        contract: contractBlock,
      };

      const signature: SignatureBlock = signReport(
        {
          scan_id: scanJobId,
          risk_score: riskScore,
          severity_band: severityBand,
          findings_count: topAlerts.length,
          findings: topAlerts,
          summary: responseBody.summary,
        },
        gate.plan ?? "NONE",
      );

      return NextResponse.json({ ...responseBody, signature });
    } catch (error: unknown) {
      console.error("[FORENSICS] Analysis error:", error);
      return NextResponse.json(
        {
          error: getPublicErrorMessage(error),
          code: "FORENSICS_ANALYSIS_FAILED",
        },
        { status: 500 },
      );
    }
  });
}
