import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, getGroupAccess, groupRepositoryPermissionAllowed } from "@/lib/groups/service";
import { authorizeRepositoryScanRead } from "@/lib/groups/service";
import { getRepositoryScanResult, isSafeScanId } from "@/lib/scanner/repository_scan_service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string; activityId: string }> };
const UUID = /^[0-9a-f-]{36}$/i;

function safeFindings(value: unknown) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 100).map((item) => {
    const finding = item && typeof item === "object" ? item as Record<string, unknown> : {};
    return {
      ruleId: typeof finding.ruleId === "string" ? finding.ruleId.slice(0, 120) : typeof finding.type === "string" ? finding.type.slice(0, 120) : undefined,
      severity: typeof finding.severity === "string" ? finding.severity.slice(0, 30) : "UNSPECIFIED",
      title: typeof finding.title === "string" ? finding.title.slice(0, 180) : "Finding",
      path: typeof finding.filePath === "string" ? finding.filePath.slice(0, 300) : typeof finding.file === "string" ? finding.file.slice(0, 300) : undefined,
    };
  });
}

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId, activityId } = await params;
  if (!UUID.test(groupId) || !UUID.test(activityId)) return NextResponse.json({ error: "Activity not found." }, { status: 404 });
  const access = await getGroupAccess(user.id, groupId, "VIEW_ACTIVITY");
  if (!access) return NextResponse.json({ error: "Activity not found." }, { status: 404 });
  const db = getSupabaseAdmin();
  const { data: event, error } = await db.from("collaboration_group_activity").select("id,actor_user_id,resource_type,resource_id,scan_id,metadata").eq("id", activityId).eq("group_id", groupId).maybeSingle();
  if (error) return NextResponse.json({ error: "Unable to load scan details." }, { status: 503 });
  if (!event || event.resource_type !== "REPOSITORY" || !event.resource_id || !UUID.test(event.resource_id)) return NextResponse.json({ error: "Scan details not found." }, { status: 404 });
  if (!(await groupRepositoryPermissionAllowed(user.id, groupId, event.resource_id, "VIEW_SCAN_RESULTS"))) return NextResponse.json({ error: "Repository results are not authorized." }, { status: 403 });
  if (!event.scan_id) {
    const metadata = event.metadata && typeof event.metadata === "object" ? event.metadata as Record<string, unknown> : {};
    return NextResponse.json({ status: "COMPLETED", source: "SERVER_VERIFIED", result: { signals: safeFindings(metadata.signals), summary: { findings_count: metadata.findings_count, format: metadata.format } } });
  }

  // PR scans live in scan_jobs while queued archive scans live in repository_scans.
  const { data: job, error: jobError } = await db.from("scan_jobs").select("id,status,metadata,repo_full_name,pr_number,created_at").eq("id", event.scan_id).eq("user_id", event.actor_user_id ?? "").maybeSingle();
  if (jobError) return NextResponse.json({ error: "Unable to load scan record." }, { status: 503 });
  if (job) {
    const metadata = job.metadata && typeof job.metadata === "object" ? job.metadata as Record<string, unknown> : {};
    return NextResponse.json({
      status: job.status,
      source: "SERVER_VERIFIED",
      result: {
        repo: job.repo_full_name,
        pullRequest: job.pr_number,
        verdict: metadata.verdict,
        riskScore: metadata.risk_score,
        breakdown: metadata.breakdown,
        signals: safeFindings(metadata.findings ?? metadata.topAlerts),
      },
    });
  }

  if (!isSafeScanId(event.scan_id)) return NextResponse.json({ error: "Scan details not found." }, { status: 404 });
  const ownerId = await authorizeRepositoryScanRead({ scanId: event.scan_id, actorId: user.id });
  if (!ownerId) return NextResponse.json({ error: "Scan details not found." }, { status: 404 });
  const outcome = await getRepositoryScanResult(event.scan_id, ownerId);
  if (!outcome?.ok) return NextResponse.json({ error: "Scan result is not available.", status: outcome?.scanStatus }, { status: outcome?.status ?? 404 });
  const result = outcome.result as Record<string, unknown>;
  return NextResponse.json({ status: "COMPLETED", source: "SERVER_VERIFIED", result: { signals: safeFindings(result.signals) } });
}
