import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { resolveGroupIntegrationContext } from "@/lib/groups/service";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";
import { recordMachineActivity, resolveRequestMachine } from "@/lib/machine-activity";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type RouteContext = { params: Promise<{ reservationId: string }> };
const COUNT_KEYS = ["critical", "high", "medium", "low"] as const;

function safeCount(value: unknown) { return typeof value === "number" && Number.isInteger(value) && value >= 0 ? Math.min(value, 1_000_000) : 0; }
function safeText(value: unknown, max: number) { return typeof value === "string" ? value.normalize("NFKC").replace(/[\u0000-\u001f\u007f-\u009f]/gu, "").slice(0, max) : ""; }

export async function POST(request: NextRequest, context: RouteContext) {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > 12_000) return NextResponse.json({ error: "Activity metadata payload is too large." }, { status: 413 });
  const { reservationId } = await context.params;
  if (!/^[0-9a-f-]{36}$/i.test(reservationId)) return NextResponse.json({ error: "Invalid reservation id." }, { status: 400 });
  const groupKey = request.headers.get("x-sentinel-group-key");
  const memberKey = request.headers.get("x-sentinel-member-key");
  const repositoryId = request.headers.get("x-sentinel-repository-id");
  if (!groupKey || !memberKey || !repositoryId || !/^[0-9a-f-]{36}$/i.test(repositoryId)) return NextResponse.json({ error: "Group credentials and repository id are required." }, { status: 400 });

  let identity: Record<string, unknown> | null;
  try { identity = await resolveGroupIntegrationContext(groupKey, memberKey, repositoryId); }
  catch { return NextResponse.json({ error: "Group authorization service unavailable." }, { status: 503 }); }
  if (!identity || identity.ok !== true || typeof identity.actor_user_id !== "string" || typeof identity.group_id !== "string") return NextResponse.json({ error: "Group credentials, membership, or repository permissions are invalid.", code: String(identity?.code ?? "INVALID_CREDENTIAL") }, { status: 403 });

  const rate = await checkRepositoryScanRateLimit(`oracle-settle:${identity.actor_user_id}`);
  if (!rate.allowed) return NextResponse.json({ error: rate.degraded ? "Rate limiter unavailable." : "Rate limit exceeded." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });

  let body: Record<string, unknown>;
  try { body = await request.json() as Record<string, unknown>; }
  catch { return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 }); }
  const status = body.status;
  if (!(["COMPLETED", "FAILED", "CANCELLED", "CACHED"] as unknown[]).includes(status)) return NextResponse.json({ error: "status must be COMPLETED, FAILED, CANCELLED, or CACHED." }, { status: 400 });
  const rawCounts = body.findings && typeof body.findings === "object" ? body.findings as Record<string, unknown> : {};
  const machine = resolveRequestMachine(request.headers);
  const metadata = {
    source: "ORACLE_LOCAL",
    execution_id: safeText(body.executionId, 120),
    commit_sha: safeText(body.commitSha, 64),
    pull_request: typeof body.pullRequest === "number" && Number.isInteger(body.pullRequest) && body.pullRequest > 0 ? body.pullRequest : null,
    tool_version: safeText(body.toolVersion, 80),
    duration_ms: safeCount(body.durationMs),
    machine_name: machine.machineName,
    client_ip: machine.clientIp,
    module: machine.module,
    findings: Object.fromEntries(COUNT_KEYS.map((key) => [key, safeCount(rawCounts[key])])),
  };
  if (!metadata.execution_id) return NextResponse.json({ error: "executionId is required." }, { status: 400 });

  const { data, error } = await getSupabaseAdmin().rpc("settle_client_reported_scan_run", {
    p_reservation_id: reservationId,
    p_actor_user_id: identity.actor_user_id,
    p_group_id: identity.group_id,
    p_repository_id: repositoryId,
    p_status: status,
    p_metadata: metadata,
  });
  if (error) return NextResponse.json({ error: "Scan reservation settlement unavailable." }, { status: 503 });
  const result = Array.isArray(data) ? data[0] : data;
  if (!result || result.ok !== true) return NextResponse.json({ error: "Scan reservation could not be settled.", code: String(result?.reason ?? "SETTLEMENT_DENIED") }, { status: 409 });

  await recordMachineActivity({
    userId: String(identity.actor_user_id),
    machine,
    eventType: "scan.local.settle",
    groupId: String(identity.group_id),
    metadata: { reservation_id: reservationId, status, findings: metadata.findings },
  });

  return NextResponse.json({ settled: true, state: result.state, idempotent: result.idempotent === true, provenance: "CLIENT_REPORTED" });
}
