import { NextResponse } from "next/server";
import { createClient } from "@/utils/supabase/server";
import { resolveIntelligenceCallerSafe } from "@/lib/auth/intelligence-auth";
import { getGroupAccess, resolveGroupIntegrationContext } from "@/lib/groups/service";
import { recordMachineActivity, resolveRequestMachine } from "@/lib/machine-activity";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 16 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,120}$/;
const ALLOWED_EVENT_TYPES = new Set([
  "scan.local",
  "scan.local.report",
  "scan.local.complete",
  "scan.local.failed",
]);

function safeCount(value: unknown): number {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(Math.floor(n), 1_000_000_000);
}

function hasScanScope(caller: { mode: string; scopes?: string[] }): boolean {
  if (caller.mode !== "token") return true;
  const scopes = caller.scopes ?? ["consumer"];
  return scopes.includes("consumer") || scopes.includes("scan");
}

export async function POST(request: Request) {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Request body too large." }, { status: 413 });
  }

  const groupKey = request.headers.get("x-sentinel-group-key")?.trim() ?? "";
  const memberKey = request.headers.get("x-sentinel-member-key")?.trim() ?? "";
  const repositoryId = request.headers.get("x-sentinel-repository-id")?.trim() ?? "";

  let actorId = "";
  let groupId: string | null = null;

  if (groupKey || memberKey || repositoryId) {
    if (!groupKey || !memberKey || !repositoryId) {
      return NextResponse.json({ error: "Incomplete group integration credentials." }, { status: 401 });
    }
    const identity = await resolveGroupIntegrationContext(groupKey, memberKey, repositoryId);
    if (!identity || identity.ok !== true || !identity.actor_user_id || !identity.group_id) {
      return NextResponse.json({ error: "Invalid group integration credentials." }, { status: 401 });
    }
    actorId = String(identity.actor_user_id);
    groupId = String(identity.group_id);
  } else {
    const supabase = await createClient();
    const { data: { user } } = await supabase.auth.getUser();
    const authHeader = request.headers.get("authorization") ?? "";
    const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;
    if (!user && !bearerToken) {
      return NextResponse.json({ error: "Authentication required." }, { status: 401 });
    }
    const resolution = await resolveIntelligenceCallerSafe({
      sessionUser: user ? { id: user.id } : null,
      bearerToken,
    });
    if (!resolution.ok) {
      return NextResponse.json({ error: resolution.error }, { status: resolution.status });
    }
    if (!hasScanScope(resolution.caller)) {
      return NextResponse.json(
        { error: "Your API token lacks the required scope for this operation." },
        { status: 403 },
      );
    }
    actorId = resolution.caller.subjectId;
  }

  let body: Record<string, unknown> = {};
  try {
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Request body too large." }, { status: 413 });
    }
    const parsed: unknown = raw.trim() ? JSON.parse(raw) : {};
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      body = parsed as Record<string, unknown>;
    }
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const bodyGroupId = typeof body.group_id === "string" ? body.group_id.trim() : "";
  if (!groupId && bodyGroupId) {
    if (!UUID_RE.test(bodyGroupId)) {
      return NextResponse.json({ error: "Invalid group_id." }, { status: 400 });
    }
    const access = await getGroupAccess(actorId, bodyGroupId, "VIEW_ACTIVITY");
    if (!access) {
      return NextResponse.json({ error: "Group not found." }, { status: 404 });
    }
    groupId = bodyGroupId;
  }

  const machine = resolveRequestMachine(request.headers, body);
  const requestedType = typeof body.event_type === "string" ? body.event_type.trim() : "";
  const eventType = ALLOWED_EVENT_TYPES.has(requestedType) ? requestedType : "scan.local.report";

  const repoCandidate =
    typeof body.repositoryFullName === "string"
      ? body.repositoryFullName.trim()
      : typeof body.repository === "string"
        ? body.repository.trim()
        : "";
  const repoLabel =
    typeof body.repo_label === "string" && body.repo_label.trim()
      ? body.repo_label.trim().slice(0, 255)
      : REPO_RE.test(repoCandidate)
        ? repoCandidate
        : null;

  const findingsRaw = (body.findings && typeof body.findings === "object" ? body.findings : {}) as Record<string, unknown>;
  const findings = {
    critical: safeCount(findingsRaw.critical),
    high: safeCount(findingsRaw.high),
    medium: safeCount(findingsRaw.medium),
    low: safeCount(findingsRaw.low),
  };

  const verdict = typeof body.verdict === "string" ? body.verdict.trim().slice(0, 40) : undefined;
  const result = await recordMachineActivity({
    userId: actorId,
    machine,
    eventType,
    groupId,
    resource: repoLabel,
    metadata: {
      repository: repoLabel ?? undefined,
      findings,
      verdict: verdict || undefined,
      duration_ms: safeCount(body.duration_ms),
      status: typeof body.status === "string" ? body.status.slice(0, 40) : undefined,
    },
  });

  if (!result.recorded) {
    return NextResponse.json(
      { error: "Machine activity storage is unavailable. Verify migrations are applied." },
      { status: 503 },
    );
  }

  return NextResponse.json(
    {
      recorded: true,
      event_type: eventType,
      machine_name: machine.machineName,
      client_ip: machine.clientIp,
      module: machine.module,
      group_id: groupId,
    },
    { status: 201 },
  );
}
