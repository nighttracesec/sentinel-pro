import { NextRequest, NextResponse } from "next/server";
import { getAuthUser } from "@/lib/plan-gate";
import {
  resolveIntelligenceCallerSafe,
  assertRemoteScanCapability,
} from "@/lib/auth/intelligence-auth";
import { withApiQuota } from "@/lib/http/quota";
import { withScanQuota } from "@/lib/http/scan-quota";
import {
  checkRemoteScanRateLimit,
  getScanQueueForTesting,
} from "@/lib/scanner/remote-scan-route-state";
import {
  runRemoteManifestScan,
  MAX_MANIFEST_BYTES,
  SUPPORTED_FORMATS,
  type RemoteScanResult,
} from "@/lib/scanner/remote_scan_service";
import { recordRemoteScanTelemetry } from "@/lib/scanner/remote_scan_telemetry";
import { incrementScanCount } from "@/lib/usage-meter";
import { resolveScanBillingContext } from "@/lib/groups/billing-context";
import { resolveGroupIntegrationContext } from "@/lib/groups/service";
import { getSupabaseAdmin } from "@/lib/admin";
import { recordMachineActivity, resolveRequestMachine } from "@/lib/machine-activity";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// The route owns only the endpoint contract; reusable state and test controls
// live in a sibling module so Next's App Router type surface stays valid.

type ScanJobOutcome =
  { kind: "ok"; result: RemoteScanResult } | { kind: "engine-error" };

export async function POST(request: NextRequest) {
  const sessionUser = await getAuthUser();
  const authorization = request.headers.get("authorization") ?? "";
  const bearerToken = authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length).trim()
    : null;

  const groupKey = request.headers.get("x-sentinel-group-key");
  const memberKey = request.headers.get("x-sentinel-member-key");
  const repositoryId = request.headers.get("x-sentinel-repository-id");
  let groupIdentity: Record<string, unknown> | null = null;
  if (groupKey || memberKey || repositoryId) {
    if (!groupKey || !memberKey || !repositoryId || !/^[0-9a-f-]{36}$/i.test(repositoryId)) return NextResponse.json({ error: "Group key, member key, and repository id are required." }, { status: 400 });
    try { groupIdentity = await resolveGroupIntegrationContext(groupKey, memberKey, repositoryId); }
    catch { return NextResponse.json({ error: "Group authorization service unavailable." }, { status: 503 }); }
    if (!groupIdentity || groupIdentity.ok !== true || typeof groupIdentity.actor_user_id !== "string") return NextResponse.json({ error: "Group credentials or repository permission are invalid.", code: String(groupIdentity?.code ?? "INVALID_CREDENTIAL") }, { status: 403 });
  }
  let caller: { subjectId: string; mode: "session" | "token" | "group"; scopes?: string[] };
  if (groupIdentity) caller = { subjectId: String(groupIdentity.actor_user_id), mode: "group" as const };
  else {
    const resolution = await resolveIntelligenceCallerSafe({ sessionUser: sessionUser ? { id: sessionUser.subjectId } : null, bearerToken });
    if (!resolution.ok) return NextResponse.json({ error: resolution.error }, { status: resolution.status });
    caller = resolution.caller;
  }

  if (caller.mode !== "group") {
    const gate = await assertRemoteScanCapability(caller.subjectId, caller);
    if (!gate.ok) {
      return NextResponse.json(
        { error: gate.error, code: gate.code },
        { status: gate.status },
      );
    }
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid request body." },
      { status: 400 },
    );
  }

  const record = (body ?? {}) as { manifest?: unknown; format?: unknown };
  const manifest = typeof record.manifest === "string" ? record.manifest : "";
  const format = typeof record.format === "string" ? record.format : "";

  if (!SUPPORTED_FORMATS.includes(format)) {
    return NextResponse.json(
      { error: `Unsupported format '${format}'. Supported: ['npm'].` },
      { status: 400 },
    );
  }
  if (!manifest.trim()) {
    return NextResponse.json(
      { error: "Manifest is required." },
      { status: 400 },
    );
  }
  if (Buffer.byteLength(manifest, "utf8") > MAX_MANIFEST_BYTES) {
    return NextResponse.json(
      {
        error: `Manifest too large. Maximum ${MAX_MANIFEST_BYTES} bytes (npm package.json).`,
        limitBytes: MAX_MANIFEST_BYTES,
      },
      { status: 413 },
    );
  }

  const startedAt = performance.now();
  const billing = await resolveScanBillingContext({ actorUserId: caller.subjectId, groupId: groupIdentity ? String(groupIdentity.group_id) : null, repositoryId: groupIdentity ? repositoryId : null });
  if (!billing.ok) return NextResponse.json({ error: "Scan is not authorized for this billing context.", code: billing.code }, { status: billing.status });
  const { billingOwnerId, plan, groupId } = billing.context;
  const gate = await assertRemoteScanCapability(billingOwnerId, caller.mode === "group" ? undefined : caller);
  if (!gate.ok) return NextResponse.json({ error: gate.error, code: gate.code }, { status: gate.status });

  // Unit reserved at admission, refunded by the wrapper on any >=400 below, so
  // a busy engine or a scan timeout does not cost the caller a quota unit.
  const runScan = async () => {
    const rateKey = `${caller.mode}:${caller.subjectId}`;
    const rate = checkRemoteScanRateLimit(rateKey);
    if (!rate.allowed) {
      recordRemoteScanTelemetry({
        success: false,
        durationMs: performance.now() - startedAt,
        rateLimited: true,
      });
      return NextResponse.json(
        { error: "Rate limit exceeded. Retry shortly." },
        {
          status: 429,
          headers: { "Retry-After": String(rate.retryAfterSeconds) },
        },
      );
    }

    const outcome = await getScanQueueForTesting().run(async (): Promise<ScanJobOutcome> => {
      try {
        const result = await runRemoteManifestScan(manifest);
        return { kind: "ok", result };
      } catch {
        return { kind: "engine-error" };
      }
    });

    if (!outcome.ok) {
      recordRemoteScanTelemetry({
        success: false,
        durationMs: performance.now() - startedAt,
        busyRejected: true,
      });
      if (outcome.reason === "busy") {
        return NextResponse.json(
          { error: "Scan engine is busy. Retry shortly." },
          { status: 503 },
        );
      }
      return NextResponse.json({ error: "Scan timed out." }, { status: 503 });
    }

    if (outcome.value.kind === "engine-error") {
      recordRemoteScanTelemetry({
        success: false,
        durationMs: performance.now() - startedAt,
        rejected: true,
      });
      return NextResponse.json({ error: "Scan failed." }, { status: 500 });
    }

    const result = outcome.value.result;
    await incrementScanCount(caller.subjectId);
    const machine = resolveRequestMachine(request.headers, record);
    let activityRecorded = true;
    if (groupId && repositoryId) {
      const { error: activityError } = await getSupabaseAdmin().from("collaboration_group_activity").insert({
        group_id: groupId, actor_user_id: caller.subjectId, platform: "CLI", event_type: "REMOTE_MANIFEST_SCAN_COMPLETED",
        resource_type: "REPOSITORY", resource_id: repositoryId, status: "SUCCESS", provenance: "SERVER_VERIFIED",
        metadata: {
          findings_count: result.findings.length,
          format,
          machine_name: machine.machineName,
          client_ip: machine.clientIp,
          module: machine.module,
          signals: result.findings.slice(0, 100).map((finding) => ({
            ruleId: typeof finding.ruleId === "string" ? finding.ruleId.slice(0, 120) : undefined,
            severity: typeof finding.severity === "string" ? finding.severity.slice(0, 30) : "UNSPECIFIED",
            title: typeof finding.title === "string" ? finding.title.slice(0, 180) : "Finding",
          })),
        },
      });
      activityRecorded = !activityError;
    }
    recordRemoteScanTelemetry({
      success: true,
      durationMs: performance.now() - startedAt,
      findingsCount: result.findings.length,
    });
    await recordMachineActivity({
      userId: caller.subjectId,
      machine,
      eventType: "scan.remote",
      groupId: groupId ?? null,
      resource: `manifest:${format}`,
      metadata: { findings_count: result.findings.length, format, repository_id: repositoryId ?? null },
    });

    return NextResponse.json(groupId ? { ...result, activityRecorded } : result);
  };

  return withApiQuota(
    billingOwnerId,
    plan,
    async () => {
      if (groupId) {
        return withScanQuota({
          billingOwnerId,
          actorUserId: caller.subjectId,
          plan,
          idempotencyKey: request.headers.get("idempotency-key") ?? "",
          groupId,
          repositoryId: repositoryId ?? undefined,
        }, runScan);
      }
      return runScan();
    },
    {
      onDenied: () =>
        recordRemoteScanTelemetry({
          success: false,
          durationMs: performance.now() - startedAt,
          quotaBlocked: true,
        }),
    },
  );
}
