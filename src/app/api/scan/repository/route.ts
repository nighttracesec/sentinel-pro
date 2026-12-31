import { NextRequest, NextResponse } from "next/server";
import { getAuthUser } from "@/lib/plan-gate";
import {
  resolveIntelligenceCallerSafe,
  assertRemoteScanCapability,
} from "@/lib/auth/intelligence-auth";
import { withApiQuota } from "@/lib/http/quota";
import { withScanQuota } from "@/lib/http/scan-quota";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";
import {
  MAX_ARCHIVE_BYTES,
  createRepositoryScan,
  getRepositoryScanByReservation,
  validateArchiveRequest,
} from "@/lib/scanner/repository_scan_service";
import { wakeRepositoryScanWorker } from "@/lib/scanner/wake-worker";
import { resolveScanBillingContext } from "@/lib/groups/billing-context";
import { resolveGroupIntegrationContext } from "@/lib/groups/service";
import { resolveRequestMachine } from "@/lib/machine-activity";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const COMMIT_SHA_RE = /^[0-9a-f]{7,64}$/i;

/**
 * POST /api/scan/repository — enqueue a hosted repository scan.
 *
 * Body: gzip tar archive (Content-Type: application/gzip or equivalent).
 * Optional headers: `x-sentinel-repo-label`, `x-sentinel-commit-sha`.
 * Answers 202 { scanId, status: 'PENDING' }. The archive is handed to the
 * worker through private Storage; it is destroyed when the scan terminates.
 */
export async function POST(request: NextRequest) {
  const sessionUser = await getAuthUser();
  const authorization = request.headers.get("authorization") ?? "";
  const bearerToken = authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length).trim()
    : null;

  // Fail closed: a missing/invalid credential is 401, an unreachable auth
  // backend is 503. Never a 500 from auth, never an authorization.
  const groupKey = request.headers.get("x-sentinel-group-key");
  const memberKey = request.headers.get("x-sentinel-member-key");
  const requestedRepositoryId = request.headers.get("x-sentinel-repository-id");
  let groupIdentity: Record<string, unknown> | null = null;
  if (groupKey || memberKey) {
    if (!groupKey || !memberKey || !requestedRepositoryId) return NextResponse.json({ error: "Group and member credentials plus a repository id are required." }, { status: 400 });
    try { groupIdentity = await resolveGroupIntegrationContext(groupKey, memberKey, requestedRepositoryId); }
    catch { return NextResponse.json({ error: "Group authorization service unavailable." }, { status: 503 }); }
    if (!groupIdentity || groupIdentity.ok !== true || typeof groupIdentity.actor_user_id !== "string") return NextResponse.json({ error: "Group credentials or repository permission are invalid." , code: String(groupIdentity?.code ?? "INVALID_CREDENTIAL") }, { status: 403 });
  }
  let caller: { subjectId: string; mode: "session" | "token" | "group"; scopes?: string[] };
  if (groupIdentity) caller = { subjectId: String(groupIdentity.actor_user_id), mode: "group" as const };
  else {
    const resolution = await resolveIntelligenceCallerSafe({ sessionUser: sessionUser ? { id: sessionUser.subjectId } : null, bearerToken });
    if (!resolution.ok) return NextResponse.json({ error: resolution.error }, { status: resolution.status });
    caller = resolution.caller;
  }

  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_ARCHIVE_BYTES) {
    return NextResponse.json(
      {
        error: `Repository archive too large. Maximum ${MAX_ARCHIVE_BYTES} bytes.`,
      },
      { status: 413 },
    );
  }

  const archive = Buffer.from(await request.arrayBuffer());
  const validation = validateArchiveRequest(
    request.headers.get("content-type"),
    archive.byteLength,
  );
  if (!validation.ok) {
    return NextResponse.json(
      { error: validation.error },
      { status: validation.status },
    );
  }

  // Quota is reserved here and refunded by the wrapper if anything below fails,
  // so the unit is not charged for a request that never enqueued a scan.
  const groupId = groupIdentity ? String(groupIdentity.group_id) : request.headers.get("x-sentinel-group-id");
  const repositoryId = groupIdentity ? requestedRepositoryId : request.headers.get("x-sentinel-repository-id");
  const billing = await resolveScanBillingContext({ actorUserId: caller.subjectId, groupId, repositoryId });
  if (!billing.ok) return NextResponse.json({ error: "Scan is not authorized for this billing context.", code: billing.code }, { status: billing.status });
  const { plan, billingOwnerId } = billing.context;
  const gate = await assertRemoteScanCapability(billingOwnerId, caller.mode === "group" ? undefined : caller);
  if (!gate.ok) return NextResponse.json({ error: gate.error, code: gate.code }, { status: gate.status });
  const idempotencyKey = request.headers.get("idempotency-key") ?? "";
  return withApiQuota(
    billingOwnerId,
    plan,
    async () => {
      const rate = await checkRepositoryScanRateLimit(
        `${caller.mode}:${caller.subjectId}`,
      );
      if (!rate.allowed) {
        // `degraded` means the shared counter could not be consulted and the
        // limiter failed closed. That is a control-plane outage, not the caller
        // being over its limit, so it is a 503 and not a 429.
        if (rate.degraded) {
          return NextResponse.json(
            { error: "Rate limiter unavailable. Retry shortly." },
            {
              status: 503,
              headers: { "Retry-After": String(rate.retryAfterSeconds) },
            },
          );
        }
        return NextResponse.json(
          { error: "Rate limit exceeded. Retry shortly." },
          {
            status: 429,
            headers: { "Retry-After": String(rate.retryAfterSeconds) },
          },
        );
      }

      return withScanQuota({
        billingOwnerId,
        actorUserId: caller.subjectId,
        plan,
        idempotencyKey,
        groupId: billing.context.groupId ?? undefined,
        repositoryId: billing.context.repositoryId ?? undefined,
      }, async (reservationId) => {
      const rawLabel = request.headers.get("x-sentinel-repo-label");
      const repoLabel = rawLabel ? rawLabel.trim().slice(0, 255) : null;
      const rawSha = request.headers.get("x-sentinel-commit-sha");
      const commitSha = rawSha && COMMIT_SHA_RE.test(rawSha.trim()) ? rawSha.trim().toLowerCase() : null;
      const machine = resolveRequestMachine(request.headers);
      try {
        const created = await createRepositoryScan({ ownerId: billingOwnerId, scanReservationId: reservationId, groupId: billing.context.groupId, repositoryId: billing.context.repositoryId, archive, repoLabel, commitSha, machine, actorUserId: caller.subjectId });
        // The durable queue row is authoritative. A missed wake is recovered by
        // the worker poller and must not refund a scan already enqueued.
        await wakeRepositoryScanWorker().catch(() => {});
        return NextResponse.json(created, { status: 202 });
      } catch {
        return NextResponse.json({ error: "Failed to enqueue repository scan." }, { status: 502 });
      }
      }, async (reservationId) => {
        const existing = await getRepositoryScanByReservation(reservationId, billingOwnerId);
        return existing
          ? NextResponse.json(existing, { status: 202 })
          : NextResponse.json({ error: "Scan reservation is already being processed." }, { status: 202 });
      });
    },
  );
}
