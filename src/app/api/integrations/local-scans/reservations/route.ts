import { NextRequest, NextResponse } from "next/server";
import { resolveGroupIntegrationContext } from "@/lib/groups/service";
import { resolveScanBillingContext } from "@/lib/groups/billing-context";
import { reserveScanQuota } from "@/lib/scan-quota";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";
import { getSupabaseAdmin } from "@/lib/admin";
import { recordMachineActivity, resolveRequestMachine } from "@/lib/machine-activity";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function credentials(request: NextRequest) {
  return {
    groupKey: request.headers.get("x-sentinel-group-key"),
    memberKey: request.headers.get("x-sentinel-member-key"),
    repositoryId: request.headers.get("x-sentinel-repository-id"),
  };
}

export async function POST(request: NextRequest) {
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > 4_000) return NextResponse.json({ error: "Reservation payload is too large." }, { status: 413 });
  const auth = credentials(request);
  if (!auth.groupKey || !auth.memberKey || !auth.repositoryId || !/^[0-9a-f-]{36}$/i.test(auth.repositoryId)) {
    return NextResponse.json({ error: "Group key, member key, and repository id are required." }, { status: 400 });
  }
  const idempotencyKey = request.headers.get("idempotency-key") ?? "";
  if (!/^[\x21-\x7E]{8,128}$/.test(idempotencyKey)) return NextResponse.json({ error: "A valid Idempotency-Key header is required." }, { status: 400 });
  let body: Record<string, unknown>;
  try { body = await request.json() as Record<string, unknown>; }
  catch { return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 }); }
  const requestedRepository = typeof body.repositoryFullName === "string" ? body.repositoryFullName.trim().toLowerCase() : "";
  if (!/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/.test(requestedRepository)) return NextResponse.json({ error: "repositoryFullName is required." }, { status: 400 });

  let identity: Record<string, unknown> | null;
  try { identity = await resolveGroupIntegrationContext(auth.groupKey, auth.memberKey, auth.repositoryId); }
  catch { return NextResponse.json({ error: "Group authorization service unavailable." }, { status: 503 }); }
  if (!identity || identity.ok !== true || typeof identity.actor_user_id !== "string" || typeof identity.group_id !== "string") {
    return NextResponse.json({ error: "Group credentials, membership, or repository permissions are invalid.", code: String(identity?.code ?? "INVALID_CREDENTIAL") }, { status: 403 });
  }

  const { data: repository, error: repositoryError } = await getSupabaseAdmin().from("repositories").select("github_full_name").eq("id", auth.repositoryId).maybeSingle();
  if (repositoryError) return NextResponse.json({ error: "Repository authorization lookup unavailable." }, { status: 503 });
  const canonicalRepository = typeof repository?.github_full_name === "string" ? repository.github_full_name.trim().toLowerCase() : "";
  if (!canonicalRepository || requestedRepository !== canonicalRepository) return NextResponse.json({ error: "Oracle repository does not match the authorized Cloud repository.", code: "REPOSITORY_MISMATCH" }, { status: 403 });

  const rate = await checkRepositoryScanRateLimit(`oracle-local:${identity.actor_user_id}`);
  if (!rate.allowed) return NextResponse.json({ error: rate.degraded ? "Rate limiter unavailable." : "Rate limit exceeded.", code: rate.degraded ? "RATE_LIMITER_UNAVAILABLE" : "RATE_LIMITED" }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });

  const billing = await resolveScanBillingContext({ actorUserId: identity.actor_user_id, groupId: identity.group_id, repositoryId: auth.repositoryId });
  if (!billing.ok || billing.context.billingOwnerId !== identity.billing_owner_id) return NextResponse.json({ error: "Group scan billing context is invalid.", code: billing.ok ? "BILLING_CONTEXT_MISMATCH" : billing.code }, { status: billing.ok ? 403 : billing.status });

  let reservation;
  try {
    reservation = await reserveScanQuota({
      billingOwnerId: billing.context.billingOwnerId,
      actorUserId: billing.context.actorUserId,
      plan: billing.context.plan,
      idempotencyKey,
      groupId: billing.context.groupId ?? undefined,
      repositoryId: billing.context.repositoryId ?? undefined,
    });
  } catch {
    return NextResponse.json({ error: "Scan quota reservation unavailable." }, { status: 503 });
  }
  if (!reservation.allowed || !reservation.reservationId) {
    const exhausted = reservation.reason === "SCAN_QUOTA_EXHAUSTED";
    return NextResponse.json({ error: exhausted ? "Monthly scan allowance exhausted." : "Scan reservation denied.", code: reservation.reason ?? "SCAN_RESERVATION_DENIED", used: reservation.used, limit: reservation.limit }, { status: exhausted ? 429 : 409 });
  }
  const machine = resolveRequestMachine(request.headers, body);
  await recordMachineActivity({
    userId: String(identity.actor_user_id),
    machine,
    eventType: "scan.local.reserve",
    groupId: String(identity.group_id),
    resource: canonicalRepository,
    metadata: { reservation_id: reservation.reservationId, repository_id: auth.repositoryId },
  });

  return NextResponse.json({ reservationId: reservation.reservationId, state: reservation.state, reused: reservation.reused, used: reservation.used, limit: reservation.limit, repositoryFullName: canonicalRepository }, { status: reservation.reused ? 200 : 201 });
}
