import { NextResponse } from "next/server";
import type { PlanId } from "@/utils/planFeatures";
import { reserveScanQuota } from "@/lib/scan-quota";

export async function withScanQuota<T extends NextResponse>(input: {
  billingOwnerId: string;
  actorUserId: string;
  plan: PlanId;
  idempotencyKey: string;
  groupId?: string;
  repositoryId?: string;
}, handle: (reservationId: string) => Promise<T>, onReuse?: (reservationId: string) => Promise<T>): Promise<NextResponse> {
  if (!/^[\x21-\x7E]{8,128}$/.test(input.idempotencyKey)) {
    return NextResponse.json({ error: "A valid Idempotency-Key header is required." }, { status: 400 });
  }
  let reservation;
  try {
    reservation = await reserveScanQuota(input);
  } catch {
    return NextResponse.json({ error: "Scan quota reservation unavailable." }, { status: 503 });
  }
  if (!reservation.allowed) {
    const exhausted = reservation.reason === "SCAN_QUOTA_EXHAUSTED";
    return NextResponse.json({
      error: exhausted ? "Monthly scan allowance exhausted." : "Scan reservation could not be created.",
      code: reservation.reason ?? "SCAN_RESERVATION_DENIED",
      used: reservation.used,
      limit: reservation.limit,
    }, { status: exhausted ? 429 : 409 });
  }
  if (reservation.reused) {
    if (reservation.state === "RESERVED" && onReuse) return onReuse(reservation.reservationId!);
    return NextResponse.json({
      error: reservation.state === "COMMITTED" ? "This scan request was already completed." : "This scan request is already in progress.",
      code: reservation.state === "COMMITTED" ? "IDEMPOTENT_SCAN_COMPLETED" : "IDEMPOTENT_SCAN_IN_PROGRESS",
      reservationId: reservation.reservationId,
    }, { status: reservation.state === "COMMITTED" ? 409 : 202 });
  }

  try {
    const response = await handle(reservation.reservationId!);
    // 202 means a durable asynchronous job owns settlement; its worker commits
    // the reservation on a completed result and releases it on failure/cancel.
    if (response.status === 202) return response;
    if (response.status >= 400) await reservation.release();
    else await reservation.commit();
    return response;
  } catch (error) {
    await reservation.release();
    throw error;
  }
}
