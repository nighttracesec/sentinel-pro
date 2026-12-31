import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextResponse } from "next/server";

const quota = vi.hoisted(() => ({ reserveScanQuota: vi.fn() }));
vi.mock("@/lib/scan-quota", () => ({ reserveScanQuota: quota.reserveScanQuota }));

import { withScanQuota } from "@/lib/http/scan-quota";

describe("withScanQuota settlement", () => {
  const reservation = {
    allowed: true, reused: false, used: 1, limit: 50,
    reservationId: "reservation-1", commit: vi.fn(), release: vi.fn(),
  };

  beforeEach(() => {
    vi.clearAllMocks();
    quota.reserveScanQuota.mockResolvedValue(reservation);
  });

  const input = {
    billingOwnerId: "owner-1", actorUserId: "actor-1", plan: "PRO" as const,
    idempotencyKey: "scan-operation-0001",
  };

  it("commits a successfully completed scan exactly once", async () => {
    const response = await withScanQuota(input, async () => NextResponse.json({ findings: [] }));
    expect(response.status).toBe(200);
    expect(reservation.commit).toHaveBeenCalledOnce();
    expect(reservation.release).not.toHaveBeenCalled();
  });

  it("leaves an asynchronous reservation open for its worker", async () => {
    const response = await withScanQuota(input, async () => NextResponse.json({ scanId: "s" }, { status: 202 }));
    expect(response.status).toBe(202);
    expect(reservation.commit).not.toHaveBeenCalled();
    expect(reservation.release).not.toHaveBeenCalled();
  });

  it("releases a reservation when processing returns an error", async () => {
    const response = await withScanQuota(input, async () => NextResponse.json({ error: "engine" }, { status: 500 }));
    expect(response.status).toBe(500);
    expect(reservation.release).toHaveBeenCalledOnce();
    expect(reservation.commit).not.toHaveBeenCalled();
  });

  it("rejects retries of a completed operation without starting a second scan", async () => {
    quota.reserveScanQuota.mockResolvedValue({ ...reservation, reused: true, state: "COMMITTED" });
    const handle = vi.fn();
    const response = await withScanQuota(input, handle);
    expect(response.status).toBe(409);
    expect(handle).not.toHaveBeenCalled();
  });

  it("fails closed when the quota service is unavailable", async () => {
    quota.reserveScanQuota.mockRejectedValue(new Error("database unavailable"));
    const response = await withScanQuota(input, vi.fn());
    expect(response.status).toBe(503);
  });
});
