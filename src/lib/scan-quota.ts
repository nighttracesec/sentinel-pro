import { getCapabilities, type PlanId } from "@/utils/planFeatures";
import { commitScanRun, releaseScanRun, reserveScanRun, type ScanReservation } from "@/lib/db/stores/scan-quota-store";

/** Calendar-month scan periods use UTC so every server and client sees the same rollover. */
export function scanQuotaPeriod(now = new Date()): string {
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
}

export type ScanQuotaReservation = ScanReservation & {
  commit(): Promise<void>;
  release(): Promise<void>;
};

export async function reserveScanQuota(input: {
  billingOwnerId: string;
  actorUserId: string;
  plan: PlanId;
  idempotencyKey: string;
  groupId?: string;
  repositoryId?: string;
}): Promise<ScanQuotaReservation> {
  if (!/^[\x21-\x7E]{8,128}$/.test(input.idempotencyKey)) {
    throw new Error("A valid Idempotency-Key header is required for billable scans");
  }
  const limit = getCapabilities(input.plan).SCAN_RUNS_PER_MONTH;
  const result = await reserveScanRun({ ...input, limit, month: scanQuotaPeriod() });
  if (result.allowed && !result.reservationId) {
    throw new Error("Scan quota service allowed a scan without a reservation id");
  }
  let settled = false;
  const settle = (action: (id: string) => Promise<void>) => async () => {
    if (settled || !result.reservationId || result.reused) return;
    settled = true;
    await action(result.reservationId);
  };
  return {
    ...result,
    commit: settle(commitScanRun),
    release: settle(releaseScanRun),
  };
}
