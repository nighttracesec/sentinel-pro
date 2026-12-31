import { getAdmin, isSqlite } from "@/lib/db";
import { getDb } from "@/lib/local-db";

export type ScanReservation = {
  allowed: boolean;
  reused: boolean;
  state?: "RESERVED" | "COMMITTED" | "RELEASED" | "EXPIRED";
  reason?: string;
  used: number;
  limit: number;
  reservationId?: string;
};

function unwrap(value: unknown): Record<string, unknown> | null {
  const row = Array.isArray(value) ? value[0] : value;
  return row && typeof row === "object" ? row as Record<string, unknown> : null;
}

export async function reserveScanRun(input: {
  billingOwnerId: string;
  actorUserId: string;
  plan: string;
  month: string;
  limit: number;
  idempotencyKey: string;
  groupId?: string;
  repositoryId?: string;
}): Promise<ScanReservation> {
  // Billable scans must fail closed. SQLite is not an authoritative or shared
  // reservation store and must never authorize a production scan.
  const { data, error } = await getAdmin().rpc("reserve_scan_run", {
    p_billing_owner_id: input.billingOwnerId,
    p_actor_user_id: input.actorUserId,
    p_plan: input.plan,
    p_month: input.month,
    p_monthly_limit: input.limit,
    p_idempotency_key: input.idempotencyKey,
    p_group_id: input.groupId ?? null,
    p_repository_id: input.repositoryId ?? null,
  });
  if (error) throw new Error(`reserve_scan_run failed: ${error.message}`);
  const row = unwrap(data);
  if (!row || typeof row.allowed !== "boolean") throw new Error("reserve_scan_run returned an invalid response");
  return {
    allowed: row.allowed,
    reused: row.reused === true,
    state: typeof row.state === "string" ? row.state as ScanReservation["state"] : undefined,
    reason: typeof row.reason === "string" ? row.reason : undefined,
    used: Number(row.used ?? 0),
    limit: Number(row.limit ?? input.limit),
    reservationId: typeof row.reservation_id === "string" ? row.reservation_id : undefined,
  };
}

export async function readScanRunUsage(billingOwnerId: string, month: string): Promise<number> {
  if (isSqlite("usage_logs")) {
    try {
      const db = getDb();
      const row = db
        .prepare("SELECT scans_count FROM usage_logs WHERE user_id = ? AND month = ?")
        .get(billingOwnerId, month) as { scans_count: number } | undefined;
      return Number(row?.scans_count ?? 0);
    } catch {
      // fallback
    }
  }
  try {
    const { data, error } = await getAdmin()
      .from("usage_logs")
      .select("scans_count")
      .eq("user_id", billingOwnerId)
      .eq("month", month)
      .maybeSingle();
    if (error) throw new Error(`scan usage read failed: ${error.message}`);
    return Number(data?.scans_count ?? 0);
  } catch (err) {
    if (isSqlite("usage_logs")) return 0;
    throw err;
  }
}

async function settleScanRun(rpc: "commit_scan_run" | "release_scan_run", reservationId: string): Promise<void> {
  const { data, error } = await getAdmin().rpc(rpc, { p_reservation_id: reservationId });
  if (error) throw new Error(`${rpc} failed: ${error.message}`);
  const row = unwrap(data);
  if (!row || row.ok !== true) throw new Error(`${rpc} rejected reservation settlement`);
}

export const commitScanRun = (reservationId: string) => settleScanRun("commit_scan_run", reservationId);
export const releaseScanRun = (reservationId: string) => settleScanRun("release_scan_run", reservationId);
