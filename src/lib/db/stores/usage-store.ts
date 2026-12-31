import { getDb, randomId as sqliteId } from "@/lib/local-db";
import {
  getAdmin,
  isSqlite,
  isSupabase,
  currentMonth,
  todayISO,
} from "@/lib/db";

export interface UsageRecord {
  userId: string;
  month: string;
  scansCount: number;
  apiCalls: number;
  storageBytes: number;
}

function ensureSqliteUsage(userId: string, month: string): void {
  try {
    const db = getDb();
    const existing = db
      .prepare("SELECT id FROM usage_logs WHERE user_id = ? AND month = ?")
      .get(userId, month);
    if (!existing) {
      db.prepare(
        "INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes) VALUES (?, ?, ?, 0, 0, 0)",
      ).run(sqliteId(), userId, month);
    }
  } catch {
    // SQLite disabled on Vercel or unavailable; Supabase is authority
  }
}

function ensureSqliteDaily(userId: string, date: string): void {
  try {
    const db = getDb();
    const existing = db
      .prepare(
        "SELECT id FROM daily_scan_logs WHERE user_id = ? AND scan_date = ?",
      )
      .get(userId, date);
    if (!existing) {
      db.prepare(
        "INSERT INTO daily_scan_logs (id, user_id, scan_date, scan_count) VALUES (?, ?, ?, 0)",
      ).run(sqliteId(), userId, date);
    }
  } catch {
    // SQLite disabled on Vercel or unavailable; Supabase is authority
  }
}

export async function ensureUsageRecord(
  userId: string,
  month: string,
): Promise<void> {
  if (isSqlite("usage_logs")) {
    ensureSqliteUsage(userId, month);
  }
  if (isSupabase("usage_logs")) {
    const supabase = getAdmin();
    const { data } = await supabase
      .from("usage_logs")
      .select("id")
      .eq("user_id", userId)
      .eq("month", month)
      .maybeSingle();
    if (!data) {
      await supabase
        .from("usage_logs")
        .insert({
          user_id: userId,
          month,
          scans_count: 0,
          api_calls: 0,
          storage_bytes: 0,
        })
        .maybeSingle();
    }
  }
}

export async function ensureDailyRecord(
  userId: string,
  date: string,
): Promise<void> {
  if (isSqlite("daily_scan_logs")) {
    ensureSqliteDaily(userId, date);
  }
  if (isSupabase("daily_scan_logs")) {
    const supabase = getAdmin();
    const { data } = await supabase
      .from("daily_scan_logs")
      .select("id")
      .eq("user_id", userId)
      .eq("scan_date", date)
      .maybeSingle();
    if (!data) {
      await supabase
        .from("daily_scan_logs")
        .insert({
          user_id: userId,
          scan_date: date,
          scan_count: 0,
        })
        .maybeSingle();
    }
  }
}

export async function getUsage(
  userId: string,
  month: string,
): Promise<UsageRecord> {
  if (isSupabase("usage_logs")) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from("usage_logs")
        .select("user_id, month, scans_count, api_calls, storage_bytes")
        .eq("user_id", userId)
        .eq("month", month)
        .maybeSingle();
      if (data) {
        return {
          userId: data.user_id,
          month: data.month,
          scansCount: data.scans_count ?? 0,
          apiCalls: data.api_calls ?? 0,
          storageBytes: data.storage_bytes ?? 0,
        };
      }
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite("usage_logs")) {
    try {
      ensureSqliteUsage(userId, month);
      const db = getDb();
      const row = db
        .prepare(
          "SELECT user_id as userId, month, scans_count as scansCount, api_calls as apiCalls, storage_bytes as storageBytes FROM usage_logs WHERE user_id = ? AND month = ?",
        )
        .get(userId, month) as UsageRecord | undefined;
      if (row) return row;
    } catch {
      // SQLite disabled or unavailable
    }
  }
  return { userId, month, scansCount: 0, apiCalls: 0, storageBytes: 0 };
}

export async function incrementScanCount(userId: string): Promise<void> {
  const month = currentMonth();
  const today = todayISO();
  if (isSqlite("usage_logs")) {
    try {
      const db = getDb();
      ensureSqliteUsage(userId, month);
      ensureSqliteDaily(userId, today);
      db.prepare(
        "UPDATE usage_logs SET scans_count = scans_count + 1, updated_at = datetime('now') WHERE user_id = ? AND month = ?",
      ).run(userId, month);
    } catch {
      // SQLite disabled or unavailable
    }
  }
  if (isSqlite("daily_scan_logs")) {
    try {
      const db = getDb();
      ensureSqliteDaily(userId, today);
      db.prepare(
        "UPDATE daily_scan_logs SET scan_count = scan_count + 1, updated_at = datetime('now') WHERE user_id = ? AND scan_date = ?",
      ).run(userId, today);
    } catch {
      // SQLite disabled or unavailable
    }
  }
  if (isSupabase("usage_logs") || isSupabase("daily_scan_logs")) {
    const supabase = getAdmin();
    await supabase.rpc("increment_usage_counter", {
      p_user_id: userId,
      p_month: month,
      p_scan_delta: 1,
      p_api_delta: 0,
    });
    await supabase.rpc("increment_daily_scan", {
      p_user_id: userId,
      p_scan_date: today,
    });
  }
}

export async function incrementApiCall(userId: string): Promise<void> {
  const month = currentMonth();
  if (isSqlite("usage_logs")) {
    try {
      const db = getDb();
      ensureSqliteUsage(userId, month);
      db.prepare(
        "UPDATE usage_logs SET api_calls = api_calls + 1, updated_at = datetime('now') WHERE user_id = ? AND month = ?",
      ).run(userId, month);
    } catch {
      // SQLite disabled or unavailable
    }
  }
  if (isSupabase("usage_logs")) {
    const supabase = getAdmin();
    await supabase.rpc("increment_usage_counter", {
      p_user_id: userId,
      p_month: month,
      p_scan_delta: 0,
      p_api_delta: 1,
    });
  }
}

/**
 * Take a unit of monthly API quota, or refuse.
 *
 * The check and the increment happen in one transaction on the row, so
 * concurrent admissions cannot all pass on the same stale `used` value. Callers
 * that reserve and then fail must give the unit back with `releaseApiCall`.
 */
export async function reserveApiCall(
  userId: string,
  limit: number,
): Promise<{
  allowed: boolean;
  used: number;
  limit: number;
  counted: boolean;
  reservationId?: string;
}> {
  const month = currentMonth();
  if (isSupabase("usage_logs")) {
    const supabase = getAdmin();
    const { data, error } = await supabase.rpc("reserve_api_call", {
      p_user_id: userId,
      p_month: month,
      p_limit: limit,
    });
    if (error) throw new Error(`reserve_api_call failed: ${error.message}`);
    const row = (Array.isArray(data) ? data[0] : data) as {
      allowed?: boolean;
      used?: number;
      limit?: number;
      reservation_id?: string;
    } | null;
    if (!row || typeof row.allowed !== "boolean") {
      throw new Error("reserve_api_call returned an unexpected shape");
    }
    return {
      allowed: row.allowed,
      used: row.used ?? 0,
      limit: row.limit ?? limit,
      reservationId: row.reservation_id,
      // The database already took the unit inside reserve_api_call.
      counted: true,
    };
  }

  // SQLite path: a single connection is already serialised, so the local
  // transaction is the atomic boundary -- but nothing is written here. The
  // decision is a read, and the counter moves only in `commitApiCall`.
  //
  // That is deliberate. A reservation has to be taken back when the request
  // turns out not to do the work, and taking it back on SQLite costs a write
  // even when the net effect is zero. Routes carry a documented cost budget in
  // which a rejected duplicate contributes *zero* usage writes, so on the local
  // path the write is deferred to commit instead of done eagerly. Supabase keeps
  // the real reservation, because that is where concurrent instances exist.
  if (isSqlite("usage_logs")) {
    try {
      const db = getDb();
      ensureSqliteUsage(userId, month);
      const row = db
        .prepare(
          "SELECT api_calls FROM usage_logs WHERE user_id = ? AND month = ?",
        )
        .get(userId, month) as { api_calls?: number } | undefined;
      const used = Number(row?.api_calls ?? 0);
      if (limit <= 0 || used >= limit)
        return { allowed: false, used, limit: Math.max(0, limit), counted: false };
      return { allowed: true, used: used + 1, limit, counted: false };
    } catch {
      // SQLite disabled or unavailable
    }
  }

  // No store configured: mirror checkApiQuota's behaviour rather than inventing
  // a limit. Unlimited when the caller supplies no limit, denied when it is zero.
  if (limit <= 0) return { allowed: false, used: 0, limit: 0, counted: false };
  return { allowed: true, used: 1, limit, counted: true };
}

/**
 * Settle a reservation whose request actually did the work.
 *
 * For Supabase with atomic reservation_id, updates state to COMMITTED.
 * For SQLite stores where `reserveApiCall` deferred the write, increments the counter.
 */
export async function commitApiCall(
  userId: string,
  counted: boolean,
  reservationId?: string,
): Promise<void> {
  if (reservationId && isSupabase("usage_logs")) {
    const supabase = getAdmin();
    const { error } = await supabase.rpc("commit_api_call", {
      p_reservation_id: reservationId,
    });
    if (error) throw new Error(`commit_api_call failed: ${error.message}`);
    return;
  }
  if (counted) return;
  const month = currentMonth();
  if (isSqlite("usage_logs")) {
    try {
      const db = getDb();
      ensureSqliteUsage(userId, month);
      db.prepare(
        "UPDATE usage_logs SET api_calls = api_calls + 1, updated_at = datetime('now') WHERE user_id = ? AND month = ?",
      ).run(userId, month);
    } catch {
      // SQLite disabled or unavailable
    }
  }
}

/** Return a unit taken by `reserveApiCall` when the request failed. */
export async function releaseApiCall(
  userId: string,
  counted: boolean,
  reservationId?: string,
): Promise<void> {
  if (reservationId && isSupabase("usage_logs")) {
    const supabase = getAdmin();
    const { error } = await supabase.rpc("release_api_call", {
      p_reservation_id: reservationId,
    });
    if (error) throw new Error(`release_api_call failed: ${error.message}`);
    return;
  }
  // Nothing was written for an uncommitted local reservation, so there is
  // nothing to give back.
  if (!counted) return;
  const month = currentMonth();
  if (isSupabase("usage_logs")) {
    const supabase = getAdmin();
    const { error } = await supabase.rpc("increment_usage_counter", {
      p_user_id: userId,
      p_month: month,
      p_scan_delta: 0,
      p_api_delta: -1,
    });
    if (error) throw new Error(`releaseApiCall fallback failed: ${error.message}`);
    return;
  }
}

export async function getDailyScanCount(userId: string): Promise<number> {
  const today = todayISO();
  if (isSupabase("daily_scan_logs")) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from("daily_scan_logs")
        .select("scan_count")
        .eq("user_id", userId)
        .eq("scan_date", today)
        .maybeSingle();
      if (data) return data.scan_count ?? 0;
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite("daily_scan_logs")) {
    try {
      const db = getDb();
      ensureSqliteDaily(userId, today);
      const row = db
        .prepare(
          "SELECT scan_count FROM daily_scan_logs WHERE user_id = ? AND scan_date = ?",
        )
        .get(userId, today) as { scan_count: number } | undefined;
      return row?.scan_count ?? 0;
    } catch {
      // SQLite disabled or unavailable
    }
  }
  return 0;
}
