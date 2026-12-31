import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { timingSafeBearerCompare } from "@/lib/cron-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const secret = process.env.CRON_SECRET;
  if (!secret) return NextResponse.json({ error: "Server configuration error" }, { status: 500 });
  if (!timingSafeBearerCompare(request.headers.get("authorization"), secret)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const admin = getSupabaseAdmin();
  const [api, scans, activity] = await Promise.all([
    admin.rpc("expire_api_call_reservations", { p_batch_size: 500 }),
    admin.rpc("expire_scan_run_reservations", { p_batch_size: 500 }),
    admin.rpc("purge_collaboration_activity", { p_batch_size: 1000 }),
  ]);
  if (api.error || scans.error || activity.error) {
    return NextResponse.json({
      error: "Quota reservation cleanup failed.",
      failed: [api.error && "api", scans.error && "scans", activity.error && "activity"].filter(Boolean),
    }, { status: 500 });
  }
  return NextResponse.json({
    expiredApiReservations: Number(api.data ?? 0),
    expiredScanReservations: Number(scans.data ?? 0),
    purgedGroupActivityEvents: Number(activity.data ?? 0),
  });
}
