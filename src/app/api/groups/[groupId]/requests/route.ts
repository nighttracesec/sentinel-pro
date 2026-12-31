import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, decideGroupAccessRequest, getGroupAccess } from "@/lib/groups/service";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const groupId = (await params).groupId;
  const access = await getGroupAccess(user.id, groupId, "MANAGE_MEMBERS");
  if (!access) return NextResponse.json({ error: "Forbidden." }, { status: 403 });
  const rate = await checkRepositoryScanRateLimit(`group-requests:${groupId}:${user.id}`);
  if (!rate.allowed) return NextResponse.json({ error: "Rate limit exceeded." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });
  const db = getSupabaseAdmin();
  const { data, error } = await db.from("collaboration_access_requests").select("id,user_id,github_id,github_login,github_avatar_url,requested_permissions,status,created_at,decided_at").eq("group_id", groupId).eq("status", "PENDING").order("created_at", { ascending: true }).limit(100);
  if (error) return NextResponse.json({ error: "Unable to load requests." }, { status: 503 });
  return NextResponse.json({ requests: (data ?? []).map((row) => ({ ...row, github: { github_login: row.github_login, github_avatar_url: row.github_avatar_url } })) });
}

export async function POST(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const groupId = (await params).groupId;
  const access = await getGroupAccess(user.id, groupId, "MANAGE_MEMBERS");
  if (!access) return NextResponse.json({ error: "Forbidden." }, { status: 403 });
  const rate = await checkRepositoryScanRateLimit(`group-decision:${groupId}:${user.id}`);
  if (!rate.allowed) return NextResponse.json({ error: "Rate limit exceeded." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request." }, { status: 400 }); }
  const record = body as { requestId?: unknown; decision?: unknown };
  if (typeof record.requestId !== "string" || !/^[0-9a-f-]{36}$/i.test(record.requestId) || !["APPROVE","REJECT"].includes(String(record.decision))) return NextResponse.json({ error: "Invalid decision." }, { status: 400 });
  try {
    const result = await decideGroupAccessRequest(user.id, record.requestId, record.decision === "APPROVE");
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to decide request." }, { status: 503 }); }
}
