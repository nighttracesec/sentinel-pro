import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, getGroupAccess, rotateGroupCredential } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const groupId = (await params).groupId;
  const access = await getGroupAccess(user.id, groupId, "MANAGE_MEMBERS");
  if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
  const { data, error } = await getSupabaseAdmin().from("collaboration_group_credentials").select("id,key_prefix,label,created_at,revoked_at").eq("group_id", groupId).order("created_at", { ascending: false }).limit(50);
  if (error) return NextResponse.json({ error: "Unable to load credentials." }, { status: 503 });
  return NextResponse.json({ credentials: data ?? [] });
}

export async function POST(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`group-key-create:${user.id}:${(await params).groupId}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request." }, { status: 400 }); }
  try {
    const result = await rotateGroupCredential(user.id, (await params).groupId, String((body as { label?: unknown }).label ?? "Integration"));
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to rotate group credential." }, { status: 503 }); }
}
