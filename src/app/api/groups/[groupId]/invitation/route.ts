import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, createGroupInvitation, getGroupAccess, getReusableInvitation } from "@/lib/groups/service";
import { getSupabaseAdmin } from "@/lib/admin";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`invitation-read:${user.id}:${(await params).groupId}`);
  if (limited) return limited;
  try {
    const result = await getReusableInvitation(user.id, (await params).groupId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Invitation service unavailable." }, { status: 503 }); }
}

export async function POST(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`invitation-create:${user.id}:${(await params).groupId}`);
  if (limited) return limited;
  const groupId = (await params).groupId;
  try {
    const access = await getGroupAccess(user.id, groupId, "MANAGE_MEMBERS");
    if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const result = await createGroupInvitation(user.id, groupId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Invitation service unavailable." }, { status: 503 }); }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`invitation-revoke:${user.id}:${(await params).groupId}`);
  if (limited) return limited;
  const groupId = (await params).groupId;
  try {
    const db = getSupabaseAdmin();
    const { data: group } = await db.from("collaboration_groups").select("id").eq("id", groupId).eq("owner_id", user.id).maybeSingle();
    if (!group) return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const { error } = await db.from("collaboration_invitations").update({ revoked_at: new Date().toISOString() }).eq("group_id", groupId).is("revoked_at", null);
    if (error) throw error;
    await db.from("collaboration_group_activity").insert({ group_id: groupId, actor_user_id: user.id, platform: "CLOUD", event_type: "INVITATION_REVOKED", status: "SUCCESS", provenance: "SERVER_VERIFIED" });
    return NextResponse.json({ ok: true });
  } catch { return NextResponse.json({ error: "Unable to revoke invitation." }, { status: 503 }); }
}
