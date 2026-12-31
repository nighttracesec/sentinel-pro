import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, getGroupAccess, groupRepositoryPermissionAllowed } from "@/lib/groups/service";
import { normalizeGroupName } from "@/lib/groups/group-name";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId } = await params;
  if (!UUID.test(groupId)) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  try {
    const access = await getGroupAccess(user.id, groupId, "VIEW_GROUP");
    if (!access) return NextResponse.json({ error: "Group not found." }, { status: 404 });
    const db = getSupabaseAdmin();
    const [repos, members] = await Promise.all([
      db.from("collaboration_group_repositories").select("repository_id,repositories(id,github_full_name,visibility)").eq("group_id", groupId),
      db.from("collaboration_group_members").select("user_id,github_id,github_login,github_avatar_url,role,permissions,status,created_at").eq("group_id", groupId).eq("status", "ACTIVE"),
    ]);
    if (repos.error || members.error) throw new Error("group detail fetch failed");
    const visibleRepositories = access.role === "OWNER" ? repos.data ?? [] : (await Promise.all((repos.data ?? []).map(async (row) => ({ row, visible: await groupRepositoryPermissionAllowed(user.id, groupId, row.repository_id, "VIEW_REPOSITORY") })))).filter((item) => item.visible).map((item) => item.row);
    return NextResponse.json({ group: access.group, role: access.role, permissions: access.permissions, repositories: visibleRepositories, members: (members.data ?? []).map((member) => ({ ...member, profile: { github_login: member.github_login, github_avatar_url: member.github_avatar_url } })) });
  } catch { return NextResponse.json({ error: "Unable to load group." }, { status: 503 }); }
}

export async function PATCH(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId } = await params;
  if (!UUID.test(groupId)) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  const limited = await enforceGroupRateLimit(`group-update:${user.id}:${groupId}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request body." }, { status: 400 }); }
  const value = (body as { name?: unknown })?.name;
  const normalized = normalizeGroupName(value);
  if (!normalized.ok) return NextResponse.json({ error: "Invalid group name.", code: normalized.reason }, { status: 400 });
  try {
    const access = await getGroupAccess(user.id, groupId, "MANAGE_MEMBERS");
    if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const db = getSupabaseAdmin();
    const { error } = await db.from("collaboration_groups").update({ name: normalized.value, updated_at: new Date().toISOString() }).eq("id", groupId).eq("owner_id", user.id);
    if (error) throw error;
    await db.from("collaboration_group_activity").insert({ group_id: groupId, actor_user_id: user.id, platform: "CLOUD", event_type: "GROUP_UPDATED", status: "SUCCESS", provenance: "SERVER_VERIFIED" });
    return NextResponse.json({ ok: true, name: normalized.value });
  } catch { return NextResponse.json({ error: "Unable to update group." }, { status: 503 }); }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId } = await params;
  if (!UUID.test(groupId)) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  const limited = await enforceGroupRateLimit(`group-archive:${user.id}:${groupId}`);
  if (limited) return limited;
  try {
    const access = await getGroupAccess(user.id, groupId);
    if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const db = getSupabaseAdmin();
    const { error } = await db.from("collaboration_groups").update({ status: "ARCHIVED", updated_at: new Date().toISOString() }).eq("id", groupId).eq("owner_id", user.id);
    if (error) throw error;
    await db.from("collaboration_group_activity").insert({ group_id: groupId, actor_user_id: user.id, platform: "CLOUD", event_type: "GROUP_ARCHIVED", status: "SUCCESS", provenance: "SERVER_VERIFIED" });
    return NextResponse.json({ ok: true });
  } catch { return NextResponse.json({ error: "Unable to archive group." }, { status: 503 }); }
}
