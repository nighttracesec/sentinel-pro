import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, getGroupAccess, groupRepositoryPermissionAllowed } from "@/lib/groups/service";
import { getEffectivePlan } from "@/lib/plan-gate";
import { getCapabilities } from "@/utils/planFeatures";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };
const UUID = /^[0-9a-f-]{36}$/i;
const ALLOWED_FILTERS = new Set(["member", "platform", "repository", "status", "cursor", "limit", "q"]);

export async function GET(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const groupId = (await params).groupId;
  const access = await getGroupAccess(user.id, groupId, "VIEW_ACTIVITY");
  if (!access) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  const query = request.nextUrl.searchParams;
  if ([...query.keys()].some((key) => !ALLOWED_FILTERS.has(key))) return NextResponse.json({ error: "Unsupported activity filter." }, { status: 400 });
  const limitRaw = Number(query.get("limit") ?? 30);
  const limit = Number.isInteger(limitRaw) ? Math.max(1, Math.min(100, limitRaw)) : 30;
  const plan = await getEffectivePlan(String(access.group.billing_owner_id));
  const retentionDays = getCapabilities(plan).GROUP_ACTIVITY_RETENTION_DAYS;
  if (!retentionDays) return NextResponse.json({ error: "Activity is not included in the active plan." }, { status: 403 });
  const retentionCutoff = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
  let dbQuery = getSupabaseAdmin().from("collaboration_group_activity").select("id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,scan_id,metadata,created_at").eq("group_id", groupId).order("created_at", { ascending: false }).order("id", { ascending: false }).limit(limit);
  dbQuery = dbQuery.gte("created_at", retentionCutoff);
  const member = query.get("member");
  if (member) { if (!UUID.test(member)) return NextResponse.json({ error: "Invalid member filter." }, { status: 400 }); dbQuery = dbQuery.eq("actor_user_id", member); }
  const platform = query.get("platform");
  if (platform) { if (!["CLOUD","CLI","ORACLE","AUDIT","SYSTEM"].includes(platform)) return NextResponse.json({ error: "Invalid platform." }, { status: 400 }); dbQuery = dbQuery.eq("platform", platform); }
  const repository = query.get("repository");
  if (repository) {
    if (!UUID.test(repository)) return NextResponse.json({ error: "Invalid repository filter." }, { status: 400 });
    if (!(await groupRepositoryPermissionAllowed(user.id, groupId, repository, "VIEW_ACTIVITY"))) return NextResponse.json({ error: "Repository activity is not authorized." }, { status: 403 });
    dbQuery = dbQuery.eq("resource_id", repository).eq("resource_type", "REPOSITORY");
  }
  const status = query.get("status");
  if (status) dbQuery = dbQuery.eq("status", status.slice(0, 40));
  const search = query.get("q");
  if (search) {
    if (search.length > 100 || /[\u0000-\u001f\u007f]/u.test(search)) return NextResponse.json({ error: "Invalid search query." }, { status: 400 });
    dbQuery = dbQuery.ilike("event_type", `%${search.replace(/[\\%_]/g, "\\$&")}%`);
  }
  const cursor = query.get("cursor");
  if (cursor) {
    try {
      const [createdAt, id] = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as [string, string];
      if (!UUID.test(id) || new Date(createdAt).toISOString() !== createdAt) throw new Error("bad cursor");
      dbQuery = dbQuery.or(`created_at.lt.${createdAt},and(created_at.eq.${createdAt},id.lt.${id})`);
    } catch { return NextResponse.json({ error: "Invalid cursor." }, { status: 400 }); }
  }
  const { data, error } = await dbQuery;
  if (error) return NextResponse.json({ error: "Unable to load group activity." }, { status: 503 });
  let visibleEvents = data ?? [];
  if (access.role !== "OWNER") {
    const repoIds = [...new Set(visibleEvents.filter((item) => item.resource_type === "REPOSITORY" && item.resource_id && UUID.test(item.resource_id)).map((item) => item.resource_id as string))];
    const visibility = await Promise.all(repoIds.map(async (repositoryId) => [repositoryId, await groupRepositoryPermissionAllowed(user.id, groupId, repositoryId, "VIEW_ACTIVITY")] as const));
    const allowedRepositories = new Set(visibility.filter(([, allowed]) => allowed).map(([repositoryId]) => repositoryId));
    visibleEvents = visibleEvents.filter((item) => item.resource_type !== "REPOSITORY" || !item.resource_id || allowedRepositories.has(item.resource_id));
  }
  const activityIds = visibleEvents.map((item) => item.id);
  const reactions = activityIds.length ? await getSupabaseAdmin().from("collaboration_group_reactions").select("activity_id,actor_user_id,reaction,updated_at").in("activity_id", activityIds) : { data: [], error: null };
  if (reactions.error) return NextResponse.json({ error: "Unable to load activity reactions." }, { status: 503 });
  const actorIds = [...new Set(visibleEvents.map((event) => event.actor_user_id).filter(Boolean))];
  const profiles = actorIds.length ? await getSupabaseAdmin().from("profiles").select("id,github_login,github_avatar_url").in("id", actorIds) : { data: [], error: null };
  if (profiles.error) return NextResponse.json({ error: "Unable to load activity actors." }, { status: 503 });
  const actorMap = new Map((profiles.data ?? []).map((profile) => [profile.id, profile]));
  const last = data?.at(-1);
  const nextCursor = data?.length === limit && last ? Buffer.from(JSON.stringify([last.created_at,last.id])).toString("base64url") : null;
  return NextResponse.json({ events: visibleEvents.map((event) => ({ ...event, actor: event.actor_user_id ? actorMap.get(event.actor_user_id) ?? null : null, reactions: (reactions.data ?? []).filter((reaction) => reaction.activity_id === event.id) })), nextCursor });
}

export async function PUT(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const groupId = (await params).groupId;
  const limited = await enforceGroupRateLimit(`group-reaction:${user.id}:${groupId}`);
  if (limited) return limited;
  if (!(await getGroupAccess(user.id, groupId, "VIEW_ACTIVITY"))) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request." }, { status: 400 }); }
  const record = body as { eventId?: unknown; reaction?: unknown };
  if (typeof record.eventId !== "string" || !UUID.test(record.eventId) || !["GREEN","AMBER","RED",null].includes(record.reaction as string | null)) return NextResponse.json({ error: "Reaction must be GREEN, AMBER, RED, or null." }, { status: 400 });
  const db = getSupabaseAdmin();
  const { data: event, error: eventError } = await db.from("collaboration_group_activity").select("id,resource_type,resource_id").eq("id", record.eventId).eq("group_id", groupId).maybeSingle();
  if (eventError) return NextResponse.json({ error: "Unable to authorize reaction." }, { status: 503 });
  if (!event) return NextResponse.json({ error: "Event not found." }, { status: 404 });
  if (event.resource_type === "REPOSITORY" && event.resource_id && !(await groupRepositoryPermissionAllowed(user.id, groupId, event.resource_id, "VIEW_ACTIVITY"))) return NextResponse.json({ error: "Repository activity is not authorized." }, { status: 403 });
  if (record.reaction === null) {
    const { error } = await db.from("collaboration_group_reactions").delete().eq("activity_id", record.eventId).eq("actor_user_id", user.id);
    if (error) return NextResponse.json({ error: "Unable to clear reaction." }, { status: 503 });
  } else {
    const { error } = await db.from("collaboration_group_reactions").upsert({ activity_id: record.eventId, actor_user_id: user.id, reaction: record.reaction, updated_at: new Date().toISOString() });
    if (error) return NextResponse.json({ error: "Unable to set reaction." }, { status: 503 });
    await db.from("collaboration_group_activity").insert({ group_id: groupId, actor_user_id: user.id, platform: "CLOUD", event_type: "ACTIVITY_REACTION_CHANGED", resource_type: "ACTIVITY", resource_id: record.eventId, status: "SUCCESS", provenance: "SERVER_VERIFIED", metadata: { reaction: record.reaction } });
  }
  return NextResponse.json({ ok: true });
}
