import { NextRequest, NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/admin";
import { authenticatedSupabaseUser, getGroupAccess, groupRepositoryPermissionAllowed, setGroupRepositories } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export async function GET(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId } = await params;
  if (request.nextUrl.searchParams.get("owned") === "true") {
    const access = await getGroupAccess(user.id, groupId);
    if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const { data, error } = await getSupabaseAdmin().from("repositories").select("id,github_full_name,visibility").eq("owner_id", user.id).order("github_full_name");
    if (error) return NextResponse.json({ error: "Unable to load owned repositories." }, { status: 503 });
    return NextResponse.json({ repositories: data ?? [] });
  }
  if (!(await getGroupAccess(user.id, groupId, "VIEW_REPOSITORIES"))) return NextResponse.json({ error: "Group not found." }, { status: 404 });
  const { data, error } = await getSupabaseAdmin().from("collaboration_group_repositories").select("repository_id,repositories(id,github_full_name,visibility)").eq("group_id", groupId);
  if (error) return NextResponse.json({ error: "Unable to load shared repositories." }, { status: 503 });
  const accessCheck = await getGroupAccess(user.id, groupId, "VIEW_REPOSITORIES");
  if (!accessCheck || accessCheck.role !== "OWNER") {
    const allowed = await Promise.all((data ?? []).map(async (row) => ({ row, visible: await groupRepositoryPermissionAllowed(user.id, groupId, row.repository_id, "VIEW_REPOSITORY") })));
    return NextResponse.json({ repositories: allowed.filter((item) => item.visible).map((item) => item.row) });
  }
  return NextResponse.json({ repositories: data ?? [] });
}

/** Owner selects exact repositories. Member access never expands to the owner's account. */
export async function PUT(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId } = await params;
  const limited = await enforceGroupRateLimit(`group-repositories:${user.id}:${groupId}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request body." }, { status: 400 }); }
  const ids = (body as { repositoryIds?: unknown })?.repositoryIds;
  if (!Array.isArray(ids) || ids.length > 100 || ids.some((id) => typeof id !== "string" || !UUID.test(id)) || new Set(ids).size !== ids.length) {
    return NextResponse.json({ error: "repositoryIds must be unique repository UUIDs." }, { status: 400 });
  }
  try {
    const access = await getGroupAccess(user.id, groupId);
    if (!access || access.role !== "OWNER") return NextResponse.json({ error: "Forbidden." }, { status: 403 });
    const result = await setGroupRepositories(user.id, groupId, ids);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to update shared repositories." }, { status: 503 }); }
}
