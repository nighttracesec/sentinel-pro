import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, getGroupMemberRepositoryPermissions, setGroupMemberRepositoryPermissions } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string; memberId: string; repositoryId: string }> };
const UUID = /^[0-9a-f-]{36}$/i;

async function context(params: Context["params"]) {
  const value = await params;
  if (![value.groupId,value.memberId,value.repositoryId].every((item) => UUID.test(item))) return null;
  return value;
}

export async function GET(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const ids = await context(params);
  if (!ids) return NextResponse.json({ error: "Resource not found." }, { status: 404 });
  try {
    const result = await getGroupMemberRepositoryPermissions(user.id, ids.groupId, ids.memberId, ids.repositoryId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to load repository permissions." }, { status: 503 }); }
}

export async function PUT(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const ids = await context(params);
  if (!ids) return NextResponse.json({ error: "Resource not found." }, { status: 404 });
  const limited = await enforceGroupRateLimit(`group-repo-permission:${user.id}:${ids.groupId}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request." }, { status: 400 }); }
  const result = await setGroupMemberRepositoryPermissions(user.id, ids.groupId, ids.memberId, ids.repositoryId, (body as { permissions?: unknown })?.permissions);
  return NextResponse.json(result, { status: result.status });
}
