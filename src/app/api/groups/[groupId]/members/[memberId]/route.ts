import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, revokeGroupMember, setGroupMemberPermissions } from "@/lib/groups/service";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string; memberId: string }> };

export async function PATCH(request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId, memberId } = await params;
  const limited = await enforceGroupRateLimit(`member-permission:${user.id}:${groupId}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request." }, { status: 400 }); }
  try {
    const result = await setGroupMemberPermissions(user.id, groupId, memberId, (body as { permissions?: unknown })?.permissions);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to update member permissions." }, { status: 503 }); }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId, memberId } = await params;
  if (!/^[0-9a-f-]{36}$/i.test(groupId) || !/^[0-9a-f-]{36}$/i.test(memberId)) return NextResponse.json({ error: "Member not found." }, { status: 404 });
  const rate = await checkRepositoryScanRateLimit(`group-revoke:${groupId}:${user.id}`);
  if (!rate.allowed) return NextResponse.json({ error: "Rate limit exceeded." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });
  try {
    const result = await revokeGroupMember(user.id, groupId, memberId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to revoke member." }, { status: 503 }); }
}
