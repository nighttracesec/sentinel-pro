import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, revokeGroupCredential } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string; credentialId: string }> };

export async function DELETE(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const { groupId, credentialId } = await params;
  const limited = await enforceGroupRateLimit(`group-key-revoke:${user.id}:${groupId}`);
  if (limited) return limited;
  if (![groupId, credentialId].every((value) => /^[0-9a-f-]{36}$/i.test(value))) return NextResponse.json({ error: "Credential not found." }, { status: 404 });
  try {
    const result = await revokeGroupCredential(user.id, groupId, credentialId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to revoke credential." }, { status: 503 }); }
}
