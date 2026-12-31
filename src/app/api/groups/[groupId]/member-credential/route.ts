import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, issueMemberCredential } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ groupId: string }> };

export async function POST(_request: NextRequest, { params }: Context) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`member-key-create:${user.id}:${(await params).groupId}`);
  if (limited) return limited;
  try {
    const result = await issueMemberCredential(user.id, (await params).groupId);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Unable to issue member credential." }, { status: 503 }); }
}
