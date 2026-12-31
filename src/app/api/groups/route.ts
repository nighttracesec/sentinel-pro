import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, createGroup, listGroups } from "@/lib/groups/service";
import { enforceGroupRateLimit } from "@/lib/groups/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  try { return NextResponse.json({ groups: await listGroups(user.id) }); }
  catch { return NextResponse.json({ error: "Unable to load groups." }, { status: 503 }); }
}

export async function POST(request: NextRequest) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const limited = await enforceGroupRateLimit(`create:${user.id}`);
  if (limited) return limited;
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid request body." }, { status: 400 }); }
  try {
    const result = await createGroup(user.id, (body as { name?: unknown })?.name);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "Group creation unavailable." }, { status: 503 }); }
}
