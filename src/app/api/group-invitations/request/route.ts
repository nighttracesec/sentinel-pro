import { NextRequest, NextResponse } from "next/server";
import { authenticatedSupabaseUser, requestGroupAccess } from "@/lib/groups/service";
import { checkRepositoryScanRateLimit } from "@/lib/scanner/repository-scan-rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function parseOfficialInvite(value: unknown) {
  if (typeof value !== "string" || value.length > 2048) return null;
  try {
    const candidate = new URL(value);
    const appOrigin = new URL(process.env.NEXT_PUBLIC_APP_URL ?? "https://sentinel-psi-nine.vercel.app");
    const local = process.env.NODE_ENV !== "production" && ["localhost", "127.0.0.1"].includes(candidate.hostname);
    if (candidate.origin !== appOrigin.origin && !local) return null;
    if (candidate.pathname !== "/invite" || candidate.hash || [...candidate.searchParams.keys()].some((key) => key !== "token")) return null;
    const token = candidate.searchParams.get("token");
    return token && /^[A-Za-z0-9_-]{40,64}$/.test(token) ? token : null;
  } catch { return null; }
}

export async function POST(request: NextRequest) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Inicia sesión con GitHub para solicitar acceso." }, { status: 401 });
  const rate = await checkRepositoryScanRateLimit(`group-invite-request:${user.id}`);
  if (!rate.allowed) return NextResponse.json({ error: "Demasiadas solicitudes. Inténtalo más tarde." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Solicitud inválida." }, { status: 400 }); }
  const token = parseOfficialInvite((body as { invitationUrl?: unknown })?.invitationUrl);
  if (!token) return NextResponse.json({ error: "Usa un enlace HTTPS válido de invitación de Sentinel Cloud." }, { status: 400 });
  try {
    const result = await requestGroupAccess(user.id, token);
    return NextResponse.json(result, { status: result.status });
  } catch { return NextResponse.json({ error: "El servicio de invitaciones no está disponible." }, { status: 503 }); }
}

export async function GET(request: NextRequest) {
  const user = await authenticatedSupabaseUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const rate = await checkRepositoryScanRateLimit(`group-invite-status:${user.id}`);
  if (!rate.allowed) return NextResponse.json({ error: "Demasiadas consultas." }, { status: rate.degraded ? 503 : 429, headers: { "Retry-After": String(rate.retryAfterSeconds) } });
  const requestId = request.nextUrl.searchParams.get("requestId");
  if (requestId && !/^[0-9a-f-]{36}$/i.test(requestId)) return NextResponse.json({ error: "Request not found." }, { status: 404 });
  const db = (await import("@/lib/admin")).getSupabaseAdmin();
  let query = db.from("collaboration_access_requests").select("id,status,created_at,decided_at,collaboration_groups(id,name)").eq("user_id", user.id).order("created_at", { ascending: false }).limit(20);
  if (requestId) query = query.eq("id", requestId).limit(1);
  const { data, error } = await query;
  if (error) return NextResponse.json({ error: "Unable to read request status." }, { status: 503 });
  if (requestId && !data?.length) return NextResponse.json({ error: "Request not found." }, { status: 404 });
  return NextResponse.json({ requests: data ?? [] });
}
