import { NextRequest, NextResponse } from "next/server";
import { getAuthUser, getEffectivePlan } from "@/lib/plan-gate";
import {
  resolveIntelligenceCallerSafe,
  assertContributeCapability,
} from "@/lib/auth/intelligence-auth";
import { withApiQuota } from "@/lib/http/quota";
import {
  validateContribution,
  applyContribution,
} from "@/lib/scanner/content_intel_contribution";
import { recordContributionTelemetry } from "@/lib/scanner/content_intel_contribution_telemetry";
import { checkContributeRateLimit } from "@/lib/scanner/content-intel-contribute-rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * Cloud Intelligence API — POST a scanner's verdict for a content identity.
 * Authenticated clients (CLI, Oracle) contribute what their local analysis
 * decided. Contributions are stored with `verified: false` and are never served
 * as a usable hit to other consumers until a trusted source confirms them; the
 * state machine only ever upgrades a decisive verdict (a weaker re-report is a
 * downgrade and is rejected). Response is deliberately minimal — no subjectId,
 * manifest, or evidence is echoed back.
 */
export async function POST(request: NextRequest) {
  const sessionUser = await getAuthUser();
  const authorization = request.headers.get("authorization") ?? "";
  const bearerToken = authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length).trim()
    : null;

  const resolution = await resolveIntelligenceCallerSafe({
    sessionUser: sessionUser ? { id: sessionUser.subjectId } : null,
    bearerToken,
  });
  if (!resolution.ok) {
    return NextResponse.json(
      { error: resolution.error },
      { status: resolution.status },
    );
  }
  const caller = resolution.caller;

  const gate = await assertContributeCapability(caller.subjectId, caller);
  if (!gate.ok) {
    return NextResponse.json(
      { error: gate.error, code: gate.code },
      { status: gate.status },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const validation = validateContribution(body);
  if (!validation.ok) {
    recordContributionTelemetry({
      applied: false,
      reason: "invalid",
      subjectId: caller.subjectId,
    });
    const status = validation.error === "Manifest too large." ? 413 : 400;
    return NextResponse.json({ error: validation.error }, { status });
  }
  const contribution = validation.contribution;

  // Resolve the plan the same way the gate did (Supabase → local) so a plan
  // stored only in Supabase is not wrongly throttled to a 0 monthly limit.
  // Reserved at admission, refunded by the wrapper on any >=400 below.
  return withApiQuota(
    caller.subjectId,
    await getEffectivePlan(caller.subjectId),
    async (reservation) => {
      const rateKey = `${caller.mode}:${caller.subjectId}`;
      const rate = checkContributeRateLimit(rateKey);
      if (!rate.allowed) {
        return NextResponse.json(
          { error: "Rate limit exceeded. Retry shortly." },
          {
            status: 429,
            headers: { "Retry-After": String(rate.retryAfterSeconds) },
          },
        );
      }

      const startedAt = performance.now();
      const result = applyContribution(contribution, {
        subjectId: caller.subjectId,
      });
      const durationMs = performance.now() - startedAt;

      if (result.reason === "disabled") {
        recordContributionTelemetry({
          applied: false,
          reason: "disabled",
          durationMs,
          subjectId: caller.subjectId,
          withSignals: contribution.signals && contribution.signals.length > 0,
          withIdentity: contribution.identity ? true : undefined,
        });
        return NextResponse.json(
          { error: "Content-intel is disabled on this server." },
          { status: 503 },
        );
      }

      if (result.applied) {
        recordContributionTelemetry({
          applied: true,
          durationMs,
          subjectId: caller.subjectId,
          corroborated: result.corroborated,
          uniqueEvidence: result.newObservation,
          withSignals: contribution.signals && contribution.signals.length > 0,
          withIdentity: contribution.identity ? true : undefined,
        });
      } else {
        recordContributionTelemetry({
          applied: false,
          reason: result.reason,
          durationMs,
          subjectId: caller.subjectId,
          uniqueEvidence: result.newObservation,
          withSignals: contribution.signals && contribution.signals.length > 0,
          withIdentity: contribution.identity ? true : undefined,
        });
      }

      // A contribution that was not applied is still a 200 by contract, so the
      // wrapper cannot infer a failure from the status. It did not consume
      // shared intelligence, and the old code did not bill it either, so the
      // unit goes back explicitly. Idempotent, so the >=400 path stays safe.
      if (!result.applied) {
        await reservation.release();
      }

      return NextResponse.json({
        applied: result.applied,
        contentId: contribution.contentId,
        state: result.state,
        previousState: result.previousState,
        reason: result.applied ? null : (result.reason ?? null),
        scannerVersion: contribution.scannerVersion,
        verified: false,
      });
    },
    {
      // This route has always returned a bare error body on quota refusal.
      deniedBody: () => ({ error: "Monthly API quota exhausted." }),
    },
  );
}
