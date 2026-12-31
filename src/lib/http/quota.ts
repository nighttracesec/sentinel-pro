import { NextResponse } from "next/server";
import { reserveApiQuota, type ApiQuotaReservation } from "@/lib/usage-meter";
import type { PlanId } from "@/utils/planFeatures";

/**
 * The single place the monthly API quota is enforced.
 *
 * Reservation semantics: a unit is taken when the request is admitted and given
 * back if the request fails. The refund lives here rather than in each route
 * because "remember to call release() on every error return" is not a property
 * any code review can enforce, and a missed refund charges a customer for a
 * request that never ran -- a worse failure than the overshoot this replaces.
 *
 * `handle` returns the response the route would have returned. Its status is
 * the success signal: a 4xx/5xx means the work did not happen, so the unit goes
 * back; anything else settles it. That keeps the rule derivable from one
 * expression instead of spread over fifteen `return` statements.
 */
export interface WithApiQuotaOptions {
  /**
   * Called when the reservation is refused. Routes that keep their own telemetry
   * for quota rejections record it here: the refusal now happens inside the
   * wrapper, so without a hook the signal is lost along with the
   * `checkApiQuota` call it used to hang off.
   */
  onDenied?: (usage: { used: number; limit: number }) => void;

  /**
   * Body for the refusal. Defaults to the shape the bulk of the routes have
   * always returned. Routes that historically sent a smaller body must pass it
   * here: widening a documented response body is a contract change, and this
   * wrapper must not make one by accident.
   */
  deniedBody?: (usage: {
    used: number;
    limit: number;
  }) => Record<string, unknown>;
}

export async function withApiQuota<T extends NextResponse>(
  subjectId: string,
  plan: PlanId | null | undefined,
  handle: (reservation: ApiQuotaReservation) => Promise<T>,
  options: WithApiQuotaOptions = {},
): Promise<NextResponse> {
  const reservation = await reserveApiQuota(subjectId, plan);

  if (!reservation.allowed) {
    const usage = { used: reservation.used, limit: reservation.limit };
    options.onDenied?.(usage);
    return NextResponse.json(
      options.deniedBody?.(usage) ?? {
        error: "Monthly API quota exhausted.",
        code: "PULSOS_EXHAUSTED",
        used: reservation.used,
        limit: reservation.limit,
      },
      { status: 429 },
    );
  }

  try {
    const response = await handle(reservation);

    // The status is the whole success signal, so the rule is derivable from one
    // expression instead of fifteen `return` statements. A store that deferred
    // the write settles here; a store that already reserved it does nothing.
    if (response.status >= 400) {
      await reservation.release();
    } else {
      await reservation.commit();
    }

    return response;
  } catch (err) {
    await reservation.release();
    throw err;
  }
}
