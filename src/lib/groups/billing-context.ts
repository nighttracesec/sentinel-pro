import { getEffectivePlan } from "@/lib/plan-gate";
import { resolveGroupScanContext } from "@/lib/groups/service";
import type { PlanId } from "@/utils/planFeatures";

export type ScanBillingContext = {
  billingOwnerId: string;
  actorUserId: string;
  plan: PlanId;
  groupId: string | null;
  repositoryId: string | null;
};

export type ScanBillingContextResult =
  | { ok: true; context: ScanBillingContext }
  | { ok: false; status: 400 | 403 | 503; code: string };

/** Resolve payer only from the server's authenticated actor and validated group/repository relation. */
export async function resolveScanBillingContext(input: {
  actorUserId: string;
  groupId?: string | null;
  repositoryId?: string | null;
}): Promise<ScanBillingContextResult> {
  const groupId = input.groupId ?? null;
  const repositoryId = input.repositoryId ?? null;
  if (!groupId && !repositoryId) {
    const plan = await getEffectivePlan(input.actorUserId);
    return plan ? { ok: true, context: { billingOwnerId: input.actorUserId, actorUserId: input.actorUserId, plan, groupId: null, repositoryId: null } }
      : { ok: false, status: 403, code: "SUBSCRIPTION_INACTIVE" };
  }
  if (!groupId || !repositoryId) return { ok: false, status: 400, code: "GROUP_AND_REPOSITORY_REQUIRED" };
  let result: Record<string, unknown> | null;
  try { result = await resolveGroupScanContext(input.actorUserId, groupId, repositoryId); }
  catch { return { ok: false, status: 503, code: "GROUP_AUTHORIZATION_UNAVAILABLE" }; }
  if (!result || result.ok !== true || typeof result.billing_owner_id !== "string") {
    const code = typeof result?.code === "string" ? result.code : "GROUP_SCAN_FORBIDDEN";
    return { ok: false, status: 403, code };
  }
  const plan = await getEffectivePlan(result.billing_owner_id);
  if (!plan) return { ok: false, status: 403, code: "SUBSCRIPTION_INACTIVE" };
  if (typeof result.plan === "string" && result.plan !== plan) return { ok: false, status: 403, code: "PLAN_CHANGED" };
  return { ok: true, context: { billingOwnerId: result.billing_owner_id, actorUserId: input.actorUserId, plan, groupId, repositoryId } };
}
