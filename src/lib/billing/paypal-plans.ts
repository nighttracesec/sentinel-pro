import type { PlanId } from '@/utils/planFeatures';

/**
 * PayPal plan IDs are public identifiers, never credentials. Environment values
 * take precedence so sandbox/staging can use their own plans without code changes.
 */
export const PAYPAL_PLAN_IDS: Record<PlanId, string> = {
  PRO: process.env.PAYPAL_PRO_PLAN_ID || 'P-0FN72160PV096190TNIG64XY',
  PRO_QUANTUM: process.env.PAYPAL_PRO_QUANTUM_PLAN_ID || 'P-67P504917H2274609NIG67TA',
  ENTERPRISE: process.env.PAYPAL_ENTERPRISE_PLAN_ID || 'P-91754619MX252870XNIG7CLQ',
};

/**
 * Sentinel Production — Enterprise Annual Subscription Plan ($7,500/year).
 * Maps directly to ENTERPRISE tier with runtime fleet management.
 */
export const PAYPAL_ANNUAL_PRODUCTION_PLAN_ID =
  process.env.PAYPAL_ENTERPRISE_ANNUAL_PLAN_ID || 'P-7N988328DW690282VNLVPWCA';

export function getPayPalTier(planId: string | null | undefined): PlanId | null {
  if (!planId) return null;
  if (planId === PAYPAL_ANNUAL_PRODUCTION_PLAN_ID) {
    return 'ENTERPRISE';
  }
  return (Object.entries(PAYPAL_PLAN_IDS).find(([, id]) => id === planId)?.[0] as PlanId | undefined) ?? null;
}
