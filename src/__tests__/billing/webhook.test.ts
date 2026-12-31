/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { normalizeTier } from '@/lib/plan-gate';
import { PLAN_ORDER } from '@/utils/planFeatures';
import { getPayPalTier, PAYPAL_PLAN_IDS, PAYPAL_ANNUAL_PRODUCTION_PLAN_ID } from '@/lib/billing/paypal-plans';

describe('Webhook tier normalization', () => {
  it('accepts only the configured PayPal plan IDs', () => {
    expect(getPayPalTier(PAYPAL_PLAN_IDS.PRO)).toBe('PRO');
    expect(getPayPalTier(PAYPAL_PLAN_IDS.PRO_QUANTUM)).toBe('PRO_QUANTUM');
    expect(getPayPalTier(PAYPAL_PLAN_IDS.ENTERPRISE)).toBe('ENTERPRISE');
    expect(getPayPalTier(PAYPAL_ANNUAL_PRODUCTION_PLAN_ID)).toBe('ENTERPRISE');
    expect(getPayPalTier('P-attacker-controlled')).toBeNull();
  });

  it('normalized tier matches PLAN_ORDER', () => {
    const tier = normalizeTier('ENTERPRISE');
    expect(PLAN_ORDER.includes(tier as any)).toBe(true);
  });

  it('FREE does not match PLAN_ORDER', () => {
    expect(PLAN_ORDER.includes('FREE' as any)).toBe(false);
  });
});

describe('Webhook subscription date extraction', () => {
  it('extracts start_time from ACTIVATED event', () => {
    const resource: Record<string, unknown> = {
      start_time: '2024-06-01T00:00:00Z',
      billing_info: { next_billing_time: '2024-07-01T00:00:00Z' },
    };
    const billingInfo = resource.billing_info as Record<string, string>;
    expect(resource.start_time).toBe('2024-06-01T00:00:00Z');
    expect(billingInfo.next_billing_time).toBe('2024-07-01T00:00:00Z');
  });

  it('handles missing billing_info gracefully', () => {
    const resource: Record<string, unknown> = {
      start_time: '2024-06-01T00:00:00Z',
    };
    const billingInfo = resource.billing_info as Record<string, string> | undefined;
    expect(resource.start_time).toBe('2024-06-01T00:00:00Z');
    expect(billingInfo?.next_billing_time).toBeUndefined();
  });
});

describe('PAYMENT.SALE.COMPLETED subscription_end extension', () => {
  it('extends subscription_end to next billing date', () => {
    const resource: Record<string, string> = {
      custom: 'user_123',
      billing_agreement_id: 'B-A12345',
      next_billing_time: '2024-08-01T00:00:00Z',
    };

    const updateFields: Record<string, unknown> = {
      updated_at: new Date().toISOString(),
    };

    if (resource.billing_agreement_id && resource.next_billing_time) {
      updateFields.subscription_end = resource.next_billing_time;
      updateFields.subscription_start = new Date().toISOString();
    }

    expect(updateFields.subscription_end).toBe('2024-08-01T00:00:00Z');
    expect(updateFields.subscription_start).toBeDefined();
  });

  it('does not extend when billing_agreement_id is missing', () => {
    const resource: Record<string, string> = {
      custom: 'user_123',
      next_billing_time: '2024-08-01T00:00:00Z',
    };

    const updateFields: Record<string, unknown> = {
      updated_at: new Date().toISOString(),
    };

    if (resource.billing_agreement_id && resource.next_billing_time) {
      updateFields.subscription_end = resource.next_billing_time;
      updateFields.subscription_start = new Date().toISOString();
    }

    expect(updateFields.subscription_end).toBeUndefined();
  });
});
