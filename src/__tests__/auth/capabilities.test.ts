import { describe, it, expect } from 'vitest';
import { buildCapabilitiesEnvelope } from '../../lib/auth/capabilities';
import { PLAN_CAPABILITIES, PLAN_ORDER } from '../../utils/planFeatures';

const NOW = 1_700_000_000_000;
const EXPIRES = NOW + 1000;

function freePlan(name: string | null | undefined) {
  return buildCapabilitiesEnvelope({ subjectId: 'user-1', plan: name, tokenExpiresAt: EXPIRES });
}

describe('capabilities envelope', () => {
  it('FREE plan -> all six capabilities false and zero limits', () => {
    const env = freePlan('FREE');
    expect(env.plan).toBe('FREE');
    expect(env.planLabel).toBe('FREE');
    for (const key of ['content_intel_lookup', 'remote_scan', 'oracle_integration', 'offline_sync', 'sbom', 'ai_review'] as const) {
      expect(env.capabilities[key]).toBe(false);
    }
    expect(env.limits).toEqual({ apiRequestsPerMonth: 0, pulsesPerMonth: 0, scanRunsPerMonth: 0, maxRepos: 0, retentionDays: 0 });
  });

  it('unknown / missing plan behaves like FREE', () => {
    for (const plan of [null, undefined, '', 'FREE', 'HOBBY']) {
      const env = freePlan(plan);
      expect(env.plan).toBe('FREE');
      expect(env.capabilities.remote_scan).toBe(false);
      expect(env.capabilities.ai_review).toBe(false);
      expect(env.limits).toEqual({ apiRequestsPerMonth: 0, pulsesPerMonth: 0, scanRunsPerMonth: 0, maxRepos: 0, retentionDays: 0 });
    }
  });

  it('ENTERPRISE -> all six capabilities true and limits from caps', () => {
    const env = buildCapabilitiesEnvelope({ subjectId: 'user-1', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES });
    const caps = PLAN_CAPABILITIES.ENTERPRISE;

    expect(env.plan).toBe('ENTERPRISE');
    expect(env.planLabel).toBe('ENTERPRISE');
    for (const key of ['content_intel_lookup', 'remote_scan', 'oracle_integration', 'offline_sync', 'sbom', 'ai_review'] as const) {
      expect(env.capabilities[key]).toBe(true);
    }
    expect(env.limits).toEqual({
      apiRequestsPerMonth: caps.API_REQUESTS_PER_MONTH,
      pulsesPerMonth: caps.API_REQUESTS_PER_MONTH,
      scanRunsPerMonth: caps.SCAN_RUNS_PER_MONTH,
      maxRepos: caps.MAX_REPOS,
      retentionDays: caps.RETENTION_DAYS,
    });
    expect(env.limits.apiRequestsPerMonth).toBe(100000);
    expect(env.limits.pulsesPerMonth).toBe(100000);
    expect(env.limits.maxRepos).toBe(9999);
    expect(env.limits.retentionDays).toBe(365);
  });

  it('resolves PRO and PRO_QUANTUM capabilities correctly', () => {
    const pro = buildCapabilitiesEnvelope({ subjectId: 'user-1', plan: 'PRO', tokenExpiresAt: EXPIRES });
    expect(pro.plan).toBe('PRO');
    expect(pro.limits.maxRepos).toBe(3);
    expect(pro.limits.scanRunsPerMonth).toBe(50);
    expect(pro.limits.retentionDays).toBe(30);

    const quantum = buildCapabilitiesEnvelope({ subjectId: 'user-1', plan: 'PRO_QUANTUM', tokenExpiresAt: EXPIRES });
    expect(quantum.plan).toBe('PRO_QUANTUM');
    expect(quantum.capabilities.sbom).toBe(true);
    expect(quantum.limits.apiRequestsPerMonth).toBe(5000);
    expect(quantum.limits.scanRunsPerMonth).toBe(250);
    expect(quantum.limits.maxRepos).toBe(10);
    expect(quantum.limits.retentionDays).toBe(90);
  });

  it('echoes subjectId and ISO timestamps', () => {
    const env = buildCapabilitiesEnvelope({ subjectId: 'user-x', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES });
    expect(env.subjectId).toBe('user-x');
    expect(env.expiresAt).toBe(new Date(EXPIRES).toISOString());
    expect(env.issuedAt).toBeDefined();
    expect(() => new Date(env.issuedAt)).not.toThrow();
  });

  it('no plan may declare remote_scan without apiAccess and a nonzero allowance', () => {
    // Guards the PRO contradiction (apiAccess=false + remote_scan=true): a
    // remote hosted scan consumes API pulses, so the capability is only
    // meaningful when the plan also has API access and a monthly allowance.
    for (const [id, caps] of Object.entries(PLAN_CAPABILITIES)) {
      if (caps.remote_scan) {
        expect(caps.apiAccess, `${id} declares remote_scan without apiAccess`).toBe(true);
        expect(caps.API_REQUESTS_PER_MONTH, `${id} declares remote_scan with a zero pulse allowance`).toBeGreaterThan(0);
      }
    }
  });

  it('the envelope remote_scan matches the plan flag floored by apiAccess', () => {
    for (const id of PLAN_ORDER) {
      const env = buildCapabilitiesEnvelope({ subjectId: 'u', plan: id, tokenExpiresAt: EXPIRES });
      const caps = PLAN_CAPABILITIES[id];
      expect(env.capabilities.remote_scan).toBe(caps.remote_scan === true && caps.apiAccess === true);
    }
  });

  it('user is the email when available, otherwise null', () => {
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES, email: 'a@b.co' }).user).toBe('a@b.co');
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES, email: '' }).user).toBeNull();
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES }).user).toBeNull();
  });

  it('planActive reflects a real paid entitlement and landingUrl is echoed or null', () => {
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES }).planActive).toBe(true);
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: null, tokenExpiresAt: EXPIRES }).planActive).toBe(false);
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'FREE', tokenExpiresAt: EXPIRES }).planActive).toBe(false);
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES, landingUrl: 'https://x.app/#pricing' }).landingUrl).toBe('https://x.app/#pricing');
    expect(buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'ENTERPRISE', tokenExpiresAt: EXPIRES }).landingUrl).toBeNull();
  });
});
