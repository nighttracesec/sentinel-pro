/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
/**
 * p0_gated_integration.test.ts
 *
 * PR de integración M0 — P0 as a GATED EVIDENCE SIGNAL.
 *
 * Frozen contract (from CLOUD-V2-P0-PROMOTE-READY.md):
 *   P0_HIGH_CONFIDENCE_TARGET AND Cloud == CLEAN → Cloud → REVIEW
 *   + evidence pack P0 (attachment only, no scoring modification).
 *
 * Invariants the policy must never violate:
 *   - P0 → BLOCK                      (never)
 *   - P0 override of Cloud verdict    (never for NOTICE/WATCH/REVIEW/BLOCK)
 *   - P0 conversion of UNKNOWN        (never, ΔNA = 0)
 *   - P0 bypass of allowBlocked       (never)
 *   - downgrade of any non-PASS verdict (never)
 *
 * A1-A8: per-case transitions. T1-T7: property/invariant regression, including
 * the frozen real-data universes (8 verified Case-A records → REVIEW; the 1100
 * benign benchmark rows → 0 P0 escalation).
 */
import { describe, it, expect } from 'vitest';
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const { applyP0GatedSignal } = require(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'p0_gated_policy.js'));
const workerScanner = require(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'index.js'));
const autopsyFile = path.join(process.cwd(), 'src', '__tests__', 'engine', '__fixtures__', 'CASE-A-AUTOPSY.jsonl');
const benignFile = path.join(process.cwd(), 'src', '__tests__', 'engine', '__fixtures__', 'reg-r1.final.json');

/** Full high-confidence signal the capability emits for a verified Case A. */
function caseASignal(evidence: any): any {
  return {
    mode: 'REAL',
    verdict: 'CANDIDATE_BLOCK',
    confidence: 0.9,
    allowBlocked: false,
    evidence
  };
}

/** Minimal non-clean verdictState ("Cloud already decided" — must never move). */
function verdictState(verdict: string, impact = 0, confidence = 0.01, rationale = ''): any {
  return { verdict, impactScore: impact, decisionConfidence: confidence, rationale };
}

const A1_EVIDENCE = {
  target: { host: 'webhook.site', file: 'index.js', line: 5, snippet: "const WEBHOOK_HOST = 'webhook.site'" },
  sink: { api: 'https.request', file: 'index.js', line: 43, snippet: 'const req = https.request(options)' },
  source: { file: 'index.js', line: 26, snippet: 'payload = { ip_address: ip, ... }' },
  payload: { file: 'index.js', line: 31, snippet: 'JSON.stringify(payload)' },
  causalChain: { drawnAs: 'getExternalIP(ip)->payload{...}->options{hostname:WEBHOOK_HOST}->https.request(options)->req.write(data)', complete: true, missing: [] },
  intent: { assets: 'external IP, hostname, username, cwd', reach: 'top-level on require/load' }
};

describe('A1: CLEAN/PASS + P0 high-confidence → REVIEW with evidence pack', () => {
  it('escalates CLEAN → REVIEW (never BLOCK, never override Cloud)', () => {
    const r = applyP0GatedSignal(verdictState('PASS'), caseASignal(A1_EVIDENCE));
    expect(r.escalated).toBe(true);
    expect(r.verdictState.verdict).toBe('REVIEW');
    expect(r.verdictState.impactScore).toBeGreaterThanOrEqual(8);
    expect(r.verdictState.decisionConfidence).toBeGreaterThanOrEqual(0.9);
    expect(r.verdictState.rationale).toContain('[P0_GATED');
    expect(r.evidencePack).not.toBeNull();
    expect(r.evidencePack!.target).toBe('webhook.site');
    expect(r.evidencePack!.causalChain).toContain('getExternalIP(ip)');
    expect(r.evidencePack!.frozenPolicy).toContain('never BLOCK');
    expect(r.evidencePack!.verdict).toBe('CANDIDATE_BLOCK');
  });
});

describe('A2: CLEAN/PASS + P0 UNKNOWN → CLEAN (no escalation)', () => {
  it('never escalates an UNKNOWN/SKIPPED P0 mode', () => {
    const r = applyP0GatedSignal(verdictState('PASS'), { ...caseASignal(A1_EVIDENCE), mode: 'SKIPPED' });
    expect(r.escalated).toBe(false);
    expect(r.verdictState.verdict).toBe('PASS');
  });

  it('never escalates a non-CANDIDATE_BLOCK P0 verdict', () => {
    const r = applyP0GatedSignal(verdictState('PASS'), { ...caseASignal(A1_EVIDENCE), verdict: 'UNKNOWN' });
    expect(r.escalated).toBe(false);
    expect(r.verdictState.verdict).toBe('PASS');
  });
});

describe('A3: CLEAN/PASS + P0 without causal evidence → CLEAN (no escalation)', () => {
  it('never escalates a verdict without the full causal chain', () => {
    const r = applyP0GatedSignal(verdictState('PASS'), { ...caseASignal(A1_EVIDENCE), verdict: 'PRESENCE_ONLY' });
    expect(r.escalated).toBe(false);
    expect(r.verdictState.verdict).toBe('PASS');
  });
});

describe('A4: CLEAN/PASS + allowBlocked → CLEAN (no escalation)', () => {
  it('never bypasses the allow-list (allowBlocked true)', () => {
    const r = applyP0GatedSignal(verdictState('PASS'), { ...caseASignal(A1_EVIDENCE), allowBlocked: true });
    expect(r.escalated).toBe(false);
    expect(r.verdictState.verdict).toBe('PASS');
  });
});

describe('A5/A6/A7/A8: Cloud verdicts are never overridden, escalated, or downgraded', () => {
  const cloudVerdicts = [
    { verdict: 'WATCH', impact: 6 },
    { verdict: 'NOTICE', impact: 3 },
    { verdict: 'REVIEW', impact: 8 },
    { verdict: 'BLOCK', impact: 90 }
  ];
  for (const { verdict, impact } of cloudVerdicts) {
    it(`${verdict} + P0 high-confidence stays ${verdict} (no override, no downgrade, no BLOCK change)`, () => {
      const r = applyP0GatedSignal(verdictState(verdict, impact), caseASignal(A1_EVIDENCE));
      expect(r.escalated).toBe(false);
      expect(r.verdictState.verdict).toBe(verdict);
      expect(r.verdictState.impactScore).toBe(impact);
    });
  }
});

describe('T1: no TP→FN — non-PASS verdicts are never downgraded, with or without signal', () => {
  const cloudVerdicts = ['BLOCK', 'REVIEW', 'WATCH', 'NOTICE'];
  for (const verdict of cloudVerdicts) {
    it(`${verdict} never becomes PASS/CLEAN under any signal`, () => {
      for (const p0Signal of [undefined, null, caseASignal(A1_EVIDENCE), { mode: 'SKIPPED' }]) {
        const r = applyP0GatedSignal(verdictState(verdict), p0Signal as any);
        expect(r.verdictState.verdict).toBe(verdict);
      }
    });
  }
});

describe('T2: no BLOCK→PASS/CLEAN anywhere', () => {
  it('BLOCK survives the policy (Cloud reliability debt stays a Cloud matter)', () => {
    const r = applyP0GatedSignal(verdictState('BLOCK', 90), caseASignal(A1_EVIDENCE));
    expect(r.verdictState.verdict).toBe('BLOCK');
  });
});

describe('T3: ΔNA = 0 — UNKNOWN/TIMEOUT verdicts are never converted by P0', () => {
  it('UNKNOWN stays UNKNOWN (no silent reasoning from an uninformed P0)', () => {
    const r = applyP0GatedSignal(verdictState('UNKNOWN'), caseASignal(A1_EVIDENCE));
    expect(r.escalated).toBe(false);
    expect(r.verdictState.verdict).toBe('UNKNOWN');
  });
});

describe('T4: determinism — byte-identical output on identical input', () => {
  it('two calls produce deepStrictEqual results', () => {
    const input = verdictState('PASS');
    const a = applyP0GatedSignal(input, caseASignal(A1_EVIDENCE));
    const b = applyP0GatedSignal(input, caseASignal(A1_EVIDENCE));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(b).toEqual(a);
  });

  it('two calls on the no-op path produce identical output', () => {
    const input = verdictState('BLOCK', 90);
    const a = applyP0GatedSignal(input, caseASignal(A1_EVIDENCE));
    const b = applyP0GatedSignal(input, caseASignal(A1_EVIDENCE));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});

describe('T5: P0 evidence never mutates M0/Cloud state', () => {
  it('the policy is pure — the input verdictState is not mutated', () => {
    const input = verdictState('PASS');
    const snapshot = JSON.stringify(input);
    applyP0GatedSignal(input, caseASignal(A1_EVIDENCE));
    expect(JSON.stringify(input)).toBe(snapshot);
  });

  it('a non-escalating call appends nothing to the verdictState', () => {
    const input = verdictState('BLOCK', 90);
    const snapshot = JSON.stringify(input);
    const r = applyP0GatedSignal(input, { mode: 'SKIPPED' });
    expect(JSON.stringify(input)).toBe(snapshot);
    expect(r.evidencePack).toBeNull();
  });
});

describe('T6: the 8 verified Case-A records → REVIEW (real frozen evidence)', () => {
  it('every frozen VERIFIED_MALICIOUS Case A escalates CLEAN → REVIEW', () => {
    if (!fs.existsSync(autopsyFile)) throw new Error(`missing autopsy fixture: ${autopsyFile}`);
    const lines = fs.readFileSync(autopsyFile, 'utf8').trim().split('\n').filter(Boolean);
    expect(lines.length).toBe(8);
    let escalatedCount = 0;
    for (const line of lines) {
      const rec = JSON.parse(line);
      expect(rec.gates).toEqual({ source: true, payload: true, target: true, sink: true, causal: true });
      expect(rec.label).toBe('VERIFIED_MALICIOUS');
      const evidence = {
        target: rec.targetEvidence,
        sink: rec.sinkEvidence,
        source: rec.sourceEvidence,
        payload: rec.payloadEvidence,
        causalChain: rec.causalChain,
        intent: rec.intent
      };
      const r = applyP0GatedSignal(verdictState('PASS'), caseASignal(evidence));
      expect(r.escalated).toBe(true);
      expect(r.verdictState.verdict).toBe('REVIEW');
      expect(r.evidencePack!.target).toBe(rec.targetEvidence.host);
      escalatedCount++;
    }
    expect(escalatedCount).toBe(8);
  });
});

describe('T7: benign universe → 0 P0 escalation (frozen reg-r1, 1100 rows)', () => {
  it('no benign package ever fires an escalation', () => {
    if (!fs.existsSync(benignFile)) throw new Error(`missing benign fixture: ${benignFile}`);
    const data = JSON.parse(fs.readFileSync(benignFile, 'utf8'));
    const rows = data.rows;
    expect(rows.length).toBe(1100);

    let p0Detected = 0;
    let cleared = 0;
    let blockedKept = 0;
    let unknownKept = 0;
    for (const row of rows) {
      if (row.p0 && row.p0.detected) p0Detected++;

      // Producer emits the nominal non-detection signal (SKIPPED) for benign rows.
      const cloudV = row.cloud && row.cloud.status === 'OK' ? (row.cloud.verdictRaw || 'UNKNOWN') : 'UNKNOWN';
      const r = applyP0GatedSignal(verdictState(cloudV, row.cloud?.impactScore || 0), { mode: 'SKIPPED' });
      expect(r.escalated).toBe(false);
      if (cloudV === 'PASS') cleared++;
      if (cloudV === 'BLOCK') blockedKept++;
      if (cloudV === 'UNKNOWN') unknownKept++;
    }

    // 0/1100 P0 detections in the real benign benchmark → 0 escalations possible.
    expect(p0Detected).toBe(0);
    expect(cleared).toBeGreaterThan(0);   // ≥800 CLEAN rows exercised the clean path
    expect(blockedKept).toBe(12);         // Cloud's own benign BLOCK stays BLOCK (never downgraded)
    expect(unknownKept).toBeGreaterThan(0);// Cloud UNKNOWN rows stay UNKNOWN (ΔNA = 0)
  });
});

describe('Integration: finalizeVerdict wires the gated signal at the CLEAN OUTPUT point', () => {
  it('with a REAL CANDIDATE_BLOCK signal, a clean scan → REVIEW with results.p0Signal', () => {
    const results = workerScanner.finalizeVerdict(
      { alerts: [], rawAlerts: [], filename: 'index.js', mode: 'REPO' },
      [],
      'balanced',
      {
        repoId: 'pr-integration-test',
        fingerprint: 'pr-integration-test-fp',
        user: 'integration-test',
        degraded: false,
        p0Signal: caseASignal(A1_EVIDENCE)
      }
    );
    expect(results.verdict).toBe('REVIEW');
    expect(results.impactScore).toBeGreaterThanOrEqual(8);
    expect(results.decisionConfidence).toBeGreaterThanOrEqual(0.9);
    expect(results.rationale).toContain('[P0_GATED');
    expect(results.p0Signal).not.toBeUndefined();
    expect(results.p0Signal!.capability).toBe('HIGH_CONFIDENCE_EXFIL_HOOK_TARGET');
    expect(results.p0Signal!.target).toBe('webhook.site');
  });

  it('without a signal, the same clean scan stays CLEAN/PASS (zero core delta)', () => {
    const results = workerScanner.finalizeVerdict(
      { alerts: [], rawAlerts: [], filename: 'index.js', mode: 'REPO' },
      [],
      'balanced',
      {
        repoId: 'pr-integration-test',
        fingerprint: 'pr-integration-test-fp',
        user: 'integration-test',
        degraded: false
      }
    );
    expect(results.verdict).toBe('PASS');
    expect(results.p0Signal).toBeUndefined();
  });

  it('p0 escalation never overrides a non-CLEAN verdict (REVIEW stays REVIEW)', () => {
    // B5_ALPHA floor (js-obfuscator-array-rotation) deterministically floors the
    // clean path to REVIEW BEFORE the P0 gate → the gate must not move REVIEW.
    const results = workerScanner.finalizeVerdict(
      {
        alerts: [{ type: 'js-obfuscator-array-rotation', severity: 7, riskLevel: 7, message: 'obf' }],
        rawAlerts: [{ type: 'js-obfuscator-array-rotation', severity: 7, riskLevel: 7, message: 'obf' }],
        filename: 'index.js',
        mode: 'REPO'
      },
      [],
      'balanced',
      {
        repoId: 'pr-integration-test',
        fingerprint: 'pr-integration-test-fp',
        user: 'integration-test',
        degraded: false,
        p0Signal: caseASignal(A1_EVIDENCE)
      }
    );
    expect(results.verdict).toBe('REVIEW');
    expect(results.p0Signal).toBeUndefined();
  });
});