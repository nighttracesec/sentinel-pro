/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports */
/**
 * tc02_arbitration_parity.test.ts
 *
 * TC-02 GATE: "webhook pipeline verdict === on-demand pipeline verdict".
 *
 * The worker RiskOrchestrator is now the SAME canonical engine as the Cloud
 * product (byte-identical copy of src/core/engine/risk_orchestrator.js +
 * scoring_engine.js + policy_engine.js + the canonical SCORING config).
 *
 * This test is the anti-drift guard: it feeds BOTH copies of the engine the
 * exact same fixed signal fixture and asserts that their arbitration output is
 * semantically identical (verdict, score, impactScore, decisionConfidence,
 * riskBand). If anyone edits one copy without the other, this test breaks.
 *
 * Fixture classes (fixed, per TC-02 gate):
 *   8 verified Case A records (src/__tests__/engine/__fixtures__/CASE-A-AUTOPSY.jsonl)
 *   BLOCK-class   – multi-CRITICAL exfil/secret corpus
 *   WATCH-class   – mid-band HIGH signal corpus
 *   NOTICE-class  – LOW/MEDIUM building-block corpus
 *   PASS/UNKNOWN  – clean (no signals)
 *   TIMEOUT       – degraded analysis (analysisIncomplete) → UNKNOWN
 *
 * Scope: the unified arbitration layer (RiskOrchestrator.arbitrate). The worker's
 * EvidenceDecision and the product's kill-chain/authors layers are downstream
 * deciders intentionally NOT part of the unified engine; they are covered by
 * their own suites (p0_gated_integration, pr_scanner_service).
 */
import { describe, it, expect } from 'vitest';
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';

const require = createRequire(import.meta.url);
const workerRO = require(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'risk_orchestrator.js'));
const productRO = require(path.join(process.cwd(), 'src', 'core', 'engine', 'risk_orchestrator.js'));
const autopsyFile = path.join(process.cwd(), 'src', '__tests__', 'engine', '__fixtures__', 'CASE-A-AUTOPSY.jsonl');

const FIXED_CTX = {
  isAuthorized: true,
  fingerprint: 'tc02-parity-fixture',
  user: 'sentinel-cloud',
  repoId: 'parity/repo',
  mode: 'REPO'
};

function mkSignal(file: string, severity: string, type: string, line: number, extra: any = {}) {
  return {
    severity,
    riskLevel: { CRITICAL: 10, HIGH: 8, MEDIUM: 5, LOW: 2, INFO: 1 }[severity] ?? 5,
    type,
    _file: file,
    _fullPath: file,
    line,
    category: 'GENERAL',
    origin: 'pr',
    analysis_type: 'semantic',
    description: `fixture signal ${type}`,
    snippet: `const x = '${type}';`,
    ...extra
  };
}

const CASE_A_SIGNALS = (() => {
  const records = fs.readFileSync(autopsyFile, 'utf8')
    .split(/\r?\n/)
    .filter(l => l.trim() !== '')
    .map(l => JSON.parse(l));
  return records.map((r: any) => [
    mkSignal(r.sourceEvidence?.file || 'index.js', 'CRITICAL', 'SECRET_EXFILTRATION', 5, {
      category: 'EXECUTION',
      description: r.reason || 'webhook.site beacon'
    }),
    mkSignal(r.sinkEvidence?.file || 'index.js', 'CRITICAL', 'NETWORK_EXFIL_SINK', 20, {
      category: 'EXECUTION',
      description: `${r.sinkEvidence?.api || 'https.request'} -> ${r.targetEvidence?.host || 'webhook.site'}`
    })
  ]);
})();

const FIXTURES: Record<string, { signals: any[]; oracleCtx?: any }> = {
  'BLOCK-class (multi-CRITICAL exfil/secret)': {
    signals: [
      mkSignal('package.json', 'CRITICAL', 'MALICIOUS_LIFECYCLE_SCRIPT', 3),
      mkSignal('index.js', 'CRITICAL', 'SECRET_EXFILTRATION', 5, { category: 'EXECUTION' }),
      mkSignal('auth.js', 'CRITICAL', 'SECRET_KEY_LEAK', 9, { category: 'SECRET' }),
      mkSignal('db.js', 'CRITICAL', 'ENV_EXFIL_NETWORK', 12, { category: 'EXECUTION' }),
      mkSignal('main.js', 'CRITICAL', 'CREDENTIAL_STEAL', 2, { category: 'EXECUTION' })
    ]
  },
  'WATCH-class (mid-band HIGH corpus)': {
    signals: [
      mkSignal('index.js', 'HIGH', 'SUSPICIOUS_BEHAVIOR', 10),
      mkSignal('lib/util.js', 'HIGH', 'TRAFFIC_ANOMALY', 4)
    ]
  },
  'NOTICE-class (building-block corpus)': {
    signals: [
      mkSignal('config.js', 'MEDIUM', 'RISKY_PATTERN', 4),
      mkSignal('util.js', 'LOW', 'BUILDING_BLOCK', 8)
    ]
  },
  'PASS-class (clean scan)': {
    signals: []
  },
  'UNKNOWN-class (degraded)': {
    signals: [],
    oracleCtx: { degraded: true }
  },
  'TIMEOUT (analysisIncomplete)': {
    signals: [],
    oracleCtx: { analysisIncomplete: true }
  }
};

describe('TC-02: webhook arbitration === on-demand arbitration (canonical engine parity)', () => {
  it('the worker RiskOrchestrator and product RiskOrchestrator are byte-identical sources', () => {
    const workerSrc = fs.readFileSync(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'risk_orchestrator.js'), 'utf8');
    const productSrc = fs.readFileSync(path.join(process.cwd(), 'src', 'core', 'engine', 'risk_orchestrator.js'), 'utf8');
    expect(workerSrc).toBe(productSrc);
  });

  it.each(CASE_A_SIGNALS.map((signals, i) => [`Case A record ${i + 1}`, signals]))(
    '%s → identical verdict semantics in worker and product engines',
    (_name: string, signals: any[]) => {
      const workerDecision = workerRO.arbitrate(signals, 'balanced', { ...FIXED_CTX });
      const productDecision = productRO.arbitrate(signals, 'balanced', { ...FIXED_CTX });

      expect(workerDecision.verdict).toBe(productDecision.verdict);
      expect(workerDecision.decision).toBe(productDecision.decision);
      expect(workerDecision.score).toBe(productDecision.score);
      expect(workerDecision.impactScore).toBe(productDecision.impactScore);
      expect(workerDecision.decisionConfidence).toBe(productDecision.decisionConfidence);
      expect(workerDecision.riskBand.name).toBe(productDecision.riskBand.name);
      expect(workerDecision.rationale.reason).toBe(productDecision.rationale.reason);
      // All 8 verified-malicious beacons must at least surface a REVIEW-class verdict.
      expect(['REVIEW', 'BLOCK', 'WATCH', 'NOTICE']).toContain(workerDecision.verdict);
    }
  );

  it('each fixed verdict-class fixture produces identical arbitration output on both engines', () => {
    for (const [name, fixture] of Object.entries(FIXTURES)) {
      const oracleCtx = { ...FIXED_CTX, ...(fixture.oracleCtx || {}) };
      const workerDecision = workerRO.arbitrate(fixture.signals, 'balanced', oracleCtx);
      const productDecision = productRO.arbitrate(fixture.signals, 'balanced', oracleCtx);

      expect(workerDecision.verdict, `${name}: verdict`).toBe(productDecision.verdict);
      expect(workerDecision.score, `${name}: score`).toBe(productDecision.score);
      expect(workerDecision.impactScore, `${name}: impactScore`).toBe(productDecision.impactScore);
      expect(workerDecision.decisionConfidence, `${name}: confidence`).toBe(productDecision.decisionConfidence);
      expect(workerDecision.riskBand.name, `${name}: riskBand`).toBe(productDecision.riskBand.name);
      expect(workerDecision.reasoningTrace, `${name}: reasoningTrace`).toEqual(productDecision.reasoningTrace);
      expect(workerDecision.metrics, `${name}: metrics`).toEqual(productDecision.metrics);
    }
  });

  it('UNKNOWN/TIMEOUT never converts to a clean verdict (fail-closed invariant)', () => {
    const t = FIXTURES['TIMEOUT (analysisIncomplete)'];
    const unknownCtx = { ...FIXED_CTX, ...(FIXTURES['UNKNOWN-class (degraded)'].oracleCtx || {}) };
    const a = workerRO.arbitrate(t.signals, 'balanced', { ...FIXED_CTX, ...(t.oracleCtx || {}) });
    const b = workerRO.arbitrate(FIXTURES['UNKNOWN-class (degraded)'].signals, 'balanced', unknownCtx);
    expect(a.verdict).toBe('UNKNOWN');
    expect(b.verdict).toBe('UNKNOWN');
  });

  it('verdict classes rank monotonically by engine score (BLOCK > WATCH > NOTICE)', () => {
    const blockScore = workerRO.arbitrate(FIXTURES['BLOCK-class (multi-CRITICAL exfil/secret)'].signals, 'balanced', FIXED_CTX).score;
    const watchScore = workerRO.arbitrate(FIXTURES['WATCH-class (mid-band HIGH corpus)'].signals, 'balanced', FIXED_CTX).score;
    const noticeScore = workerRO.arbitrate(FIXTURES['NOTICE-class (building-block corpus)'].signals, 'balanced', FIXED_CTX).score;
    expect(blockScore).toBeGreaterThan(watchScore);
    expect(watchScore).toBeGreaterThan(noticeScore);
  });

  it('clean scan (no signals, no degradation) yields PASS with the same confidence on both engines', () => {
    const cleanCtx = { ...FIXED_CTX };
    const workerDecision = workerRO.arbitrate([], 'balanced', cleanCtx);
    const productDecision = productRO.arbitrate([], 'balanced', cleanCtx);
    expect(workerDecision.verdict).toBe('PASS');
    expect(productDecision.verdict).toBe('PASS');
    expect(workerDecision.decisionConfidence).toBe(productDecision.decisionConfidence);
  });
});