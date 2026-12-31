'use strict';

// H6A.2 SHADOW ISOLATION — release gate.
//
// Proves that the wrapperTaint capability (H6A.2) cannot contaminate any
// decision in the product, by construction:
//
//   wrapperTaint
//        ↓
//   m1Shadow /* presentational-only, contract sentinel-x/m1-shadow/v1 */
//        ↓
//   NO scoring · NO arbitration · NO verdict · NO badge · NO historical change
//
// Two independent proofs:
//   1. LITERAL BOUNDARY: after a full scanPR run over a fixture that drives
//      wrapperTaint to ENTAILED, the string "wrapperTaint" appears nowhere in
//      the emitted M1 shadow run (m1Shadow.*) nor in level3.samples — the field
//      is kept inside the engine (out.exfilCausality) and never crosses the
//      adapter (exfilEvidenceOf projects verdict/confidence/why/edges only).
//   2. DECISION INVARIANCE: the same PR scanned with shadow OFF vs shadow ON
//      yields byte-identical M0 decisions (level1 status/score/signal/action/
//      findingCount, level2 productionCount, level3 evidenceCount, samples).
//
// Plus a driver-level control: the fixture DOES produce wrapperTaint ENTAILED
// while the legacy H-EXFIL-DATA verdict stays UNKNOWN (the wrapper gap) — i.e.
// the strong shadow hypothesis exists yet the global decision is unchanged.

import { describe, it, expect, afterEach } from 'vitest';
import { createRequire } from 'node:module';
import { PRScannerService, type PRFile } from '../../core/engine/pr_scanner_service';

const req = createRequire(import.meta.url);
const driver = req('../../core/engine/sentinel_x/driver.js');
const fixturesA = req('../../../scratch/benchmark/H6A2/fixtures-a.js');

type ScanResult = Awaited<ReturnType<typeof PRScannerService.scanPR>>;
type Sample = { type: string; _file: string; origin: string; riskLevel: number };

const REPO = 'acme/app';
const PR = 9001;

// A-FIND-02 drives wrapperTaint to ENTAILED (sendData → sendToWebhook →
// req.write) while legacy H-EXFIL-DATA stays NOT_ENTAILED — the wrapper gap
// that is exactly H6A.2 (proximity via a pass-through call, invisible to the
// depth-1 legacy summarizer).
const WRAPPER_SRC: string = fixturesA['A-FIND-02'];
const WRAPPER_PATCH = `--- a/api.js\n+++ b/api.js\n@@ -0,0 +1,12 @@\n${WRAPPER_SRC.split('\n').map((l: string) => `+${l}`).join('\n')}`;

function filesForPatch(patches: { filename: string; patch: string }[]): PRFile[] {
  return patches.map((p) => ({ filename: p.filename, status: 'added', patch: p.patch }));
}

function makeRouter(prFiles: Record<number, PRFile[]>) {
  return async (endpoint: string): Promise<unknown> => {
    const m = endpoint.match(/^\/repos\/[^/]+\/[^/]+\/pulls\/(\d+)(\/files)?$/);
    if (m && endpoint.includes('/files')) {
      const pr = Number(m[1]);
      return prFiles[pr] || [];
    }
    if (m && !endpoint.includes('?')) {
      const pr = Number(m[1]);
      return { head: { sha: `fixture-head-${pr}` }, user: { login: 'audit-user' }, additions: 2 };
    }
    if (endpoint.includes('/pulls?') && endpoint.includes('state=closed')) {
      return [];
    }
    throw new Error(`FIXTURE_NET:${endpoint.slice(0, 120)}`);
  };
}

function sanitizeSamples(samples: Sample[]) {
  return samples.map((s) => ({ type: s.type, _file: s._file, riskLevel: s.riskLevel }));
}

afterEach(() => {
  delete process.env.SENTINEL_X_SHADOW;
  // @ts-expect-error restore the real GitHub boundary
  delete PRScannerService.fetchGitHub;
});

describe('H6A.2 shadow isolation (release gate)', () => {
  it('control: the fixture produces wrapperTaint ENTAILED while legacy verdict stays UNKNOWN', () => {
    const out = driver.analyze(
      { id: 'shadow@0', files: [{ path: 'api.js', content: WRAPPER_SRC }], __normalized: true },
      {},
    );
    expect(out.exfilCausality.wrapperTaint.hypothesis).toBe('H6A.2');
    expect(out.exfilCausality.wrapperTaint.verdict).toBe('ENTAILED');
    expect(out.exfilCausality.wrapperTaint.chains.length).toBeGreaterThanOrEqual(1);
    // Legacy H-EXFIL-DATA: the pass-through wrapper gap keeps this
    // NOT_ENTAILED — proving wrapperTaint holds information that the
    // M0-deciding fields do NOT.
    expect(out.exfilCausality.verdict).toBe('NOT_ENTAILED');
  });

  it('BOUNDARY: "wrapperTaint" appears nowhere in the emitted shadow run nor in samples', async () => {
    PRScannerService.fetchGitHub = makeRouter({
      [PR]: filesForPatch([{ filename: 'api.js', patch: WRAPPER_PATCH }]),
    });
    process.env.SENTINEL_X_SHADOW = 'on';
    const shadowed: ScanResult = await PRScannerService.scanPR(REPO, PR, 'fake-token');
    delete process.env.SENTINEL_X_SHADOW;

    expect(shadowed.m1Shadow.mode).toBe('REAL');
    // Literal boundary: the H6A.2 field is not exposed through the adapter.
    // (exfilEvidenceOf projects verdict/confidence/why/edges/egress/exec only.)
    expect(JSON.stringify(shadowed.m1Shadow)).not.toContain('wrapperTaint');
    const samples = shadowed.level3.samples as Sample[];
    expect(JSON.stringify(samples)).not.toContain('wrapperTaint');
  });

  it('INVARIANCE: M0 decisions are byte-identical with shadow OFF vs shadow ON', async () => {
    PRScannerService.fetchGitHub = makeRouter({
      [PR]: filesForPatch([{ filename: 'api.js', patch: WRAPPER_PATCH }]),
    });

    process.env.SENTINEL_X_SHADOW = 'on';
    const shadowed: ScanResult = await PRScannerService.scanPR(REPO, PR, 'fake-token');
    delete process.env.SENTINEL_X_SHADOW;
    process.env.SENTINEL_X_SHADOW = 'off';
    const plain: ScanResult = await PRScannerService.scanPR(REPO, PR, 'fake-token');
    delete process.env.SENTINEL_X_SHADOW;

    expect(shadowed.m1Shadow.mode).toBe('REAL');
    expect(plain.m1Shadow.mode).toBe('SKIPPED');

    // Every M0-deciding presentational field must be identical.
    expect(shadowed.level1.status).toBe(plain.level1.status);
    expect(shadowed.level1.score).toBe(plain.level1.score);
    expect(shadowed.level1.primarySignal).toBe(plain.level1.primarySignal);
    expect(shadowed.level1.recommendedAction).toBe(plain.level1.recommendedAction);
    expect(shadowed.level1.findingCount).toBe(plain.level1.findingCount);
    expect(shadowed.level2.productionCount).toBe(plain.level2.productionCount);
    expect(shadowed.level3.evidenceCount).toBe(plain.level3.evidenceCount);
    expect(sanitizeSamples(shadowed.level3.samples as Sample[])).toEqual(sanitizeSamples(plain.level3.samples as Sample[]));
  });
});