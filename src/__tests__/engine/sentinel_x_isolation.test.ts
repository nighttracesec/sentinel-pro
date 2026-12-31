'use strict';

// Isolation spec: prove that a failure INSIDE the M1 engine can never reach the
// M0 decision path. The driver is a plain .js module loaded by Node's require
// (the adapter lazy-requires it per run), so we fault-inject at the identical
// boundary: Node's require.cache entry for `sentinel_x/driver.js`. Every other
// production file executes unchanged.

import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { M1ShadowAdapter, type M1ShadowRun } from '../../core/engine/m1_shadow_adapter';
import { ExecutiveReportBuilder } from '../../core/engine/report_builder';
import type { EnrichableFinding } from '../../core/engine/m1_shadow_adapter';

const req = createRequire(import.meta.url);
const DRIVER_ABS = fileURLToPath(new URL('../../core/engine/sentinel_x/driver.js', import.meta.url));

let priorExports: unknown = null;

function driverEntry(): NodeJS.Module {
    const resolved = req.resolve(DRIVER_ABS);
    let entry = req.cache[resolved];
    if (!entry) {
        // Prime Node's cache with the real module so we mutate a real entry.
        req(DRIVER_ABS);
        entry = req.cache[resolved];
    }
    return entry as NodeJS.Module;
}

function setDriverFailing(): void {
    const entry = driverEntry();
    priorExports = entry.exports;
    entry.exports = { analyze: () => { throw new Error('injected-failure'); } };
}

function restoreRealDriver(): void {
    if (priorExports !== null) {
        const entry = driverEntry();
        entry.exports = priorExports;
        priorExports = null;
    }
}

const POS_FILES = [
    { path: 'a.js', content: 'const b = await (await fetch(u)).arrayBuffer(); require("fs").writeFileSync("./m.js", b);' },
    { path: 'main.js', content: 'require("./m.js");' },
    { path: 'm.js', content: '' },
];

function toPRFiles(files: { path: string; content: string }[]) {
    return files.map((f) => ({ filename: f.path, status: 'added', patch: f.content }));
}

const MAKINGS: EnrichableFinding[] = [
    { type: 'DYNAMIC_REQUIRE', _file: 'main.js', origin: 'core', analysis_type: 'static', riskLevel: 85, metadata: {} },
    { type: 'UNSAFE_EVAL', _file: 'main.js', origin: 'core', analysis_type: 'static', riskLevel: 90, metadata: {} },
];

beforeAll(() => {
    // Prime the real driver into Node's require cache so comparisons are clean.
    req(DRIVER_ABS);
});

afterEach(() => {
    restoreRealDriver();
    delete process.env.SENTINEL_X_SHADOW;
});

describe('M1 isolation (engine exception must never corrupt M0)', () => {
    it('a throwing H6a engine call degrades to SKIPPED with the error surfaced as reason', () => {
        setDriverFailing();
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'acme/app#iso-a');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toMatch(/^ENGINE_ERROR:/);
        expect(run.skippedReason).toContain('injected-failure');
        expect(run.verdict).toBeUndefined();
        // The identity anchor is still produced (never lost on failure).
        expect(run.filesSha256).toMatch(/^[a-f0-9]{64}$/);
    });

    it('enrich is a strict no-op for a SKIPPED/engine-failure run', () => {
        setDriverFailing();
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'acme/app#iso-b');
        const before = MAKINGS.map((f) => ({ ...f }));
        const out = M1ShadowAdapter.enrich(before, run);
        expect(out.attached).toBe(0);
        expect(out.findings).toEqual(before);
    });

    it('M0 report is byte-identical whether M1 crashed or never ran', () => {
        setDriverFailing();
        const run: M1ShadowRun = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'acme/app#iso-c');
        const provenance = MAKINGS.map((f) => ({
            type: f.type,
            _file: f._file || 'x',
            line_number: 1,
            severity: 'HIGH',
            description: 'd',
            snippet: 's',
            riskLevel: f.riskLevel || 0,
            origin: f.origin || 'core',
            analysis_type: f.analysis_type || 'static',
            metadata: f.metadata,
        }));
        const enriched = M1ShadowAdapter.enrich(provenance, run).findings;

        const build = (p: unknown) =>
            ExecutiveReportBuilder.build('acme/app', 1, {
                impactScore: 63,
                reasoningTrace: '{}',
                provenance: p as never,
                decision_hash: 'trace-iso',
                riskBand: { name: 'MODERATE', label: 'Moderate', message: 'm', priority: 'P2', action: 'MANUAL_REVIEW_REQUIRED' },
                decision: 'REVIEW',
                filesAnalyzed: 2,
                contentHash: 'c',
            });

        const a = build(provenance);
        const b = build(enriched);
        expect(JSON.stringify(b.level1)).toBe(JSON.stringify(a.level1));
        expect(JSON.stringify(b.level3.samples)).toBe(JSON.stringify(a.level3.samples));
        expect(b.scan_degraded).toBe(false);
        expect(b.level1.status).toBe('REVIEW');
    });

    it('the engine recovers to REAL once the failure condition is removed', () => {
        // Passthrough proof: with the injection removed the very same adapter
        // call reaches the real H6a engine and entails normally.
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'acme/app#iso-d');
        expect(run.mode).toBe('REAL');
        expect(run.verdict?.verdict).toBe('ENTAILED');
    });
});