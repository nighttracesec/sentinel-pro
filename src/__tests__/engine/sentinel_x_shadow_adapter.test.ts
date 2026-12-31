'use strict';

import { describe, it, expect, afterEach } from 'vitest';
import { createRequire } from 'module';
import { M1ShadowAdapter, patchToContent, type M1ShadowRun, type EnrichableFinding } from '../../core/engine/m1_shadow_adapter';
import { ExecutiveReportBuilder } from '../../core/engine/report_builder';

type CausalProbe = EnrichableFinding & {
    causalHypothesis?: { hypothesis?: string; verdict?: 'ENTAILED' | 'NOT_ENTAILED' | 'UNKNOWN'; reason?: string };
    causalChain?: string[];
};

const POS_FILES = [
    { path: 'a.js', content: 'const b = await (await fetch(u)).arrayBuffer(); require("fs").writeFileSync("./m.js", b);' },
    { path: 'main.js', content: 'require("./m.js");' },
    { path: 'm.js', content: '' },
];

const NEG_FILES = [
    { path: 'a.js', content: 'fs.writeFileSync("conf.json", data); child_process.spawn("rsync", ["-av", "src", "dst"]);' },
];

function toPRFiles(files: { path: string; content: string }[]) {
    return files.map((f) => ({ filename: f.path, status: 'added', patch: f.content }));
}

function MakeFindings(): EnrichableFinding[] {
    return [
        { type: 'DYNAMIC_REQUIRE', _file: 'main.js', origin: 'core', analysis_type: 'static', riskLevel: 85, metadata: {} },
        { type: 'OS_COMMAND_EXECUTION', _file: 'a.js', origin: 'core', analysis_type: 'static', riskLevel: 60, metadata: {} },
        { type: 'NOT_CAUSAL_TYPE', _file: 'a.js', origin: 'core', analysis_type: 'static', riskLevel: 40, metadata: {} },
        { type: 'DYNAMIC_REQUIRE', _file: 'other.js', origin: 'core', analysis_type: 'static', riskLevel: 50, metadata: {} },
    ];
}

afterEach(() => {
    delete process.env.SENTINEL_X_SHADOW;
});

describe('M1ShadowAdapter.run', () => {
    it('H6a entails on the download→write→require fixture (REAL)', () => {
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'owner/repo#1');
        expect(run.mode).toBe('REAL');
        expect(run.contractVersion).toBe('sentinel-x/m1-shadow/v1');
        expect(run.verdict!.verdict).toBe('ENTAILED');
        expect(run.verdict!.evidenceStrength).toBe('strong');
        expect(run.verdict!.confidence).toBeGreaterThanOrEqual(0.9);
        expect(run.verdict!.proofChain.length).toBeGreaterThanOrEqual(3);
        expect(run.verdict!.proofChain.some((s) => s.includes('IDENTITY'))).toBe(true);
        expect(run.verdict!.analysisState.analysisComplete).toBe(true);
        expect(run.artifactSha256).toMatch(/^[a-f0-9]{64}$/);
        const srcFiles = new Set(run.sourceFiles);
        expect(srcFiles.has('a.js')).toBe(true);
        expect(srcFiles.has('main.js')).toBe(true);
        expect(srcFiles.has('m.js')).toBe(false);
        expect(run.driver!.latencyMs).toBeLessThan(5000);
    });

    it('H6a does not entail on a benign fixture (NOT_ENTAILED, empty chain)', () => {
        const run = M1ShadowAdapter.run(toPRFiles(NEG_FILES), 'owner/repo#2');
        expect(run.mode).toBe('REAL');
        expect(run.verdict!.verdict).toBe('NOT_ENTAILED');
        expect(run.verdict!.proofChain).toEqual([]);
        expect(run.verdict!.analysisState.analysisComplete).toBe(true);
    });

    it('unified diff patches are stripped to the added content M0 analyzed', () => {
        const run = M1ShadowAdapter.run(
            [
                { filename: 'a.js', status: 'modified', patch: '--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-old\n+const b = await (await fetch(u)).arrayBuffer(); require("fs").writeFileSync("./m.js", b);' },
                { filename: 'main.js', status: 'modified', patch: '--- a/main.js\n+++ b/main.js\n@@ -1 +1 @@\n-old\n+require("./m.js");' },
            ],
            'owner/repo#3',
        );
        expect(run.mode).toBe('REAL');
        expect(run.verdict!.verdict).toBe('ENTAILED');
        expect(run.input.sourceFiles).toBe(2);
    });

    it('non-source artifacts are excluded (SKIPPED NO_SOURCE_FILES)', () => {
        const run = M1ShadowAdapter.run([{ filename: 'README.md', status: 'added', patch: '# hello' }], 'owner/repo#4');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toBe('NO_SOURCE_FILES');
    });

    it('removed files are never fed to M1', () => {
        const run = M1ShadowAdapter.run([{ filename: 'main.js', status: 'removed', patch: 'require("./m.js");' }], 'owner/repo#5');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toBe('NO_SOURCE_FILES');
    });

    it('empty file lists degrade to SKIPPED (never throw into M0)', () => {
        const run = M1ShadowAdapter.run([], 'owner/repo#6');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toBe('NO_FILES');
    });

    it('can be disabled via SENTINEL_X_SHADOW=off without touching M0', () => {
        process.env.SENTINEL_X_SHADOW = 'off';
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'owner/repo#7');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toBe('DISABLED_BY_ENV');
    });

    it('engine failures are trapped and reported as SKIPPED', () => {
        const run = M1ShadowAdapter.run([{ filename: 'weird.js', status: 'added' }], 'owner/repo#8');
        expect(run.mode).toBe('SKIPPED');
        expect(run.skippedReason).toMatch(/^NO_SOURCE_FILES|ENGINE_ERROR/);
    });

    it('filesSha256 is the M0 contentHash anchor over the same PR file list', () => {
        const req = createRequire(import.meta.url);
        const crypto = req('crypto');
        const files = [
            { filename: 'a.js', status: 'added', patch: '+const b = await fetch(u);' },
            { filename: 'README.md', status: 'added', patch: '+hi' },
        ];
        const run = M1ShadowAdapter.run(files, 'owner/repo#sha-parity');
        const m0ContentHash = crypto.createHash('sha256')
            .update(files.map((f) => f.patch || '').join('\n'), 'utf8')
            .digest('hex');
        expect(run.filesSha256).toBe(m0ContentHash);
        expect(run.input.fileCount).toBe(2);
        // The subset M1 actually digested is bounded by the M0 artifact.
        expect(run.input.filesSelected).toBe(1);
        expect(run.sourceFiles).toEqual(['a.js']);
    });

    it('artifactSha256 is content-addressed over the analyzed subset', () => {
        const [a, b] = [toPRFiles(POS_FILES), toPRFiles(POS_FILES)];
        const runA = M1ShadowAdapter.run(a, 'owner/repo#same');
        const runB = M1ShadowAdapter.run(b, 'owner/repo#same');
        expect(runA.artifactSha256).toBe(runB.artifactSha256);
        const runC = M1ShadowAdapter.run(toPRFiles(POS_FILES).slice(0, 1), 'owner/repo#same');
        expect(runC.artifactSha256).not.toBe(runA.artifactSha256);
    });
});

describe('M1ShadowAdapter.enrich (presentation-only)', () => {
    it('attaches causal hypothesis/chain to matching findings only', () => {
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'owner/repo#1');
        const enriched = M1ShadowAdapter.enrich(MakeFindings(), run);
        const findings = enriched.findings as CausalProbe[];
        const byKey = Object.fromEntries(findings.map((f) => [f.type + '@' + f._file, f]));
        const mainJ = byKey['DYNAMIC_REQUIRE@main.js']!;
        const onA = byKey['OS_COMMAND_EXECUTION@a.js']!;

        expect(enriched.attached).toBe(2);
        expect(mainJ.causalHypothesis!.verdict).toBe('ENTAILED');
        expect(mainJ.causalChain!.length).toBeGreaterThanOrEqual(3);
        expect(mainJ.origin).toBe('causal');
        expect((mainJ.metadata as { m1Shadow: { verdict: string } }).m1Shadow.verdict).toBe('ENTAILED');
        expect((onA.metadata as { m1Shadow: { confidence: number } }).m1Shadow.confidence).toBeGreaterThanOrEqual(0.9);

        expect(onA.causalHypothesis!.verdict).toBe('ENTAILED');
        const otherJ = byKey['DYNAMIC_REQUIRE@other.js']!;
        expect(otherJ.causalHypothesis).toBeUndefined();
        expect(otherJ.origin).toBe('core');
        const notCausal = findings.find((f) => f.type === 'NOT_CAUSAL_TYPE')!;
        expect(notCausal.causalHypothesis).toBeUndefined();
    });

    it('does not claim a chain when the hypothesis is NOT_ENTAILED', () => {
        const run = M1ShadowAdapter.run(toPRFiles(NEG_FILES), 'owner/repo#2');
        const enriched = M1ShadowAdapter.enrich(MakeFindings(), run);
        const findings = enriched.findings as CausalProbe[];
        const onA = findings.find((f) => f._file === 'a.js' && f.type === 'OS_COMMAND_EXECUTION')!;
        expect(onA.causalHypothesis!.verdict).toBe('NOT_ENTAILED');
        expect(onA.causalChain).toBeUndefined();
    });

    it('relays the reason when the verdict is UNKNOWN (INCONCLUSIVE contract path)', () => {
        const run: M1ShadowRun = {
            contractVersion: 'sentinel-x/m1-shadow/v1',
            mode: 'REAL',
            id: 'owner/repo#9',
            filesSha256: 'x'.repeat(64),
            artifactSha256: 'x'.repeat(64),
            sourceFiles: ['main.js'],
            input: { fileCount: 1, filesSelected: 1, sourceFiles: 1, bytes: 10 },
            verdict: {
                hypothesis: 'H6a',
                verdict: 'UNKNOWN',
                mechanism: null,
                evidenceStrength: null,
                confidence: 0,
                reason: 'ANALYSIS_INCONCLUSIVE',
                proofChain: [],
                whyM1Won: [],
                assistedProofCount: 0,
                analysisState: { analysisComplete: false, analysisTruncated: true, budgetExceeded: true, unsupportedConstructs: [] },
            },
        };
        const enriched = M1ShadowAdapter.enrich(MakeFindings(), run);
        const findings = enriched.findings as CausalProbe[];
        const main = findings.find((f) => f._file === 'main.js')!;
        expect(main.causalHypothesis!.verdict).toBe('UNKNOWN');
        expect(main.causalHypothesis!.reason).toBe('ANALYSIS_INCONCLUSIVE');
        expect(main.causalChain).toBeUndefined();
    });

    it('caps enrichment at MAX_FINDINGS_ENRICHED (8)', () => {
        const run: M1ShadowRun = {
            contractVersion: 'sentinel-x/m1-shadow/v1',
            mode: 'REAL',
            id: 'o/r#10',
            filesSha256: 'y'.repeat(64),
            artifactSha256: 'y'.repeat(64),
            sourceFiles: ['main.js'],
            input: { fileCount: 1, filesSelected: 1, sourceFiles: 1, bytes: 1 },
            verdict: {
                hypothesis: 'H6a',
                verdict: 'ENTAILED',
                mechanism: 'cross_file',
                evidenceStrength: 'strong',
                confidence: 0.93,
                reason: null,
                proofChain: ['WRITE', 'LOAD', 'IDENTITY'],
                whyM1Won: ['NEW_IDENTITY'],
                assistedProofCount: 0,
                analysisState: { analysisComplete: true, analysisTruncated: false, budgetExceeded: false, unsupportedConstructs: [] },
            },
        };
        const many = Array.from({ length: 20 }, () => ({
            type: 'DYNAMIC_REQUIRE',
            _file: 'main.js',
            origin: 'core',
            analysis_type: 'static',
            riskLevel: 80,
            metadata: {},
        })) as EnrichableFinding[];
        const enriched = M1ShadowAdapter.enrich(many, run);
        expect(enriched.attached).toBe(8);
        expect((enriched.findings as CausalProbe[]).filter((f) => f.causalHypothesis).length).toBe(8);
    });

    it('is a strict no-op on SKIPPED runs', () => {
        const run: M1ShadowRun = {
            contractVersion: 'x',
            mode: 'SKIPPED',
            id: 'o/r#11',
            filesSha256: '',
            artifactSha256: '',
            sourceFiles: [],
            input: { fileCount: 0, filesSelected: 0, sourceFiles: 0, bytes: 0 },
            skippedReason: 'NO_FILES',
        };
        const before = MakeFindings();
        const out = M1ShadowAdapter.enrich(before, run);
        expect(out.attached).toBe(0);
        expect(out.findings).toEqual(before);
    });
});

describe('M1 shadow invariant: M0 decision is byte-identical with/without enrichment', () => {
    it('level1 status/score/signal survive enrichment untouched', () => {
        const run = M1ShadowAdapter.run(toPRFiles(POS_FILES), 'owner/repo#1');
        const mkItem = (f: EnrichableFinding) => ({
            type: f.type,
            _file: f._file || '',
            line_number: 1,
            severity: 'HIGH',
            description: 'desc',
            snippet: 'snippet',
            riskLevel: f.riskLevel || 0,
            origin: f.origin || 'core',
            analysis_type: f.analysis_type || 'static',
            metadata: f.metadata,
        });
        const base = MakeFindings().map(mkItem);
        const enriched = M1ShadowAdapter.enrich(base, run).findings;

        const build = (provenance: unknown) =>
            ExecutiveReportBuilder.build('owner/repo', 1, {
                impactScore: 63,
                reasoningTrace: '{}',
                provenance: provenance as never,
                decision_hash: 'trace-t',
                riskBand: { name: 'MODERATE', label: 'Moderate Risk', message: 'Suspect pattern detected', priority: 'P2', action: 'MANUAL_REVIEW_REQUIRED' },
                decision: 'REVIEW',
                filesAnalyzed: 3,
                contentHash: 'c',
            });

        const a = build(base);
        const b = build(enriched);
        expect(b.level1.status).toBe(a.level1.status);
        expect(b.level1.score).toBe(a.level1.score);
        expect(b.level1.primarySignal).toBe(a.level1.primarySignal);
        expect(b.level1.findingCount).toBe(a.level1.findingCount);
        expect(b.level3.samples.length).toBe(a.level3.samples.length);
    });
});

describe('patchToContent (artifact parity with M0)', () => {
    it('strips unified diff prefixes and returns added lines', () => {
        expect(patchToContent('--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new();\n')).toBe('new();');
    });
    it('full-file content is passed through untouched', () => {
        expect(patchToContent('require("./m.js");')).toBe('require("./m.js");');
    });
    it('null/empty patches yield null', () => {
        expect(patchToContent(undefined)).toBeNull();
        expect(patchToContent('   ')).toBeNull();
    });
});