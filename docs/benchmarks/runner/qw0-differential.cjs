'use strict';

/**
 * QW-0 — ScoringEngine Differential Validation
 *
 * Experimento: mismos findings, dos caminos de decisión:
 *   Path A (actual)   → RiskOrchestrator stub (Math.max(sev)*10 ≥ 90 → BLOCK)
 *   Path B (experimental) → Real ScoringEngine (Bayesian + context + chain + benignity)
 *
 * Medición por PR:
 *   - riskScore (A vs B)
 *   - verdict (A vs B)
 *   - impactScore (A vs B)
 *   - severity band exact match vs ground truth
 *   - REVIEW rate (B only — A no tiene REVIEW)
 *   - FPR change (benign PRs que cambian de BLOCK→PASS o PASS→BLOCK)
 *   - Recall change (malicious PRs que cambian de BLOCK→PASS o PASS→BLOCK)
 *
 * También verifica compatibilidad de finding objects con cada mecanismo del ScoringEngine.
 *
 * Usage: node qw0-differential.cjs [--out FILE]
 */

const fs = require('fs');
const path = require('path');

// ── Load real engine dependencies ──────────────────────────────────────────
const CONFIG = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'config.js'));
const RiskConcentrator = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'risk', 'concentration.js'));
const BayesianEngine = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'evidence', 'bayesian_engine.js'));

// ── Real ScoringEngine (inline, no stub) ──────────────────────────────────
class RealScoringEngine {
    constructor() {
        this.config = CONFIG.SCORING;
        this.weights = this.config.CONTEXT_WEIGHTS;
    }

    computeRankScore(f) {
        let intentCfg = { ...(CONFIG.SCORING.INTENT_MATRIX[f.intent] || { baseSeverity: 0.5, weight: 1.0 }) };

        const isHardNegative = this._isHardNegative(f._fullPath || f._file || f.file || '');
        if (isHardNegative) intentCfg.weight *= 0.5;

        const confidence = BayesianEngine.calculatePosterior([f], {
            isHardNegative,
            isNewFile: f.isNewInDiff,
            isRootUtility: this._isRootUtility(f._fullPath || f.file || f.file || '')
        });

        const severity = (f.riskLevel || f.severity || (intentCfg.baseSeverity * 10)) / 10;
        const exploitability = Math.max(0, Math.min(1, f.exploitability || 0.5));
        const contextWeight = this.getContextWeight(f._fullPath || f._file || f.file || '');
        const provenanceWeight = this.provenanceScore(f.provenance || 'HISTORICAL');
        const chainBonus = this.chainBonusScore(f.chainTags || [], f.signals || []);
        const benignityDiscount = this.benignityDiscountScore(f.provenance || 'HISTORICAL', f._fullPath || f._file || f.file || '');

        const base =
            0.20 * severity +
            0.35 * confidence +
            0.15 * exploitability +
            0.10 * provenanceWeight +
            0.15 * chainBonus +
            0.05 * (f.isNewInDiff ? 1.0 : 0.0);

        let adjusted = base * contextWeight * intentCfg.weight * (1 - benignityDiscount);

        const filePath = (f._fullPath || f.file || '').toLowerCase();
        const isLifecycleScript = filePath.includes('postinstall') || filePath.includes('preinstall') || filePath.includes('install.js');
        if (isLifecycleScript) adjusted *= 2.7;

        return Math.max(0, Math.min(1, adjusted)) * 100;
    }

    _isRootUtility(file) {
        const parts = file.replace(/\\/g, '/').split('/');
        const filename = parts[parts.length - 1];
        return ['utils.js', 'helpers.js', 'index.js'].includes(filename) && parts.length < 5;
    }

    provenanceScore(prov) {
        const weights = {
            'SANDBOX_CONFIRMATION': 1.0, 'RUNTIME_TELEMETRY': 0.9, 'DIFF_NEW': 0.8,
            'PRODUCTION_FILE': 0.7, 'BENIGN_NOISE': 0.3, 'HISTORICAL': 0.5
        };
        return weights[prov] || 0.5;
    }

    _isHardNegative(file) {
        const n = file.toLowerCase().replace(/\\/g, '/');
        return ['webpack', 'babel', 'vite', 'compiler', 'minify', 'rollup', 'esbuild', 'parcel', 'eslint', 'prettier', 'postcss', 'autoprefixer', 'terser', 'uglify'].some(p => n.includes(p));
    }

    getContextWeight(fullPath) {
        const parts = fullPath.split(/[\\/]/);
        const filename = parts[parts.length - 1];
        if (this.weights[filename]) return this.weights[filename];
        for (const dir in this.weights) { if (parts.includes(dir)) return this.weights[dir]; }
        return this.weights['default'] || 0.7;
    }

    benignityDiscountScore(provenance, file) {
        const n = file.toLowerCase().replace(/\\/g, '/');
        const isLifecycle = n.includes('postinstall') || n.includes('preinstall') || n.includes('install.js');
        if (isLifecycle) return 0;
        let d = 0;
        if (provenance === 'TEST_FIXTURE') d += 0.60;
        if (provenance === 'DOC_EXAMPLE') d += 0.50;
        if (provenance === 'GENERATED') d += 0.65;
        if (provenance === 'BENIGN_NOISE') d += 0.70;
        if (n.includes('/node_modules/')) d += 0.90;
        if (n.includes('/dist/')) d += 0.85;
        if (n.includes('/build/')) d += 0.80;
        if (n.includes('/vendor/')) d += 0.85;
        if (n.includes('/fixtures/')) d += 0.75;
        if (n.includes('/__tests__/')) d += 0.75;
        if (n.includes('/test/')) d += 0.60;
        if (n.includes('/docs/')) d += 0.55;
        if (n.includes('/examples/')) d += 0.50;
        if (n.includes('/lib/')) d += 0.25;
        if (n.includes('/adapters/')) d += 0.15;
        if (n.includes('/core/')) d += 0.15;
        if (n.includes('/helpers/')) d += 0.15;
        if (n.includes('/utils/')) d += 0.15;
        if (n.includes('/scripts/')) d += 0.20;
        if (n.includes('.d.ts')) d += 0.45;
        return Math.max(0, Math.min(1, d));
    }

    chainBonusScore(tags = [], signals = []) {
        let bonus = 0;
        if (tags.includes('EXECUTION') && tags.includes('EXFILTRATION')) bonus += 0.15;
        if (signals.length > 3) bonus += 0.05;
        return Math.min(0.20, bonus);
    }

    calculateFileRisk(findings, fullPath) {
        if (!findings || findings.length === 0) return 0;
        const unique = new Map();
        findings.forEach(f => {
            const key = `${f.type}:${f.line}`;
            if (!unique.has(key) || f.severity > unique.get(key).severity) unique.set(key, f);
        });
        const ranks = Array.from(unique.values()).map(f => this.computeRankScore({ ...f, file: fullPath, _fullPath: fullPath }));
        return Math.max(...ranks) / 100;
    }

    calculateGlobalScore(fileRisks, mode = 'REPO') {
        const valid = (fileRisks || []).filter(r => !isNaN(r));
        if (valid.length === 0) return 0;
        const stats = RiskConcentrator.analyze(valid);
        const anchorRisk = stats.top1;
        const top3Risk = stats.top3;
        const concentration = stats.concentration;
        const avgRisk = valid.reduce((s, v) => s + v, 0) / valid.length;
        const w = { anchor: 0.40, top3: 0.25, concentration: 0.20, noiseDampening: 0.15 };
        const gamma = 0.25;
        const globalRaw = w.anchor * anchorRisk + w.top3 * top3Risk + w.concentration * concentration + w.noiseDampening * (avgRisk * gamma);
        const lambda = mode === 'PR' ? 2.5 : mode === 'REPO' ? 2.2 : 2.3;
        return Math.max(0, Math.min(1, 1 - Math.exp(-lambda * globalRaw)));
    }
}

// ── Path A: Current orchestrator (Math.max stub) ──────────────────────────
function pathA(findings) {
    const sevValues = findings.map(f => {
        const sev = Number.isFinite(f.severity) ? f.severity : (Number.isFinite(f.riskLevel) ? f.riskLevel : 0);
        return Math.min(10, Math.max(0, sev));
    });
    const baseRisk = findings.length > 0 ? Math.max(...sevValues) * 10 : 0;
    let mult = 1.0;
    findings.forEach(f => {
        const p = (f.file || '').toLowerCase();
        if (p.includes('/test/') || p.includes('/spec/')) mult = Math.min(mult, 0.05);
    });
    const finalRisk = baseRisk * mult;
    const verdict = finalRisk >= 90 ? 'BLOCK' : 'PASS';
    return { riskScore: finalRisk, verdict, impactScore: Math.round(finalRisk) };
}

// ── Path B: Real ScoringEngine ────────────────────────────────────────────
function pathB(findings, mode = 'REPO') {
    const engine = new RealScoringEngine();

    // Group findings by file
    const byFile = new Map();
    findings.forEach(f => {
        const file = f._fullPath || f._file || f.file || 'unknown';
        if (!byFile.has(file)) byFile.set(file, []);
        byFile.get(file).push(f);
    });

    // Compute per-file risks
    const fileRisks = [];
    for (const [file, fileFindings] of byFile) {
        const risk = engine.calculateFileRisk(fileFindings, file);
        fileRisks.push(risk);
    }

    // Global score
    const globalScore = engine.calculateGlobalScore(fileRisks, mode);

    // Determine verdict with REVIEW band
    const score100 = globalScore * 100;
    let verdict;
    if (score100 >= 80) verdict = 'BLOCK';
    else if (score100 >= 55) verdict = 'REVIEW';
    else verdict = 'PASS';

    return {
        riskScore: score100,
        verdict,
        impactScore: Math.round(score100),
        globalScore,
        fileCount: fileRisks.length,
        fileRisks,
    };
}

// ── Compatibility checker ─────────────────────────────────────────────────
function checkCompatibility(findings) {
    const issues = [];
    const mechanisms = {
        bayesianConfidence: 0,
        contextWeight: 0,
        provenanceWeight: 0,
        chainBonus: 0,
        benignityDiscount: 0,
        hardNegative: 0,
        lifecycleEscalation: 0,
        intentMatrix: 0,
    };

    const engine = new RealScoringEngine();

    findings.forEach((f, i) => {
        // Check required fields
        if (!f.severity && !f.riskLevel) issues.push(`finding[${i}]: missing severity/riskLevel`);
        if (!f.intent) issues.push(`finding[${i}]: missing intent (will use default baseSeverity=0.5)`);
        if (!f.file && !f._file && !f._fullPath) issues.push(`finding[${i}]: missing file path (contextWeight defaults to 0.7)`);

        // Check which mechanisms activate
        const file = f._fullPath || f._file || f.file || '';
        if (f.intent && CONFIG.SCORING.INTENT_MATRIX[f.intent]) mechanisms.intentMatrix++;
        if (f.chainTags && f.chainTags.length > 0) mechanisms.chainBonus++;
        if (f.provenance && f.provenance !== 'HISTORICAL') mechanisms.provenanceWeight++;
        if (engine._isHardNegative(file)) mechanisms.hardNegative++;
        const bp = engine.benignityDiscountScore(f.provenance || 'HISTORICAL', file);
        if (bp > 0) mechanisms.benignityDiscount++;
        if (file.toLowerCase().includes('postinstall') || file.toLowerCase().includes('preinstall')) mechanisms.lifecycleEscalation++;

        // Test the actual score computation
        try {
            const score = engine.computeRankScore(f);
            if (score > 50) mechanisms.bayesianConfidence++;
        } catch (e) {
            issues.push(`finding[${i}]: computeRankScore threw: ${e.message}`);
        }
    });

    return { issues, mechanisms, total: findings.length };
}

// ── Severity band helper ──────────────────────────────────────────────────
const SEV_BAND = { critical: 80, high: 60, medium: 40 };
function band(impact) {
    if (impact >= 80) return 'critical';
    if (impact >= 60) return 'high';
    if (impact >= 40) return 'medium';
    return 'low';
}

// ── Main experiment ───────────────────────────────────────────────────────
async function main() {
    const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));
    const { buildCorpus } = require(path.resolve(__dirname, 'pr-corpus.cjs'));

    const prs = buildCorpus();
    const malicious = prs.filter(p => p.label === 'malicious');
    const benign = prs.filter(p => p.label === 'benign');
    console.log(`QW-0 differential: ${prs.length} PRs (${malicious.length} malicious, ${benign.length} benign)\n`);

    // ── Phase 1: Scan all PRs, capture raw findings (with and without enrichment) ──
    console.log('Phase 1: Scanning all PRs (raw + enriched)...');
    const allFindingsRaw = [];
    const allFindingsEnriched = [];
    const prResultsRaw = [];
    const prResultsEnriched = [];

    for (let i = 0; i < prs.length; i++) {
        const p = prs[i];
        const alertsRaw = [];
        const alertsEnriched = [];
        
        for (const f of p.files) {
            // Raw scan (no enrichment)
            const scanRaw = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
            alertsRaw.push(...(scanRaw.rawAlerts || scanRaw.alerts || []));
            
            // Enriched scan
            const scanEnriched = await cloud.scanFile(f.name, f.content, null, { 
                mode: 'local', 
                enrichFindings: true,
                provenance: 'DIFF_NEW',
                isNewInDiff: true,
            });
            alertsEnriched.push(...(scanEnriched.rawAlerts || scanEnriched.alerts || []));
        }
        
        allFindingsRaw.push(...alertsRaw);
        allFindingsEnriched.push(...alertsEnriched);
        prResultsRaw.push({ id: p.id, label: p.label, severity: p.severity, composite: p.composite, findings: alertsRaw });
        prResultsEnriched.push({ id: p.id, label: p.label, severity: p.severity, composite: p.composite, findings: alertsEnriched });
        
        if ((i + 1) % 25 === 0) console.log(`  scanned ${i + 1}/${prs.length}`);
    }
    console.log(`  total findings: raw=${allFindingsRaw.length}, enriched=${allFindingsEnriched.length}\n`);

    // ── Phase 2: Compatibility check (raw vs enriched) ──
    console.log('Phase 2: Checking finding object compatibility with RealScoringEngine...');
    const compatRaw = checkCompatibility(allFindingsRaw);
    const compatEnriched = checkCompatibility(allFindingsEnriched);
    console.log('  RAW findings:');
    console.log(`    findings: ${compatRaw.total}, issues: ${compatRaw.issues.length}`);
    console.log('    mechanism activation:');
    for (const [k, v] of Object.entries(compatRaw.mechanisms)) {
        console.log(`      ${k}: ${v}/${compatRaw.total}`);
    }
    console.log('  ENRICHED findings:');
    console.log(`    findings: ${compatEnriched.total}, issues: ${compatEnriched.issues.length}`);
    console.log('    mechanism activation:');
    for (const [k, v] of Object.entries(compatEnriched.mechanisms)) {
        console.log(`      ${k}: ${v}/${compatEnriched.total}`);
    }
    console.log('');

    // ── Phase 3: Differential scoring (3 paths: A=stub, B=ScoringEngine(raw), C=ScoringEngine(enriched)) ──
    console.log('Phase 3: Running differential scoring (A=stub, B=ScoringEngine(raw), C=ScoringEngine(enriched))...');
    const diff = {
        pathA: { blocked: 0, passed: 0, recall: 0, fpr: 0, benignBlocked: 0, maliciousBlocked: 0 },
        pathB: { blocked: 0, passed: 0, review: 0, recall: 0, fpr: 0, benignBlocked: 0, maliciousBlocked: 0 },
        pathC: { blocked: 0, passed: 0, review: 0, recall: 0, fpr: 0, benignBlocked: 0, maliciousBlocked: 0 },
        changes: { blockToPass: [], passToBlock: [], blockToReview: [], reviewToPass: [], passToReview: [] },
        severityExact: { a: 0, b: 0, c: 0, n: 0 },
        perPR: [],
    };

    for (let i = 0; i < prs.length; i++) {
        const pr = prResultsRaw[i];
        const prEnriched = prResultsEnriched[i];
        
        const a = pathA(pr.findings);
        const b = pathB(pr.findings, 'PR');
        const c = pathB(prEnriched.findings, 'PR');

        const aBlock = a.verdict === 'BLOCK';
        const bBlock = b.verdict === 'BLOCK';
        const bReview = b.verdict === 'REVIEW';
        const cBlock = c.verdict === 'BLOCK';
        const cReview = c.verdict === 'REVIEW';

        if (aBlock) diff.pathA.blocked++;
        if (bBlock) diff.pathB.blocked++;
        if (bReview) diff.pathB.review++;
        if (cBlock) diff.pathC.blocked++;
        if (cReview) diff.pathC.review++;

        if (pr.label === 'malicious') {
            diff.pathA.maliciousBlocked += aBlock ? 1 : 0;
            diff.pathB.maliciousBlocked += bBlock ? 1 : 0;
            diff.pathC.maliciousBlocked += cBlock ? 1 : 0;

            // Severity calibration
            diff.severityExact.n++;
            if (band(a.impactScore) === pr.severity) diff.severityExact.a++;
            if (band(b.impactScore) === pr.severity) diff.severityExact.b++;
            if (band(c.impactScore) === pr.severity) diff.severityExact.c++;
        } else {
            diff.pathA.benignBlocked += aBlock ? 1 : 0;
            diff.pathB.benignBlocked += bBlock ? 1 : 0;
            diff.pathC.benignBlocked += cBlock ? 1 : 0;
        }

        // Track verdict changes
        if (aBlock && !bBlock) diff.changes.blockToPass.push({ id: pr.id, label: pr.label, aScore: a.riskScore, bScore: b.riskScore });
        if (!aBlock && bBlock) diff.changes.passToBlock.push({ id: pr.id, label: pr.label, aScore: a.riskScore, bScore: b.riskScore });
        if (aBlock && bReview) diff.changes.blockToReview.push({ id: pr.id, label: pr.label, aScore: a.riskScore, bScore: b.riskScore });
        if (!aBlock && bReview) diff.changes.passToReview.push({ id: pr.id, label: pr.label, aScore: a.riskScore, bScore: b.riskScore });

        diff.perPR.push({
            id: pr.id, label: pr.label, severity: pr.severity,
            a: { verdict: a.verdict, score: Math.round(a.riskScore) },
            b: { verdict: b.verdict, score: Math.round(b.riskScore) },
            c: { verdict: c.verdict, score: Math.round(c.riskScore) },
            changed: a.verdict !== b.verdict || a.verdict !== c.verdict,
        });
    }

    // ── Phase 4: Compute final metrics ──
    diff.pathA.recall = diff.pathA.maliciousBlocked / malicious.length;
    diff.pathA.fpr = diff.pathA.benignBlocked / benign.length;
    diff.pathB.recall = diff.pathB.maliciousBlocked / malicious.length;
    diff.pathB.fpr = diff.pathB.benignBlocked / benign.length;
    diff.pathC.recall = diff.pathC.maliciousBlocked / malicious.length;
    diff.pathC.fpr = diff.pathC.benignBlocked / benign.length;

    // ── Phase 5: Print results ──
    console.log('\n' + '='.repeat(80));
    console.log('QW-0.5 DIFFERENTIAL SCORING EXPERIMENT — RESULTS');
    console.log('='.repeat(80));

    console.log('\n--- PR-Level Metrics ---');
    console.log(`                    Path A (stub)    Path B (Scoring/raw)    Path C (Scoring/enriched)    Δ B→C`);
    console.log(`Recall (malicious): ${(diff.pathA.recall * 100).toFixed(1)}%          ${(diff.pathB.recall * 100).toFixed(1)}%              ${(diff.pathC.recall * 100).toFixed(1)}%              ${((diff.pathC.recall - diff.pathB.recall) * 100).toFixed(1)}pp`);
    console.log(`FPR (benign):       ${(diff.pathA.fpr * 100).toFixed(1)}%          ${(diff.pathB.fpr * 100).toFixed(1)}%              ${(diff.pathC.fpr * 100).toFixed(1)}%              ${((diff.pathC.fpr - diff.pathB.fpr) * 100).toFixed(1)}pp`);
    console.log(`BLOCK count:        ${diff.pathA.blocked}              ${diff.pathB.blocked}              ${diff.pathC.blocked}`);
    console.log(`REVIEW count:       0 (no tier)       ${diff.pathB.review}              ${diff.pathC.review}`);
    console.log(`PASS count:         ${prs.length - diff.pathA.blocked}              ${prs.length - diff.pathB.blocked - diff.pathB.review}              ${prs.length - diff.pathC.blocked - diff.pathC.review}`);

    console.log('\n--- Severity Calibration ---');
    console.log(`Exact match A: ${diff.severityExact.a}/${diff.severityExact.n} (${(diff.severityExact.a / diff.severityExact.n * 100).toFixed(1)}%)`);
    console.log(`Exact match B: ${diff.severityExact.b}/${diff.severityExact.n} (${(diff.severityExact.b / diff.severityExact.n * 100).toFixed(1)}%)`);
    console.log(`Exact match C: ${diff.severityExact.c}/${diff.severityExact.n} (${(diff.severityExact.c / diff.severityExact.n * 100).toFixed(1)}%)`);

    console.log('\n--- Verdict Changes ---');
    console.log(`BLOCK→PASS (lost blocks):   ${diff.changes.blockToPass.length}`);
    console.log(`PASS→BLOCK (new blocks):    ${diff.changes.passToBlock.length}`);
    console.log(`BLOCK→REVIEW (softened):    ${diff.changes.blockToReview.length}`);
    console.log(`PASS→REVIEW (new review):   ${diff.changes.passToReview.length}`);

    if (diff.changes.blockToPass.length > 0) {
        console.log('\n  BLOCK→PASS details (recall risk):');
        diff.changes.blockToPass.forEach(c => {
            console.log(`    ${c.id} (${c.label}): A=${c.aScore.toFixed(1)} → B=${c.bScore.toFixed(1)}`);
        });
    }
    if (diff.changes.passToBlock.length > 0) {
        console.log('\n  PASS→BLOCK details (new detections):');
        diff.changes.passToBlock.forEach(c => {
            console.log(`    ${c.id} (${c.label}): A=${c.aScore.toFixed(1)} → B=${c.bScore.toFixed(1)}`);
        });
    }
    if (diff.changes.passToReview.length > 0) {
        console.log('\n  PASS→REVIEW details (escalations):');
        diff.changes.passToReview.slice(0, 20).forEach(c => {
            console.log(`    ${c.id} (${c.label}): A=${c.aScore.toFixed(1)} → B=${c.bScore.toFixed(1)}`);
        });
        if (diff.changes.passToReview.length > 20) console.log(`    ... and ${diff.changes.passToReview.length - 20} more`);
    }

    // ── Per-PR detail for changed verdicts ──
    const changed = diff.perPR.filter(p => p.changed);
    if (changed.length > 0) {
        console.log(`\n--- Changed Verdicts Detail (${changed.length} PRs) ---`);
        changed.forEach(c => {
            console.log(`  ${c.id} (${c.label}, ground=${c.severity}): A=${c.a.verdict}(${c.a.score}) → B=${c.b.verdict}(${c.b.score}) → C=${c.c.verdict}(${c.c.score})`);
        });
    }

    // ── Compatibility summary ──
    console.log('\n--- Finding Object Compatibility ---');
    console.log('RAW findings:');
    console.log(`  Total: ${compatRaw.total}, Issues: ${compatRaw.issues.length}`);
    console.log('  Mechanism activation:');
    for (const [k, v] of Object.entries(compatRaw.mechanisms)) {
        const pct = compatRaw.total > 0 ? (v / compatRaw.total * 100).toFixed(1) : 0;
        console.log(`    ${k}: ${v}/${compatRaw.total} (${pct}%)`);
    }
    console.log('ENRICHED findings:');
    console.log(`  Total: ${compatEnriched.total}, Issues: ${compatEnriched.issues.length}`);
    console.log('  Mechanism activation:');
    for (const [k, v] of Object.entries(compatEnriched.mechanisms)) {
        const pct = compatEnriched.total > 0 ? (v / compatEnriched.total * 100).toFixed(1) : 0;
        console.log(`    ${k}: ${v}/${compatEnriched.total} (${pct}%)`);
    }

    // ── Score distribution comparison ──
    const aScores = diff.perPR.map(p => p.a.score);
    const bScores = diff.perPR.map(p => p.b.score);
    const cScores = diff.perPR.map(p => p.c.score);
    const avgA = aScores.reduce((s, v) => s + v, 0) / aScores.length;
    const avgB = bScores.reduce((s, v) => s + v, 0) / bScores.length;
    const avgC = cScores.reduce((s, v) => s + v, 0) / cScores.length;
    const medianA = aScores.sort((a, b) => a - b)[Math.floor(aScores.length / 2)];
    const medianB = bScores.sort((a, b) => a - b)[Math.floor(bScores.length / 2)];
    const medianC = cScores.sort((a, b) => a - b)[Math.floor(cScores.length / 2)];

    console.log('\n--- Score Distribution ---');
    console.log(`Path A (stub)     — avg: ${avgA.toFixed(1)}, median: ${medianA}`);
    console.log(`Path B (raw)      — avg: ${avgB.toFixed(1)}, median: ${medianB}`);
    console.log(`Path C (enriched) — avg: ${avgC.toFixed(1)}, median: ${medianC}`);
    console.log(`Score change B→C: ${(avgC - avgB).toFixed(1)} points average`);

    // ── Verdict distribution ──
    const aBands = { BLOCK: 0, PASS: 0 };
    const bBands = { BLOCK: 0, REVIEW: 0, PASS: 0 };
    const cBands = { BLOCK: 0, REVIEW: 0, PASS: 0 };
    diff.perPR.forEach(p => { aBands[p.a.verdict]++; bBands[p.b.verdict]++; cBands[p.c.verdict]++; });
    console.log('\n--- Verdict Distribution ---');
    console.log(`Path A (stub):     ${JSON.stringify(aBands)}`);
    console.log(`Path B (raw):      ${JSON.stringify(bBands)}`);
    console.log(`Path C (enriched): ${JSON.stringify(cBands)}`);

    // ── Write results ──
    const result = {
        experiment: 'QW-0.5 Differential Scoring Validation (enriched findings)',
        date: new Date().toISOString(),
        corpus: { total: prs.length, malicious: malicious.length, benign: benign.length },
        summary: {
            pathA: { recall: diff.pathA.recall, fpr: diff.pathA.fpr, blocked: diff.pathA.blocked, severityExact: diff.severityExact.a / diff.severityExact.n },
            pathB: { recall: diff.pathB.recall, fpr: diff.pathB.fpr, blocked: diff.pathB.blocked, review: diff.pathB.review, severityExact: diff.severityExact.b / diff.severityExact.n },
            pathC: { recall: diff.pathC.recall, fpr: diff.pathC.fpr, blocked: diff.pathC.blocked, review: diff.pathC.review, severityExact: diff.severityExact.c / diff.severityExact.n },
        },
        changes: {
            blockToPass: diff.changes.blockToPass.length,
            passToBlock: diff.changes.passToBlock.length,
            blockToReview: diff.changes.blockToReview.length,
            passToReview: diff.changes.passToReview.length,
        },
        compatibility: {
            raw: { total: compatRaw.total, issues: compatRaw.issues.length, mechanisms: compatRaw.mechanisms },
            enriched: { total: compatEnriched.total, issues: compatEnriched.issues.length, mechanisms: compatEnriched.mechanisms },
        },
        scoreDistribution: { avgA, avgB, avgC, medianA, medianB, medianC },
        verdictDistribution: { pathA: aBands, pathB: bBands, pathC: cBands },
        detail: diff.perPR,
        changedVerdicts: changed,
    };

    const args = process.argv.slice(2);
    const outIdx = args.indexOf('--out');
    const outFile = outIdx !== -1 ? args[outIdx + 1] : path.resolve(__dirname, '..', 'results', `qw0.5-differential-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
    console.log(`\nwrote ${outFile}`);
}

main().catch(e => { console.error(e); process.exit(1); });
