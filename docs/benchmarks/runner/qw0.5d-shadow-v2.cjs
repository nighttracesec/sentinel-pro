'use strict';

/**
 * QW-0.5d — ScoringEngine V2 Shadow Engine (v2)
 *
 * Uses REAL production engine for current baseline.
 * V2 shadow scorer with repaired evidence model.
 * Runs parallel, compares verdicts.
 *
 * Usage: node qw0.5d-shadow-v2.cjs
 */

const fs = require('fs');
const path = require('path');

const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));
const { buildCorpus } = require(path.resolve(__dirname, 'pr-corpus.cjs'));

// ══════════════════════════════════════════════════════════════════════════
// SCORINGENGINE V2 — Shadow Scorer
// ══════════════════════════════════════════════════════════════════════════

class ScoringEngineV2 {
    constructor() {
        this.version = '2.0.0-shadow';
    }

    computeConfidence(findings, chains = []) {
        if (!findings || findings.length === 0) return 0.1;
        const numSignals = findings.length;
        const types = findings.map(f => (f.type || '').toLowerCase());
        const detectorTypes = new Set(types).size;
        const hasChain = chains.length > 0;
        const hasCorroboration = detectorTypes >= 2;
        const hasIOC = types.some(t => t.includes('c2') || t.includes('known_c2'));

        // Known malicious patterns — high base confidence
        const KNOWN_MALICIOUS = ['curl-pipe', 'download-and-exec', 'shell-execution', 'known_c2', 'coordinated', 'credential-theft', 'auto-publish', 'token-not-masked', 'capability_chain'];
        const maliciousHits = types.filter(t => KNOWN_MALICIOUS.some(p => t.includes(p))).length;
        const hasKnownMalicious = maliciousHits > 0;

        let conf = Math.min(0.5, 0.1 + Math.log2(numSignals + 1) * 0.1);

        // Known malicious pattern boost — these are inherently high confidence
        if (hasKnownMalicious) conf = Math.max(conf, 0.5 + maliciousHits * 0.1);

        if (detectorTypes >= 3) conf += 0.25;
        else if (detectorTypes >= 2) conf += 0.15;
        if (hasChain) conf += 0.15;
        if (hasCorroboration) conf += 0.10;
        if (hasIOC) conf += 0.20;
        return Math.max(0.05, Math.min(0.99, conf));
    }

    computeExploitability(finding, fileContext = {}) {
        let expl = 0.10;
        if (fileContext.isLifecycle) expl += 0.25;
        if (fileContext.isCI) expl += 0.20;
        if (fileContext.isNetworkTriggered) expl += 0.15;
        if (fileContext.hasExternalPayload) expl += 0.20;
        if (fileContext.isReachable) expl += 0.15;
        if (fileContext.requiresUserInteraction) expl -= 0.20;

        const type = (finding.type || '').toLowerCase();
        if (type.includes('coordinated') || type.includes('known_c2')) expl += 0.35;
        if (type.includes('curl-pipe') || type.includes('download-and-exec')) expl += 0.30;
        if (type.includes('shell-execution') || type.includes('dynamic')) expl += 0.25;
        if (type.includes('c2')) expl += 0.25;
        if (type.includes('credential') || type.includes('token') || type.includes('secret')) expl += 0.15;
        if (type.includes('network') || type.includes('exfil')) expl += 0.15;
        if (type.includes('capability_chain')) expl += 0.10;
        return Math.max(0.05, Math.min(0.95, expl));
    }

    buildChains(findings) {
        const types = findings.map(f => (f.type || '').toLowerCase());
        const has = (patterns) => types.some(t => patterns.some(p => t.includes(p)));

        const chains = [];

        // Source → Sink chains
        const hasSource = has(['secret', 'credential', 'token', 'credential-theft', 'token-not-masked', 'exposure']);
        const hasSink = has(['network', 'exfil', 'exec', 'c2', 'curl-pipe', 'download-and-exec', 'shell-execution', 'auto-publish']);
        const hasTransform = has(['obfusc', 'encod', 'obfuscation']);

        if (hasSource && hasSink) {
            chains.push({ type: 'DATA_FLOW', conf: Math.min(0.95, 0.4 + findings.length * 0.1) });
        }
        if (hasSource && hasTransform && hasSink) {
            chains.push({ type: 'OBFUSCATED_EXFIL', conf: Math.min(0.99, 0.6 + findings.length * 0.1) });
        }

        // Execution + Network = remote code execution chain
        const hasExec = has(['exec', 'shell-execution', 'curl-pipe', 'download-and-exec', 'dynamic']);
        const hasNetwork = has(['network', 'exfil', 'c2', 'curl-pipe']);
        if (hasExec && hasNetwork) {
            chains.push({ type: 'REMOTE_EXEC_CHAIN', conf: Math.min(0.95, 0.5 + findings.length * 0.1) });
        }

        // C2 communication = high confidence
        const hasC2 = has(['c2', 'known_c2']);
        if (hasC2) {
            chains.push({ type: 'C2_CHAIN', conf: Math.min(0.99, 0.7 + findings.length * 0.05) });
        }

        // CI/CD supply chain = credential theft + publish
        const hasCICD = has(['credential-theft', 'token-not-masked', 'auto-publish', 'ci-cd']);
        if (hasCICD) {
            chains.push({ type: 'CICD_SUPPLY_CHAIN', conf: Math.min(0.95, 0.5 + findings.length * 0.1) });
        }

        // CAPABILITY_CHAIN = already a multi-step attack pattern
        const hasCapabilityChain = has(['capability_chain']);
        if (hasCapabilityChain) {
            chains.push({ type: 'CAPABILITY_CHAIN_DETECTED', conf: 0.85 });
        }

        // Multiple dangerous types = coordinated attack
        if (findings.length >= 3 && hasExec && hasNetwork) {
            chains.push({ type: 'COORDINATED_ATTACK', conf: Math.min(0.99, 0.6 + findings.length * 0.08) });
        }

        return chains;
    }

    lifecycleDanger(script) {
        if (!script) return 0;
        const s = script.toLowerCase();
        if (/curl\s+.*\|\s*(?:bash|sh)/.test(s) || /wget\s+.*\|\s*(?:bash|sh)/.test(s) || /eval\s*\(/.test(s)) return 0.9;
        if (/npm\s+rebuild/.test(s) || /node-gyp/.test(s) || /webpack/.test(s) || /tsc/.test(s) || /eslint/.test(s)) return 0.1;
        return 0.5;
    }

    contextModifier(findings, filePath) {
        const p = filePath.toLowerCase().replace(/\\/g, '/');
        let mod = 1.0;
        if (p.includes('package.json')) {
            const hasLifecycle = findings.some(f => (f.type || '').includes('LIFECYCLE') || (f.type || '').includes('INSTALL'));
            if (hasLifecycle) {
                const danger = this.lifecycleDanger(findings.map(f => f.line || f.script || '').join(' '));
                if (danger >= 0.7) mod *= 1.5;
                else if (danger <= 0.3) mod *= 1.1;
                else mod *= 1.2;
            }
        }
        if (p.includes('/test/') || p.includes('/__tests__/')) mod *= 0.7;
        if (p.includes('/docs/')) mod *= 0.8;
        if (p.includes('/node_modules/')) mod *= 0.6;
        return Math.max(0.5, Math.min(1.5, mod));
    }

    computeScore(allFindings, files, options = {}) {
        if (!allFindings || allFindings.length === 0) {
            return { score: 0, verdict: 'PASS', confidence: 0.1, exploitability: 0.1, chainScore: 0, contextMod: 1.0, reasons: [], chains: [] };
        }

        const severity = Math.max(...allFindings.map(f => (f.riskLevel || f.severity || 5) / 10));
        const chains = this.buildChains(allFindings);
        const chainScore = chains.length > 0 ? Math.max(...chains.map(c => c.conf)) : 0;
        const confidence = this.computeConfidence(allFindings, chains);
        const exploitability = Math.max(...allFindings.map(f => this.computeExploitability(f, options.context || {})));

        const filePath = files[0]?.name || 'unknown';
        const contextMod = this.contextModifier(allFindings, filePath);

        const base = 0.25 * severity + 0.30 * confidence + 0.20 * exploitability + 0.25 * chainScore;
        const final = Math.max(0, Math.min(1, base * contextMod));
        const score100 = final * 100;

        let verdict = 'PASS';
        if (score100 >= 80) verdict = 'BLOCK';
        else if (score100 >= 55) verdict = 'REVIEW';

        const reasons = [];
        if (severity >= 0.8) reasons.push(`sev=${severity.toFixed(2)}`);
        if (confidence >= 0.5) reasons.push(`conf=${confidence.toFixed(2)}`);
        if (chainScore >= 0.4) reasons.push(`chain=${chainScore.toFixed(2)}`);
        if (contextMod > 1.1) reasons.push(`ctx+${contextMod.toFixed(2)}`);
        if (contextMod < 0.8) reasons.push(`ctx-${contextMod.toFixed(2)}`);

        return { score: score100, verdict, severity, confidence, exploitability, chainScore, contextMod, chains: chains.map(c => c.type), reasons };
    }
}

// ══════════════════════════════════════════════════════════════════════════
// SHADOW COMPARISON
// ══════════════════════════════════════════════════════════════════════════

async function main() {
    const prs = buildCorpus();
    const malicious = prs.filter(p => p.label === 'malicious');
    const benign = prs.filter(p => p.label === 'benign');
    console.log(`QW-0.5d Shadow V2 Engine: ${prs.length} PRs\n`);

    const v2 = new ScoringEngineV2();
    const changes = { 'BLOCK→PASS': [], 'BLOCK→REVIEW': [], 'PASS→BLOCK': [], 'PASS→REVIEW': [], 'REVIEW→BLOCK': [], 'REVIEW→PASS': [] };
    const currentAgg = { blocked: 0, reviewed: 0, passed: 0, benignBlocked: 0, benignReviewed: 0 };
    const v2Agg = { blocked: 0, reviewed: 0, passed: 0, benignBlocked: 0, benignReviewed: 0 };
    const severity = { n: 0, currentExact: 0, v2Exact: 0 };
    const detail = [];

    for (let i = 0; i < prs.length; i++) {
        const p = prs[i];
        const allAlerts = [];
        for (const f of p.files) {
            const scan = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
            allAlerts.push(...(scan.rawAlerts || scan.alerts || []));
        }

        // Current engine: use real finalizeVerdict
        const currentFinal = cloud.finalizeVerdict({ alerts: allAlerts, mode: 'REPO' }, [], 'balanced');
        const currentVerdict = currentFinal.verdict;

        // V2 shadow
        const v2Result = v2.computeScore(allAlerts, p.files, {
            context: { isLifecycle: p.files.some(f => f.name === 'package.json') }
        });

        // Track changes
        if (currentVerdict !== v2Result.verdict) {
            const key = `${currentVerdict}→${v2Result.verdict}`;
            if (changes[key]) changes[key].push({ id: p.id, label: p.label, severity: p.severity, currentScore: currentFinal.impactScore, v2Score: v2Result.score.toFixed(1) });
        }

        // Metrics
        if (currentVerdict === 'BLOCK') { currentAgg.blocked++; if (p.label === 'benign') currentAgg.benignBlocked++; }
        if (currentVerdict === 'REVIEW') { currentAgg.reviewed++; if (p.label === 'benign') currentAgg.benignReviewed++; }
        if (currentVerdict === 'PASS') currentAgg.passed++;

        if (v2Result.verdict === 'BLOCK') { v2Agg.blocked++; if (p.label === 'benign') v2Agg.benignBlocked++; }
        if (v2Result.verdict === 'REVIEW') { v2Agg.reviewed++; if (p.label === 'benign') v2Agg.benignReviewed++; }
        if (v2Result.verdict === 'PASS') v2Agg.passed++;

        // Severity
        if (p.label === 'malicious') {
            severity.n++;
            const curBand = currentFinal.impactScore >= 80 ? 'critical' : currentFinal.impactScore >= 60 ? 'high' : currentFinal.impactScore >= 40 ? 'medium' : 'low';
            if (curBand === p.severity) severity.currentExact++;
            const v2Band = v2Result.severity >= 0.8 ? 'critical' : v2Result.severity >= 0.6 ? 'high' : v2Result.severity >= 0.4 ? 'medium' : 'low';
            if (v2Band === p.severity) severity.v2Exact++;
        }

        detail.push({
            id: p.id, label: p.label, severity: p.severity,
            current: { verdict: currentVerdict, impact: currentFinal.impactScore },
            v2: { verdict: v2Result.verdict, score: +v2Result.score.toFixed(1), confidence: +v2Result.confidence.toFixed(2), exploitability: +v2Result.exploitability.toFixed(2), chainScore: +v2Result.chainScore.toFixed(2), contextMod: +v2Result.contextMod.toFixed(2), chains: v2Result.chains, reasons: v2Result.reasons },
        });

        if ((i + 1) % 25 === 0) console.log(`  ${i + 1}/${prs.length}`);
    }

    const m = malicious.length, b = benign.length;
    const cRecall = (currentAgg.blocked / m * 100), cFPR = (currentAgg.benignBlocked / b * 100);
    const vRecall = (v2Agg.blocked / m * 100), vFPR = (v2Agg.benignBlocked / b * 100);

    console.log('\n=== CURRENT (production finalizeVerdict) ===');
    console.log(`  recall=${cRecall.toFixed(1)}% (${currentAgg.blocked}/${m}) FPR=${cFPR.toFixed(1)}% (${currentAgg.benignBlocked}/${b})`);
    console.log(`  REVIEW=${currentAgg.reviewed} PASS=${currentAgg.passed}`);
    console.log(`  severity=${severity.currentExact}/${severity.n} (${(severity.currentExact/severity.n*100).toFixed(1)}%)`);

    console.log('\n=== V2 SHADOW ===');
    console.log(`  recall=${vRecall.toFixed(1)}% (${v2Agg.blocked}/${m}) FPR=${vFPR.toFixed(1)}% (${v2Agg.benignBlocked}/${b})`);
    console.log(`  REVIEW=${v2Agg.reviewed} PASS=${v2Agg.passed}`);
    console.log(`  severity=${severity.v2Exact}/${severity.n} (${(severity.v2Exact/severity.n*100).toFixed(1)}%)`);

    console.log('\n=== DELTA ===');
    console.log(`  recall: ${(vRecall - cRecall).toFixed(1)}pp`);
    console.log(`  FPR: ${(vFPR - cFPR).toFixed(1)}pp`);
    console.log(`  severity: ${(severity.v2Exact/severity.n*100 - severity.currentExact/severity.n*100).toFixed(1)}pp`);

    console.log('\n=== VERDICT CHANGES ===');
    for (const [k, v] of Object.entries(changes)) {
        if (v.length > 0) {
            console.log(`  ${k}: ${v.length}`);
            v.slice(0, 5).forEach(c => console.log(`    ${c.id} (${c.label}, ${c.severity})`));
        }
    }

    // ── Gate check ──
    console.log('\n=== GATES ===');
    const gates = [
        { name: 'recall >= 76.7%', pass: vRecall >= 76.7, val: `${vRecall.toFixed(1)}%` },
        { name: 'FPR <= 20%', pass: vFPR <= 20, val: `${vFPR.toFixed(1)}%` },
        { name: 'FPR <= 5% (target)', pass: vFPR <= 5, val: `${vFPR.toFixed(1)}%` },
        { name: 'severity >= 45%', pass: (severity.v2Exact/severity.n*100) >= 45, val: `${(severity.v2Exact/severity.n*100).toFixed(1)}%` },
        { name: 'severity >= 90% (target)', pass: (severity.v2Exact/severity.n*100) >= 90, val: `${(severity.v2Exact/severity.n*100).toFixed(1)}%` },
    ];
    gates.forEach(g => console.log(`  ${g.pass ? 'PASS' : 'FAIL'} ${g.name}: ${g.val}`));

    const result = {
        experiment: 'QW-0.5d Shadow V2 Engine',
        date: new Date().toISOString(),
        corpus: { total: prs.length, malicious: m, benign: b },
        current: { recall: cRecall, fpr: cFPR, blocked: currentAgg.blocked, benignBlocked: currentAgg.benignBlocked, reviewed: currentAgg.reviewed, passed: currentAgg.passed, severityExact: severity.currentExact, severityN: severity.n },
        v2: { recall: vRecall, fpr: vFPR, blocked: v2Agg.blocked, benignBlocked: v2Agg.benignBlocked, reviewed: v2Agg.reviewed, passed: v2Agg.passed, severityExact: severity.v2Exact, severityN: severity.n },
        delta: { recall: vRecall - cRecall, fpr: vFPR - cFPR },
        changes,
        gates,
        detail,
    };

    const outDir = path.resolve(__dirname, '..', 'results');
    if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
    const outFile = path.resolve(outDir, `qw0.5d-shadow-v2-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
    console.log(`\nwrote ${outFile}`);
}

main().catch(e => { console.error(e); process.exit(1); });
