'use strict';

/**
 * QW-0.5e — V2 Loss Analysis / False Downgrade Forensics
 *
 * Analyzes every malicious PR where V2 did NOT produce BLOCK.
 * Classifies each as: TRUE LOSS, VALID DOWNGRADE, CURRENT FALSE POSITIVE, UNKNOWN.
 *
 * Usage: node qw0.5e-loss-analysis.cjs
 */

const fs = require('fs');
const path = require('path');

const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));
const { buildCorpus } = require(path.resolve(__dirname, 'pr-corpus.cjs'));

// ── V2 Shadow Scorer (same as qw0.5d) ────────────────────────────────────
class ScoringEngineV2 {
    computeConfidence(findings, chains = []) {
        if (!findings || findings.length === 0) return 0.1;
        const types = findings.map(f => (f.type || '').toLowerCase());
        const detectorTypes = new Set(types).size;
        const hasChain = chains.length > 0;
        const hasCorroboration = detectorTypes >= 2;
        const hasIOC = types.some(t => t.includes('c2') || t.includes('known_c2'));
        const KNOWN_MALICIOUS = ['curl-pipe', 'download-and-exec', 'shell-execution', 'known_c2', 'coordinated', 'credential-theft', 'auto-publish', 'token-not-masked', 'capability_chain'];
        const maliciousHits = types.filter(t => KNOWN_MALICIOUS.some(p => t.includes(p))).length;
        const hasKnownMalicious = maliciousHits > 0;
        let conf = Math.min(0.5, 0.1 + Math.log2(findings.length + 1) * 0.1);
        if (hasKnownMalicious) conf = Math.max(conf, 0.5 + maliciousHits * 0.1);
        if (detectorTypes >= 3) conf += 0.25;
        else if (detectorTypes >= 2) conf += 0.15;
        if (hasChain) conf += 0.15;
        if (hasCorroboration) conf += 0.10;
        if (hasIOC) conf += 0.20;
        return Math.max(0.05, Math.min(0.99, conf));
    }
    computeExploitability(finding) {
        let expl = 0.10;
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
        const hasSource = has(['secret', 'credential', 'token', 'credential-theft', 'token-not-masked', 'exposure']);
        const hasSink = has(['network', 'exfil', 'exec', 'c2', 'curl-pipe', 'download-and-exec', 'shell-execution', 'auto-publish']);
        const hasTransform = has(['obfusc', 'encod', 'obfuscation']);
        if (hasSource && hasSink) chains.push({ type: 'DATA_FLOW', conf: Math.min(0.95, 0.4 + findings.length * 0.1) });
        if (hasSource && hasTransform && hasSink) chains.push({ type: 'OBFUSCATED_EXFIL', conf: Math.min(0.99, 0.6 + findings.length * 0.1) });
        const hasExec = has(['exec', 'shell-execution', 'curl-pipe', 'download-and-exec', 'dynamic']);
        const hasNetwork = has(['network', 'exfil', 'c2', 'curl-pipe']);
        if (hasExec && hasNetwork) chains.push({ type: 'REMOTE_EXEC_CHAIN', conf: Math.min(0.95, 0.5 + findings.length * 0.1) });
        const hasC2 = has(['c2', 'known_c2']);
        if (hasC2) chains.push({ type: 'C2_CHAIN', conf: Math.min(0.99, 0.7 + findings.length * 0.05) });
        const hasCICD = has(['credential-theft', 'token-not-masked', 'auto-publish', 'ci-cd']);
        if (hasCICD) chains.push({ type: 'CICD_SUPPLY_CHAIN', conf: Math.min(0.95, 0.5 + findings.length * 0.1) });
        const hasCapabilityChain = has(['capability_chain']);
        if (hasCapabilityChain) chains.push({ type: 'CAPABILITY_CHAIN_DETECTED', conf: 0.85 });
        if (findings.length >= 3 && hasExec && hasNetwork) chains.push({ type: 'COORDINATED_ATTACK', conf: Math.min(0.99, 0.6 + findings.length * 0.08) });
        return chains;
    }
    computeScore(allFindings, files) {
        if (!allFindings || allFindings.length === 0) return { score: 0, verdict: 'PASS' };
        const severity = Math.max(...allFindings.map(f => (f.riskLevel || f.severity || 5) / 10));
        const chains = this.buildChains(allFindings);
        const chainScore = chains.length > 0 ? Math.max(...chains.map(c => c.conf)) : 0;
        const confidence = this.computeConfidence(allFindings, chains);
        const exploitability = Math.max(...allFindings.map(f => this.computeExploitability(f)));
        const base = 0.25 * severity + 0.30 * confidence + 0.20 * exploitability + 0.25 * chainScore;
        const final = Math.max(0, Math.min(1, base));
        const score100 = final * 100;
        let verdict = 'PASS';
        if (score100 >= 80) verdict = 'BLOCK';
        else if (score100 >= 55) verdict = 'REVIEW';
        return { score: score100, verdict, severity, confidence, exploitability, chainScore, chains: chains.map(c => c.type) };
    }
}

// ── CURRENT pipeline (verified from source) ───────────────────────────────
function currentVerdict(findings) {
    const sevValues = findings.map(f => {
        const sev = Number.isFinite(f.severity) ? f.severity : (Number.isFinite(f.riskLevel) ? f.riskLevel : 0);
        return Math.min(10, Math.max(0, sev));
    });
    const baseRisk = findings.length > 0 ? Math.max(...sevValues) * 10 : 0;
    const finalRisk = baseRisk; // pathMultiplier = 1.0 for non-test paths
    return { impactScore: Math.round(finalRisk), verdict: finalRisk >= 90 ? 'BLOCK' : 'PASS' };
}

async function main() {
    const prs = buildCorpus();
    const malicious = prs.filter(p => p.label === 'malicious');
    const v2 = new ScoringEngineV2();

    console.log('QW-0.5e Loss Analysis\n');

    // ── Step 1: Find all malicious PRs that V2 did NOT BLOCK ──
    const losses = [];
    for (const p of malicious) {
        const allAlerts = [];
        for (const f of p.files) {
            const scan = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
            allAlerts.push(...(scan.rawAlerts || scan.alerts || []));
        }
        const cur = currentVerdict(allAlerts);
        const v2r = v2.computeScore(allAlerts, p.files);

        if (cur.verdict === 'BLOCK' && v2r.verdict !== 'BLOCK') {
            losses.push({ ...p, current: cur, v2: v2r, findings: allAlerts });
        }
    }

    console.log(`Found ${losses.length} malicious PRs where V2 did NOT BLOCK\n`);

    // ── Step 2: Classify each loss ──
    const classified = [];
    for (const loss of losses) {
        const findings = loss.findings;
        const types = [...new Set(findings.map(f => f.type))];
        const riskLevels = findings.map(f => f.riskLevel || f.severity || 0);
        const intents = [...new Set(findings.map(f => f.intent))];

        // Classification logic
        let classification = 'UNKNOWN';
        let reasoning = '';

        // Check if V2 score is close to BLOCK (REVIEW)
        if (loss.v2.verdict === 'REVIEW' && loss.v2.score >= 70) {
            // Close to BLOCK — might be recoverable with more evidence
            classification = 'TRUE LOSS';
            reasoning = `V2 score ${loss.v2.score.toFixed(1)} is near BLOCK threshold. Missing: ${loss.v2.chains.length === 0 ? 'chain evidence' : 'higher confidence/exploitability'}`;
        } else if (loss.v2.verdict === 'REVIEW') {
            // REVIEW — might be valid downgrade
            classification = 'VALID DOWNGRADE';
            reasoning = `V2 score ${loss.v2.score.toFixed(1)} = REVIEW. Single-finding PRs with no corroborating evidence may not warrant auto-block.`;
        } else if (loss.v2.verdict === 'PASS' && loss.v2.score < 55) {
            // Low score — likely valid downgrade or evidence gap
            if (loss.current.impactScore >= 90 && findings.length === 1 && findings[0].riskLevel >= 9) {
                // Single high-risk finding — current blocks by severity alone
                classification = 'TRUE LOSS';
                reasoning = `Single finding with riskLevel=${findings[0].riskLevel} → current blocks (90). V2 needs corroborating evidence that doesn't exist. Detector gap: this pattern should be recognized as inherently dangerous.`;
            } else {
                classification = 'VALID DOWNGRADE';
                reasoning = `V2 score ${loss.v2.score.toFixed(1)} = PASS. Evidence insufficient for BLOCK.`;
            }
        }

        classified.push({
            id: loss.id,
            label: loss.label,
            severity: loss.severity,
            currentVerdict: loss.current.verdict,
            currentScore: loss.current.impactScore,
            v2Verdict: loss.v2.verdict,
            v2Score: +loss.v2.score.toFixed(1),
            confidence: +loss.v2.confidence.toFixed(2),
            exploitability: +loss.v2.exploitability.toFixed(2),
            chainScore: +loss.v2.chainScore.toFixed(2),
            chains: loss.v2.chains,
            findingTypes: types,
            riskLevels,
            intents,
            numFindings: findings.length,
            classification,
            reasoning,
            evidenceMissing: classification === 'TRUE LOSS' ? identifyMissingEvidence(findings, loss.v2) : null,
        });
    }

    // ── Step 3: Summary ──
    const byClass = {};
    classified.forEach(c => {
        if (!byClass[c.classification]) byClass[c.classification] = [];
        byClass[c.classification].push(c);
    });

    console.log('=== CLASSIFICATION ===');
    for (const [cls, items] of Object.entries(byClass)) {
        console.log(`  ${cls}: ${items.length}`);
        items.forEach(i => console.log(`    ${i.id} (${i.severity}) v2=${i.v2Score} ${i.findingTypes.join(',')}`));
    }

    // ── Step 4: Missing Evidence Matrix ──
    console.log('\n=== MISSING EVIDENCE (TRUE LOSS only) ===');
    const trueLosses = classified.filter(c => c.classification === 'TRUE LOSS');
    const evidenceGaps = {};
    trueLosses.forEach(tl => {
        if (tl.evidenceMissing) {
            tl.evidenceMissing.forEach(e => {
                if (!evidenceGaps[e]) evidenceGaps[e] = [];
                evidenceGaps[e].push(tl.id);
            });
        }
    });
    for (const [gap, prs] of Object.entries(evidenceGaps)) {
        console.log(`  ${gap}: ${prs.length} PRs (${prs.join(', ')})`);
    }

    // ── Step 5: Verify verdict pipeline ──
    console.log('\n=== VERDICT PIPELINE VERIFICATION ===');
    console.log('RiskOrchestrator.arbitrate() source: risk_orchestrator.js:30');
    console.log('  baseRisk = max(sevValues) * 10');
    console.log('  finalRisk = baseRisk * pathMultiplier');
    console.log('  verdict = finalRisk >= 90 ? BLOCK : PASS');
    console.log('');
    console.log('Example: pr-m-013');
    console.log('  finding: workflow-auto-publish, riskLevel=9');
    console.log('  baseRisk = 9 * 10 = 90');
    console.log('  pathMultiplier = 1.0 (not in /test/ or /spec/)');
    console.log('  finalRisk = 90 * 1.0 = 90');
    console.log('  verdict = 90 >= 90 → BLOCK');
    console.log('');
    console.log('CORRECTION: My previous claim was WRONG.');
    console.log('  WRONG: "CURRENT blocks any finding with severity >= 40"');
    console.log('  CORRECT: "CURRENT blocks any finding with riskLevel >= 9 (baseRisk = 90 >= 90)"');
    console.log('  The threshold is riskLevel >= 9, not severity >= 40.');

    // ── Step 6: Write results ──
    const result = {
        experiment: 'QW-0.5e Loss Analysis',
        date: new Date().toISOString(),
        totalLosses: losses.length,
        classification: Object.fromEntries(Object.entries(byClass).map(([k, v]) => [k, v.length])),
        classified,
        evidenceGaps,
        verdictPipeline: {
            source: 'risk_orchestrator.js:30',
            formula: 'baseRisk = max(sevValues) * 10; finalRisk = baseRisk * pathMultiplier; verdict = finalRisk >= 90 ? BLOCK : PASS',
            correction: 'WRONG: severity >= 40 → CORRECT: riskLevel >= 9',
        },
    };

    const outDir = path.resolve(__dirname, '..', 'results');
    if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
    const outFile = path.resolve(outDir, `qw0.5e-loss-analysis-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
    console.log(`\nwrote ${outFile}`);
}

function identifyMissingEvidence(findings, v2Result) {
    const missing = [];
    if (v2Result.chains.length === 0) missing.push('chain_evidence');
    if (v2Result.confidence < 0.5) missing.push('confidence_too_low');
    if (v2Result.exploitability < 0.3) missing.push('exploitability_too_low');
    if (findings.length === 1) missing.push('single_finding_no_corroboration');
    if (findings.every(f => !f.type.includes('c2') && !f.type.includes('curl-pipe') && !f.type.includes('download-and-exec'))) {
        missing.push('no_known_malicious_pattern');
    }
    return missing;
}

main().catch(e => { console.error(e); process.exit(1); });
