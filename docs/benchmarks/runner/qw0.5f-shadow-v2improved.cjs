'use strict';

/**
 * QW-0.5f — V2+Improved Shadow Engine
 *
 * Implements evidence additions identified in QW-0.5e:
 * 1. Exploitability boost for CI/CD supply chain patterns
 * 2. Confidence boost for known dangerous combinations
 * 3. Single-finding rules for inherently dangerous patterns
 * 4. Chain detection for credential exposure → malicious use
 *
 * Usage: node qw0.5f-shadow-v2improved.cjs
 */

const fs = require('fs');
const path = require('path');

const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));
const { buildCorpus } = require(path.resolve(__dirname, 'pr-corpus.cjs'));

// ── V2+Improved Shadow Scorer ─────────────────────────────────────────────
class ScoringEngineV2Improved {
    constructor() {
        this.name = 'V2+Improved';
        this.version = '0.5f';
    }

    computeConfidence(findings, chains = []) {
        if (!findings || findings.length === 0) return 0.1;

        const types = findings.map(f => (f.type || '').toLowerCase());
        const detectorTypes = new Set(types).size;

        // Known dangerous patterns — higher base confidence
        const DANGEROUS_PATTERNS = [
            'curl-pipe', 'download-and-exec', 'shell-execution', 'known_c2',
            'coordinated', 'credential-theft', 'auto-publish', 'token-not-masked',
            'capability_chain', 'jenkins-withcredentials', 'ci-cd',
            'workflow-download-and-exec', 'workflow-auto-publish',
            'workflow-token-not-masked', 'circleci-curl-pipe-bash',
            'gitlab-curl-pipe-bash'
        ];
        const dangerousHits = types.filter(t =>
            DANGEROUS_PATTERNS.some(p => t.includes(p))
        ).length;

        // Base confidence from evidence count
        let conf = Math.min(0.5, 0.1 + Math.log2(findings.length + 1) * 0.1);

        // Dangerous pattern boost (NEW: higher base)
        if (dangerousHits >= 3) conf = Math.max(conf, 0.65 + dangerousHits * 0.05);
        else if (dangerousHits >= 2) conf = Math.max(conf, 0.55 + dangerousHits * 0.08);
        else if (dangerousHits >= 1) conf = Math.max(conf, 0.45 + dangerousHits * 0.10);

        // Detector diversity
        if (detectorTypes >= 3) conf += 0.25;
        else if (detectorTypes >= 2) conf += 0.15;

        // Chain presence
        if (chains.length > 0) conf += 0.15;

        // Corroboration
        if (detectorTypes >= 2) conf += 0.10;

        // IOC corroboration
        const hasIOC = types.some(t => t.includes('c2') || t.includes('known_c2'));
        if (hasIOC) conf += 0.20;

        return Math.max(0.05, Math.min(0.99, conf));
    }

    computeExploitability(finding) {
        let expl = 0.10;
        const type = (finding.type || '').toLowerCase();

        // ── NEW: CI/CD Supply Chain patterns (QW-0.5e evidence) ──
        if (type.includes('credential-theft') || type.includes('ci-cd')) expl += 0.35;
        if (type.includes('token-not-masked') || type.includes('token_not_masked')) expl += 0.35;
        if (type.includes('auto-publish') || type.includes('workflow-auto-publish')) expl += 0.30;
        if (type.includes('jenkins-withcredentials')) expl += 0.40;
        if (type.includes('capability_chain')) expl += 0.25;

        // ── Known malicious patterns ──
        if (type.includes('coordinated') || type.includes('known_c2')) expl += 0.35;
        if (type.includes('curl-pipe') || type.includes('download-and-exec')) expl += 0.30;
        if (type.includes('shell-execution') || type.includes('dynamic')) expl += 0.25;
        if (type.includes('c2')) expl += 0.25;

        // ── Evidence of impact ──
        if (type.includes('credential') || type.includes('secret')) expl += 0.15;
        if (type.includes('network') || type.includes('exfil')) expl += 0.15;

        // ── Context: CI/CD environment (finding in workflow file) ──
        const file = (finding.file || finding._file || finding._fullPath || '').toLowerCase();
        if (file.includes('workflow') || file.includes('.github/workflows')) expl += 0.15;
        if (file.includes('ci') || file.includes('cd')) expl += 0.10;

        return Math.max(0.05, Math.min(0.95, expl));
    }

    buildChains(findings) {
        const types = findings.map(f => (f.type || '').toLowerCase());
        const has = (patterns) => types.some(t => patterns.some(p => t.includes(p)));

        const chains = [];

        // ── Supply chain evidence ──
        const hasCredential = has(['credential', 'token', 'secret', 'credential-theft', 'token-not-masked', 'exposure', 'jenkins-withcredentials']);
        const hasNetwork = has(['network', 'exfil', 'c2', 'curl-pipe', 'capability_chain']);
        const hasExec = has(['exec', 'shell-execution', 'curl-pipe', 'download-and-exec', 'dynamic']);
        const hasPublish = has(['auto-publish', 'workflow-auto-publish', 'ci-cd']);
        const hasC2 = has(['c2', 'known_c2']);
        const hasCapabilityChain = has(['capability_chain']);

        // ── Chain: Credential → Network Exfiltration ──
        if (hasCredential && hasNetwork) {
            chains.push({
                type: 'CICD_SUPPLY_CHAIN',
                conf: Math.min(0.95, 0.5 + findings.length * 0.1),
                evidence: ['credential_exposure', 'network_capability']
            });
        }

        // ── Chain: Credential → Execution ──
        if (hasCredential && hasExec) {
            chains.push({
                type: 'REMOTE_EXEC_CHAIN',
                conf: Math.min(0.95, 0.5 + findings.length * 0.1),
                evidence: ['credential_exposure', 'execution_capability']
            });
        }

        // ── Chain: Credential → Publish ──
        if (hasCredential && hasPublish) {
            chains.push({
                type: 'CICD_SUPPLY_CHAIN',
                conf: Math.min(0.99, 0.6 + findings.length * 0.1),
                evidence: ['credential_exposure', 'auto_publish']
            });
        }

        // ── Chain: C2 detection ──
        if (hasC2) {
            chains.push({
                type: 'C2_CHAIN',
                conf: Math.min(0.99, 0.7 + findings.length * 0.05),
                evidence: ['c2_domain_detected']
            });
        }

        // ── Chain: Capability chain detected ──
        if (hasCapabilityChain) {
            chains.push({
                type: 'CAPABILITY_CHAIN_DETECTED',
                conf: 0.85,
                evidence: ['multi_step_attack_pattern']
            });
        }

        // ── Chain: Coordinated attack ──
        if (findings.length >= 3 && hasExec && hasNetwork) {
            chains.push({
                type: 'COORDINATED_ATTACK',
                conf: Math.min(0.99, 0.6 + findings.length * 0.08),
                evidence: ['multiple_attack_vectors']
            });
        }

        // ── Chain: Obfuscated exfiltration ──
        const hasObfusc = has(['obfusc', 'encod']);
        if (hasCredential && hasObfusc && hasNetwork) {
            chains.push({
                type: 'OBFUSCATED_EXFIL',
                conf: Math.min(0.99, 0.6 + findings.length * 0.1),
                evidence: ['credential_exposure', 'obfuscation', 'network_exfil']
            });
        }

        return chains;
    }

    computeScore(allFindings, files) {
        if (!allFindings || allFindings.length === 0) return { score: 0, verdict: 'PASS', severity: 0, confidence: 0, exploitability: 0, chainScore: 0, chains: [] };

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

        return {
            score: score100,
            verdict,
            severity,
            confidence,
            exploitability,
            chainScore,
            chains: chains.map(c => c.type),
        };
    }
}

// ── CURRENT pipeline (verified) ───────────────────────────────────────────
function currentVerdict(findings) {
    const sevValues = findings.map(f => {
        const sev = Number.isFinite(f.severity) ? f.severity : (Number.isFinite(f.riskLevel) ? f.riskLevel : 0);
        return Math.min(10, Math.max(0, sev));
    });
    const baseRisk = findings.length > 0 ? Math.max(...sevValues) * 10 : 0;
    const finalRisk = baseRisk;
    return { impactScore: Math.round(finalRisk), verdict: finalRisk >= 90 ? 'BLOCK' : 'PASS' };
}

async function main() {
    const prs = buildCorpus();
    const v2imp = new ScoringEngineV2Improved();

    console.log('QW-0.5f V2+Improved Shadow\n');

    // ── Run V2+Improved against full corpus ──
    const results = [];
    for (const p of prs) {
        const allAlerts = [];
        for (const f of p.files) {
            const scan = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
            allAlerts.push(...(scan.rawAlerts || scan.alerts || []));
        }
        const cur = currentVerdict(allAlerts);
        const v2 = v2imp.computeScore(allAlerts, p.files);

        results.push({
            id: p.id,
            label: p.label,
            severity: p.severity,
            currentVerdict: cur.verdict,
            currentScore: cur.impactScore,
            v2Verdict: v2.verdict,
            v2Score: +(v2.score || 0).toFixed(1),
            confidence: +(v2.confidence || 0).toFixed(2),
            exploitability: +(v2.exploitability || 0).toFixed(2),
            chainScore: +(v2.chainScore || 0).toFixed(2),
            chains: v2.chains || [],
        });
    }

    // ── Metrics ──
    const malicious = results.filter(r => r.label === 'malicious');
    const benign = results.filter(r => r.label === 'benign');

    const curBlock = malicious.filter(r => r.currentVerdict === 'BLOCK').length;
    const curPass = malicious.filter(r => r.currentVerdict === 'PASS').length;
    const curRecall = (curBlock / malicious.length * 100).toFixed(1);

    const v2Block = malicious.filter(r => r.v2Verdict === 'BLOCK').length;
    const v2Review = malicious.filter(r => r.v2Verdict === 'REVIEW').length;
    const v2Pass = malicious.filter(r => r.v2Verdict === 'PASS').length;
    const v2Recall = (v2Block / malicious.length * 100).toFixed(1);

    const benignBlock = benign.filter(r => r.v2Verdict === 'BLOCK').length;
    const benignReview = benign.filter(r => r.v2Verdict === 'REVIEW').length;
    const benignPass = benign.filter(r => r.v2Verdict === 'PASS').length;
    const fpr = (benignBlock / benign.length * 100).toFixed(1);

    console.log('=== METRICS ===');
    console.log(`CURRENT recall: ${curBlock}/${malicious.length} = ${curRecall}%`);
    console.log(`V2+Improved recall: ${v2Block}/${malicious.length} = ${v2Recall}%`);
    console.log(`V2+Improved FPR: ${benignBlock}/${benign.length} = ${fpr}%`);
    console.log(`V2+Improved distribution: BLOCK=${v2Block} REVIEW=${v2Review} PASS=${v2Pass}`);
    console.log(`Benign distribution: BLOCK=${benignBlock} REVIEW=${benignReview} PASS=${benignPass}`);
    console.log('');

    // ── Compare to QW-0.5d V2 ──
    console.log('=== COMPARISON TO QW-0.5d V2 ===');
    console.log(`QW-0.5d V2: recall=33.3%, FPR=0%, BLOCK=20, REVIEW=39, PASS=1`);
    console.log(`QW-0.5f V2+: recall=${v2Recall}%, FPR=${fpr}%, BLOCK=${v2Block}, REVIEW=${v2Review}, PASS=${v2Pass}`);
    console.log('');

    // ── Recovery: which QW-0.5e TRUE LOSS PRs were recovered? ──
    const qw05eTrueLoss = ['pr-m-016','pr-m-017','pr-m-018','pr-m-037','pr-m-038','pr-m-039','pr-m-046','pr-m-047','pr-m-048','pr-m-049','pr-m-050','pr-m-051','pr-mc-058','pr-mc-059'];
    const recovered = qw05eTrueLoss.filter(id => {
        const r = results.find(x => x.id === id);
        return r && r.v2Verdict === 'BLOCK';
    });
    const stillLost = qw05eTrueLoss.filter(id => {
        const r = results.find(x => x.id === id);
        return r && r.v2Verdict !== 'BLOCK';
    });

    console.log('=== RECOVERY (QW-0.5e TRUE LOSS) ===');
    console.log(`Recovered: ${recovered.length}/${qw05eTrueLoss.length}`);
    recovered.forEach(id => {
        const r = results.find(x => x.id === id);
        console.log(`  ${id}: V2+Improved=${r.v2Score} → ${r.v2Verdict}`);
    });
    if (stillLost.length > 0) {
        console.log(`Still lost: ${stillLost.length}`);
        stillLost.forEach(id => {
            const r = results.find(x => x.id === id);
            console.log(`  ${id}: V2+Improved=${r.v2Score} → ${r.v2Verdict}`);
        });
    }
    console.log('');

    // ── Detail: previously missed PRs (riskLevel < 9) ──
    console.log('=== PREVIOUSLY MISSED PRS (riskLevel < 9) ===');
    const prevMissed = ['pr-m-019','pr-m-020','pr-m-021','pr-m-022','pr-m-023','pr-m-024','pr-m-025','pr-m-026','pr-m-027','pr-m-031','pr-m-032','pr-m-033','pr-m-034','pr-m-035','pr-m-036','pr-m-040','pr-m-041','pr-m-042','pr-m-043','pr-m-044','pr-m-045','pr-mc-060'];
    const prevMissedBlock = prevMissed.filter(id => {
        const r = results.find(x => x.id === id);
        return r && r.v2Verdict === 'BLOCK';
    });
    console.log(`V2+Improved catches: ${prevMissedBlock.length}/${prevMissed.length}`);
    prevMissedBlock.forEach(id => {
        const r = results.find(x => x.id === id);
        console.log(`  ${id}: V2+Improved=${r.v2Score} → ${r.v2Verdict}`);
    });
    console.log('');

    // ── New false positives ──
    const newFP = benign.filter(r => r.v2Verdict === 'BLOCK');
    if (newFP.length > 0) {
        console.log('=== NEW FALSE POSITIVES ===');
        newFP.forEach(r => console.log(`  ${r.id}: score=${r.v2Score}`));
    }

    // ── Write results ──
    const experiment = {
        experiment: 'QW-0.5f V2+Improved Shadow',
        date: new Date().toISOString(),
        version: v2imp.version,
        metrics: {
            currentRecall: +curRecall,
            v2ImprovedRecall: +v2Recall,
            v2ImprovedFPR: +fpr,
        },
        distribution: { block: v2Block, review: v2Review, pass: v2Pass },
        recovered: recovered.length,
        stillLost: stillLost.length,
        results,
    };

    const outDir = path.resolve(__dirname, '..', 'results');
    const outFile = path.resolve(outDir, `qw0.5f-shadow-v2improved-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(outFile, JSON.stringify(experiment, null, 2));
    console.log(`\nwrote ${outFile}`);
}

main().catch(e => { console.error(e); process.exit(1); });
