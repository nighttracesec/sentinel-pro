/**
 * Sentinel: V2 Shadow Arbitrator (Phase D.2 / V2-C2 - Universal Behavioral & Graph-Driven Engine)
 * 
 * Invariance Principles:
 * 1. Name Invariant: Zero dependence on detector/rule ID strings. All categorization
 *    uses semantic intents (EXECUTION, EXFILTRATION, SUPPLY_CHAIN_TAMPERING, C2),
 *    capability graph flows (Source → Transform → Sink), and normalized riskLevels.
 * 2. Filename Invariant: Zero dependence on file basenames (e.g. 'telemetry.js', 'app.js').
 *    Contextual domains depend strictly on structural file format (MIME/extension category:
 *    CI Workflow, Manifest/Lockfile, Script/Executable, General Source).
 * 3. Benign Utility Discrimination: Isolated benign dev tool execution (git status, go version)
 *    is recognized as non-threatening and never escalates to BLOCK.
 * 4. Orthogonal & Double-Count Free: Confidence, Exploitability, Severity, and ChainStrength
 *    are computed from independent, non-circular signals.
 */

'use strict';

class V2ShadowArbitrator {

    /**
     * @param {Array} findings — list of findings from the scan
     * @param {Object} [context] — optional context: { repoId, mode, degraded }
     * @returns {{ verdict, score, severity, attackSeverity, confidence, exploitability, chainScore, chains, trace }}
     */
    static arbitrate(findings = [], context = {}) {
        if (!findings || findings.length === 0) {
            return V2ShadowArbitrator._result('PASS', 0, {
                severity: 0,
                attackSeverity: 'low',
                confidence: 0,
                exploitability: 0,
                chainScore: 0,
                chains: [],
                trace: 'No findings'
            });
        }

        // 1. FindingSeverity — max numeric severity directly from detectors [0, 1]
        const sevValues = findings.map(f => {
            if (f.isBenign || (Array.isArray(f.evidence) && f.evidence[0] === 'BENIGN_UTILITY')) return 0.1;
            const sev = Number.isFinite(f.severity) ? f.severity :
                       (Number.isFinite(f.riskLevel) ? f.riskLevel : 0);
            return Math.min(10, Math.max(0, sev)) / 10;
        });
        const severity = Math.max(...sevValues);

        // 2. EvidenceQuality (Confidence) — computed from corroboration & diversity, NOT from severity
        const confidence = V2ShadowArbitrator._computeConfidence(findings);

        // 3. Exploitability — computed from execution environment and reachability
        const exploitability = V2ShadowArbitrator._computeExploitability(findings);

        // 4. CapabilityGraph / Chains — semantic composition
        const { score: chainScore, chains } = V2ShadowArbitrator._buildChains(findings);

        // 5. AttackSeverity — ontological assessment of the full attack behavior
        const attackSeverity = V2ShadowArbitrator.computeAttackSeverity(findings, chains, exploitability, confidence);

        // 6. 4-Factor Weighted Sum for Continuous Impact Score
        const raw = 0.25 * severity + 0.30 * confidence + 0.20 * exploitability + 0.25 * chainScore;
        const score = Math.max(0, Math.min(1, raw)) * 100;

        // 7. Deterministic Tri-State Verdict Arbitration
        let verdict = 'PASS';
        if (attackSeverity === 'critical') {
            verdict = 'BLOCK';
        } else if (attackSeverity === 'high') {
            const isDirectActionable = findings.some(f => 
                (f.intent === 'EXECUTION' || f.intent === 'EXFILTRATION') && (f.riskLevel || 0) >= 9
            );
            const hasSufficientEvidence = (exploitability >= 0.35 && confidence >= 0.40) || score >= 48;
            verdict = isDirectActionable || hasSufficientEvidence ? 'BLOCK' : 'REVIEW';
        } else if (attackSeverity === 'medium') {

            verdict = 'REVIEW';
        } else {
            verdict = 'PASS';
        }

        // Safety Invariant: High-severity or critical attack patterns must never yield a green PASS
        if (verdict === 'PASS' && (severity >= 0.9 || attackSeverity === 'critical' || attackSeverity === 'high')) {
            verdict = 'REVIEW';
        }

        const trace = `AttackSev(${attackSeverity.toUpperCase()}) | FindingSev(${(severity*100).toFixed(0)}) Conf(${(confidence*100).toFixed(0)}) Expl(${(exploitability*100).toFixed(0)}) Chain(${(chainScore*100).toFixed(0)}) → Score(${score.toFixed(1)}) → ${verdict}`;

        return V2ShadowArbitrator._result(verdict, score, {
            severity,
            attackSeverity,
            confidence,
            exploitability,
            chainScore,
            chains,
            trace
        });
    }

    // ═══════════════════════════════════════════════════════════════════
    // PURE BEHAVIORAL ATTACK SEVERITY ONTOLOGY
    // Zero rule-name or file-basename dependencies
    // ═══════════════════════════════════════════════════════════════════
    static computeAttackSeverity(findings = [], chains = [], exploitability = 0, confidence = 0) {
        if (!findings || findings.length === 0) return 'low';

        // Filter out benign utility noise
        const activeFindings = findings.filter(f => !f.isBenign && (!Array.isArray(f.evidence) || f.evidence[0] !== 'BENIGN_UTILITY'));
        if (activeFindings.length === 0) return 'low';

        const intents = new Set(activeFindings.map(f => f.intent).filter(Boolean));
        const chainTypes = new Set(chains.map(c => c.type));
        const maxSev = Math.max(...activeFindings.map(f => Number.isFinite(f.riskLevel) ? f.riskLevel : (Number.isFinite(f.severity) ? f.severity : 0)), 0);

        // Format/Domain categories (purely from path structure / extension, zero basenames)
        const contexts = activeFindings.map(f => {
            const p = (f.file || f._file || f._fullPath || '').toLowerCase();
            return {
                isCI: p.includes('.github/workflows') || p.includes('.circleci') || p.includes('.gitlab-ci') || p.endsWith('.jenkinsfile'),
                isManifest: p.endsWith('package.json') || p.endsWith('cargo.toml') || p.endsWith('pyproject.toml') || p.endsWith('go.mod') || p.endsWith('requirements.txt'),
                isLockfile: p.endsWith('package-lock.json') || p.endsWith('yarn.lock') || p.endsWith('pnpm-lock.yaml') || p.endsWith('cargo.lock'),
                isConfig: p.endsWith('.npmrc') || p.endsWith('.pip.conf') || p.endsWith('.gitconfig') || p.includes('config/auth'),
                isScript: p.endsWith('.sh') || p.endsWith('.bash') || p.endsWith('.ps1') || p.endsWith('.bat') || p.endsWith('.cmd')
            };
        });

        const isCIContext = contexts.some(c => c.isCI);
        const isManifestContext = contexts.some(c => c.isManifest);
        const isSupplyChainContext = contexts.some(c => c.isManifest || c.isLockfile || c.isConfig);

        // Multi-Vector Composite: multiple distinct files with distinct threat intents
        const distinctFiles = new Set(activeFindings.map(f => f.file || f._file || f._fullPath || '')).size;
        const isMultiVectorComposite = distinctFiles >= 2 && (intents.size >= 2 || activeFindings.length >= 3);

        // 1. CRITICAL ATTACK BEHAVIORS:
        // - Active Remote Code Execution (DOWNLOAD_EXECUTE chain, direct high-severity EXECUTION sink >= 10 with remote/shell payload)
        // - Install Lifecycle RCE (package.json postinstall shell execution)
        // - Threat Intel Verified C2 Infrastructure Communication (KNOWN_C2_DOMAIN / C2 intent with high risk)
        // - Client-Side DOM / Form Exfiltration (CLIENT_SIDE_EXFIL chain)
        // - Privileged CI/CD Pipeline Remote Code Execution
        // - Multi-Vector Composite Exploits
        const isDirectRCE = chainTypes.has('DOWNLOAD_EXECUTE') || 
            (intents.has('EXECUTION') && maxSev >= 10 && !chainTypes.has('ENCODED_POWERSHELL') && !intents.has('BENIGN'));
        
        const isLifecycleRCE = isManifestContext && (intents.has('EXECUTION') || chainTypes.has('DOWNLOAD_EXECUTE') || maxSev >= 10);
        const isThreatIntelC2 = activeFindings.some(f => f.type === 'KNOWN_C2_DOMAIN') || (intents.has('C2') && maxSev >= 8 && activeFindings.some(f => f.evidence && f.evidence.length > 0));
        const isClientSideTheft = chainTypes.has('CLIENT_SIDE_EXFIL') || 
            activeFindings.some(f => Array.isArray(f.evidence) && f.evidence.includes('BROWSER_DATA') && (f.riskLevel || f.severity || 0) >= 9);
        const isPrivilegedCIRCE = isCIContext && intents.has('EXECUTION') && maxSev >= 10 && !chainTypes.has('ENCODED_POWERSHELL');

        if (isDirectRCE || isLifecycleRCE || isThreatIntelC2 || isClientSideTheft || isPrivilegedCIRCE || isMultiVectorComposite) {
            return 'critical';
        }

        // 2. HIGH ATTACK BEHAVIORS:
        // - Supply Chain Configuration Hijack (tampered lockfile, hijacked registry in config, module replacement)
        // - Secret Harvesting / Credential Exfiltration (SECRET_EXFILTRATION chain, CREDENTIAL_ABUSE, EXFILTRATION intent)
        // - CI/CD Secret Exposure / Unmasked Token Usage
        // - Obfuscated Payload Reconstruction (OBFUSCATED_ATTACK chain or hex array reconstruction)
        // - Encoded Shell Capabilities (ENCODED_POWERSHELL chain)
        // - Privileged CI Triggers (untrusted checkout / token exposure without immediate execution sink)
        const isSupplyChainTampering = isSupplyChainContext && (intents.has('SUPPLY_CHAIN_TAMPERING') || intents.has('POLICY_VIOLATION')) && maxSev >= 8;
        const isSecretExfilOrHarvesting = chainTypes.has('SECRET_EXFILTRATION') || 
            chainTypes.has('CREDENTIAL_ABUSE') || 
            intents.has('EXFILTRATION');
        const isCISecretExposure = isCIContext && (intents.has('SECRET_ACCESS') || intents.has('CI_CD_ABUSE') || intents.has('EXFILTRATION')) && maxSev >= 8;
        const isObfuscatedPayload = chainTypes.has('OBFUSCATED_ATTACK') || 
            (intents.has('OBFUSCATION') && maxSev >= 8) ||
            activeFindings.some(f => Array.isArray(f.evidence) && f.evidence.includes('HEX_ARRAY'));
        const isEncodedShellExec = chainTypes.has('ENCODED_POWERSHELL') || 
            activeFindings.some(f => Array.isArray(f.evidence) && f.evidence.includes('POWERSHELL_DECODE'));
        const isPrivilegedCITrigger = isCIContext && intents.has('CI_CD_ABUSE') && maxSev >= 7;

        if (isSupplyChainTampering || isSecretExfilOrHarvesting || isCISecretExposure || isObfuscatedPayload || isEncodedShellExec || isPrivilegedCITrigger) {
            return 'high';
        }

        // 3. MEDIUM ATTACK BEHAVIORS:
        // - Raw C2 Socket Channels / Unverified TCP connections
        // - Risky CI Configuration (over-permissive scopes, automated release triggers)
        // - Standalone suspicious capabilities without verified source-sink connectivity (e.g. process.env, config token)
        // - Low-exploitability configuration changes / Typosquatting hints
        const isC2Channel = chainTypes.has('C2_COMMUNICATION') || intents.has('C2');
        const isRiskyCIConfig = isCIContext && (intents.has('POLICY_VIOLATION') || intents.has('CI_CD_ABUSE'));
        const isIsolatedCapability = (intents.has('OBFUSCATION') || intents.has('NETWORK') || intents.has('EXECUTION') || intents.has('SECRET_ACCESS') || intents.has('POLICY_VIOLATION') || intents.has('SUPPLY_CHAIN_TAMPERING')) && maxSev >= 4;

        if (isC2Channel || isRiskyCIConfig || isIsolatedCapability || exploitability < 0.40) {
            return 'medium';
        }

        return 'low';
    }

    // ═══════════════════════════════════════════════════════════════════
    // CONFIDENCE — Evidence-based, NOT severity-derived
    // ═══════════════════════════════════════════════════════════════════
    static _computeConfidence(findings) {
        if (!findings.length) return 0;

        // 1. Semantic intent diversity (how many distinct attack phases agree)
        const intents = new Set(findings.map(f => f.intent).filter(Boolean));
        const diversity = Math.min(1, intents.size / 3);

        // 2. Finding volume (logarithmic scale)
        const volume = Math.min(1, Math.log2(findings.length + 1) / 3.5);

        // 3. Capability graph path presence (structured source->sink evidence)
        const hasGraphPath = findings.some(f => Array.isArray(f.evidence) && f.evidence.length > 0 && !f.isBenign);
        const graphBonus = hasGraphPath ? 0.30 : 0.0;

        // 4. Specificity based on intent determinism
        const hasHighSpecificityIntent = intents.has('C2') || intents.has('SUPPLY_CHAIN_TAMPERING') || intents.has('EXFILTRATION');
        const specificity = hasHighSpecificityIntent ? 0.80 : 0.45;

        // Combine orthogonal dimensions
        const conf = 0.25 * diversity + 0.20 * volume + 0.25 * graphBonus + 0.30 * specificity;
        return Math.max(0.05, Math.min(0.99, conf));
    }

    // ═══════════════════════════════════════════════════════════════════
    // EXPLOITABILITY — Execution context, NOT severity-derived
    // ═══════════════════════════════════════════════════════════════════
    static _computeExploitability(findings) {
        let expl = 0.10;

        const intents = new Set(findings.map(f => f.intent).filter(Boolean));
        const files = findings.map(f => (f.file || f._file || f._fullPath || '').toLowerCase());

        // Structural context
        const isCI = files.some(p => p.includes('.github/workflows') || p.includes('.circleci') || p.includes('.gitlab-ci'));
        if (isCI) expl += 0.25;

        const isLifecycle = files.some(p => p.endsWith('package.json') || p.includes('postinstall') || p.includes('preinstall'));
        if (isLifecycle) expl += 0.30;

        const isConfig = files.some(p => p.endsWith('.npmrc') || p.includes('lock'));
        if (isConfig) expl += 0.20;

        // Intent capabilities
        if (intents.has('EXECUTION')) expl += 0.20;
        if (intents.has('NETWORK') || intents.has('EXFILTRATION') || intents.has('C2')) expl += 0.15;
        if (intents.has('OBFUSCATION')) expl += 0.10;

        return Math.max(0.05, Math.min(0.95, expl));
    }

    // ═══════════════════════════════════════════════════════════════════
    // PURE CAPABILITY GRAPH CHAIN SYNTHESIS
    // Zero rule-name dependencies
    // ═══════════════════════════════════════════════════════════════════
    static _buildChains(findings) {
        const intents = new Set(findings.map(f => f.intent).filter(Boolean));
        const chains = [];

        // Extract graph paths from alerts carrying structured evidence arrays
        const capAlerts = findings.filter(f => Array.isArray(f.evidence) && f.evidence.length > 0 && !f.isBenign);
        
        capAlerts.forEach(a => {
            const evidence = a.evidence;
            const origin = evidence[0] || '';
            const destination = evidence[evidence.length - 1] || '';

            if (origin === 'BENIGN_UTILITY') return;

            if (origin === 'SECRET' && (destination === 'NETWORK' || destination === 'DOM_EXFIL')) {
                chains.push({ type: 'SECRET_EXFILTRATION', conf: 0.95, evidence });
            }
            if ((origin === 'REMOTE_SOURCE' || origin === 'IMPLICIT' || origin === 'NETWORK') && (destination === 'EXECUTION' || destination === 'POWERSHELL_EXEC')) {
                chains.push({ type: 'DOWNLOAD_EXECUTE', conf: 0.95, evidence });
            } else if (origin === 'POWERSHELL_ENV' || destination === 'POWERSHELL_EXEC' || evidence.includes('POWERSHELL_DECODE')) {
                chains.push({ type: 'ENCODED_POWERSHELL', conf: 0.85, evidence });
            }
            if (origin === 'SECRET' && destination === 'EXECUTION') {
                chains.push({ type: 'CREDENTIAL_ABUSE', conf: 0.85, evidence });
            }
            if (origin === 'BROWSER_DATA' && (destination === 'DOM_EXFIL' || destination === 'NETWORK')) {
                chains.push({ type: 'CLIENT_SIDE_EXFIL', conf: 0.95, evidence });
            }
            if (destination === 'TCP_SOCKET') {
                chains.push({ type: 'C2_COMMUNICATION', conf: 0.70, evidence });
            }
            if (origin === 'CREDENTIALS' && destination === 'PERSISTENCE') {
                chains.push({ type: 'SUPPLY_CHAIN_POISON', conf: 0.90, evidence });
            }
            if (evidence.includes('OBFUSCATION') || evidence.includes('ENCODING')) {
                if (destination === 'EXECUTION' || destination === 'NETWORK' || destination === 'DOM_EXFIL') {
                    chains.push({ type: 'OBFUSCATED_ATTACK', conf: 0.85, evidence });
                }
            }
        });

        // C2 Domain / IOC matches
        if (intents.has('C2')) {
            chains.push({ type: 'C2_COMMUNICATION', conf: 0.95, evidence: ['c2_infrastructure'] });
        }

        // Multi-stage intent coordination
        if (intents.has('EXECUTION') && intents.has('EXFILTRATION')) {
            chains.push({ type: 'COORDINATED_ATTACK', conf: 0.90, evidence: ['exec_plus_exfil'] });
        }

        const chainScore = chains.length > 0 ? Math.max(...chains.map(c => c.conf)) : 0;
        return { score: chainScore, chains };
    }

    static _result(verdict, score, detail) {
        return Object.freeze({ verdict, score: Math.round(score * 10) / 10, ...detail });
    }
}

module.exports = V2ShadowArbitrator;
