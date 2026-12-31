'use strict';

/**
 * EvidenceDecision — Arbitrates evidence into a final verdict.
 *
 * Separates:
 *   1. Capability Presence (has the code GOT the capability?)
 *   2. Causal Evidence    (does data actually FLOW through the capability?)
 *   3. Behavioral Intent  (is that flow MALICIOUS or LEGITIMATE?)
 *   4. Activation Context (does execution timing amplify risk?)
 *   5. Package Persona    (does the package type set expectations?)
 *
 * Output:
 *   { evidenceClass, intent, confidence, risk, verdict, reasons, provenance }
 *
 * Part of Sentinel Detection Engine. No product-specific imports.
 */

const BLOCK_THRESHOLD = 7;
const REVIEW_THRESHOLD = 4;
const CONFIDENCE_THRESHOLD = 0.5;

// ── Evidence Classes ─────────────────────────────────────

const EVIDENCE_CLASSES = {
    NONE:             'NONE',
    PRESENCE:         'PRESENCE',
    CAUSAL_WEAK:      'CAUSAL_WEAK',
    CAUSAL_STRONG:    'CAUSAL_STRONG',
    MALICIOUS_INTENT: 'MALICIOUS_INTENT',
    VULNERABILITY_INTELLIGENCE: 'VULNERABILITY_INTELLIGENCE'
};

// ── Intent Categories ────────────────────────────────────

const INTENT = {
    UNKNOWN:            'UNKNOWN',
    LEGITIMATE:         'LEGITIMATE',
    SUSPICIOUS:         'SUSPICIOUS',
    MALICIOUS:          'MALICIOUS',
    BENIGN_BEHAVIOR:    'BENIGN_BEHAVIOR'
};

// ── Legitimate Behavior Patterns ─────────────────────────
// Source → Sink combos that are normal for the package type.

const LEGITIMATE_BEHAVIORS = {
    SERVER: [
        { source: 'NETWORK_INPUT', sink: 'NETWORK' },
        { source: 'SYSTEM',        sink: 'NETWORK' },
        { source: 'FILESYSTEM',    sink: 'NETWORK' }
    ],
    CLIENT: [
        { source: 'NETWORK_INPUT', sink: 'NETWORK' },
        { source: 'USER_INPUT',    sink: 'NETWORK' },
        { source: 'SYSTEM',        sink: 'NETWORK' }
    ],
    CLI: [
        { source: 'USER_INPUT',    sink: 'EXECUTION' },
        { source: 'FILESYSTEM',    sink: 'EXECUTION' },
        { source: 'SYSTEM',        sink: 'EXECUTION' }
    ],
    BUNDLED: [
        { source: 'FILESYSTEM',    sink: 'FILESYSTEM_WRITE' }
    ],
    LIBRARY: [
        { source: 'FILESYSTEM',    sink: 'EXECUTION' },
        { source: 'FILESYSTEM',    sink: 'FILESYSTEM_WRITE' }
    ],
    MANIFEST: [
        { source: 'SYSTEM',        sink: 'NETWORK' },
        { source: 'FILESYSTEM',    sink: 'EXECUTION' }
    ]
};

// ── Malicious Behavior Patterns ──────────────────────────
// Source → Sink combos that indicate hostile behavior.

const MALICIOUS_BEHAVIORS = {
    EXFILTRATION: [
        { source: 'SECRET',        sink: 'NETWORK' },
        { source: 'CREDENTIAL',    sink: 'NETWORK' },
        { source: 'BROWSER_DATA',  sink: 'NETWORK' }
    ],
    COMMAND_INJECTION: [
        { source: 'NETWORK_INPUT', sink: 'EXECUTION' },
        { source: 'NETWORK_INPUT', sink: 'EVAL' },
        { source: 'REMOTE_SOURCE', sink: 'EXECUTION' },
        { source: 'REMOTE_SOURCE', sink: 'EVAL' }
    ],
    PROTOTYPE_ABUSE: [
        { source: 'PROTOTYPE',     sink: 'EXECUTION' },
        { source: 'PROTOTYPE',     sink: 'EVAL' },
        { source: 'PROTOTYPE',     sink: 'NETWORK' }
    ],
    OBFUSCATED_EXEC: [
        { source: 'OBFUSCATED_CODE', sink: 'EXECUTION' },
        { source: 'OBFUSCATED_CODE', sink: 'EVAL' }
    ],
    CREDENTIAL_THEFT: [
        { source: 'SECRET',        sink: 'NETWORK' },
        { source: 'CREDENTIAL',    sink: 'NETWORK' }
    ],
    FILE_DESTRUCTION: [
        { source: 'SECRET',        sink: 'FILESYSTEM_WRITE' }
    ]
};

// ── Activation Risk Modifiers ────────────────────────────

const ACTIVATION_MODIFIERS = {
    INSTALL:     1.0,
    ENTRYPOINT:  0.8,
    USER_RUNTIME: 0.3,
    CLI:         0.2,
    UNREACHABLE: 0.0,
    UNKNOWN:     0.1
};

// ── Persona Risk Modifiers ───────────────────────────────

const PERSONA_RISK = {
    SERVER:   0.3,
    CLIENT:   0.3,
    CLI:      0.1,
    LIBRARY:  0.2,
    BUNDLED:  0.1,
    MANIFEST: 0.4,
    CONFIG:   0.1,
    TEST:     0.0,
    DOCS:     0.0,
    UNKNOWN:  0.2
};

class EvidenceDecision {

    /**
     * @param {Object} input
     * @param {Array}  input.evidencePaths         - EvidenceGraph paths
     * @param {Array}  input.capabilityFindings     - CapabilityGraph paths
     * @param {Object} input.dependencyEvidence     - DependencyClosure findings
     * @param {Array}  input.vulnerabilityFindings  - VulnerabilityIntel findings
     * @param {Object} input.threatIntel            - ThreatIntel V2 result
     * @param {Object} input.nativeArtifact         - NativeArtifact result
     * @param {Object} input.supplyChainIdentity    - SupplyChainIdentity result
     * @param {Object} input.prototypePollution     - PrototypePollution result
     * @param {string} input.activationContext      - INSTALL, ENTRYPOINT, USER_RUNTIME, etc.
     * @param {string} input.packagePersona         - SERVER, CLIENT, CLI, LIBRARY, etc.
     * @param {string} input.filename               - Filename for context
     * @param {string} input.content                - File content for context
     */
    static arbitrate(input) {
        const {
            evidencePaths = [],
            capabilityFindings = [],
            activationContext = 'UNKNOWN',
            packagePersona = 'UNKNOWN',
            dependencyEvidence = null,
            vulnerabilityFindings = null,
            legacyVerdict = null,
            filename = 'unknown',
            content = '',
            threatIntel = null,
            nativeArtifact = null,
            supplyChainIdentity = null,
            prototypePollution = null
        } = input;

        // Step 0: Extract all channel evidence
        const depEvidence = this._extractDependencyEvidence(dependencyEvidence);
        const tiEvidence = this._extractThreatIntelEvidence(threatIntel);
        const naEvidence = this._extractNativeArtifactEvidence(nativeArtifact);
        const sciEvidence = this._extractSupplyChainIdentityEvidence(supplyChainIdentity);
        const ppEvidence = this._extractPrototypePollutionEvidence(prototypePollution);

        // Step 1: Classify evidence strength
        const evidenceClass = this._classifyEvidenceStrength(evidencePaths, capabilityFindings, depEvidence, vulnerabilityFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        // Step 2: Determine intent
        const intent = this._determineIntent(evidencePaths, capabilityFindings, packagePersona, filename, content, depEvidence, vulnerabilityFindings, tiEvidence, ppEvidence);

        // Step 3: Compute confidence
        const confidence = this._computeConfidence(evidenceClass, intent, evidencePaths, activationContext, packagePersona, depEvidence, vulnerabilityFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        // Step 4: Compute risk
        const risk = this._computeRisk(evidenceClass, intent, confidence, activationContext, packagePersona, evidencePaths, depEvidence, vulnerabilityFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        // Step 5: Determine verdict
        const verdict = this._determineVerdict(evidenceClass, intent, risk, confidence, activationContext, vulnerabilityFindings, legacyVerdict, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        // Step 6: Build reasons
        const reasons = this._buildReasons(evidenceClass, intent, risk, confidence, activationContext, packagePersona, evidencePaths, depEvidence, vulnerabilityFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        // Step 7: Build provenance
        const provenance = this._buildProvenance(evidencePaths, capabilityFindings, activationContext, packagePersona, depEvidence, vulnerabilityFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence);

        return {
            evidenceClass,
            intent,
            confidence,
            risk,
            verdict,
            reasons,
            provenance
        };
    }

    // ── Step 0: Extract Dependency Evidence ────────────────

    static _extractDependencyEvidence(dep) {
        if (!dep) return { suspicious: [], malicious: [], hasSuspicious: false, hasMalicious: false };
        const suspicious = dep.suspiciousPackages || [];
        // TYPOSQUATTING is suspicious (REVIEW), not malicious (BLOCK).
        // Only truly confirmed malicious signals (KNOWN_MALICIOUS, OBFUSCATED, NETWORK_EXFIL)
        // classify as malicious. TYPOSQUAT alone needs behavioral corroboration to escalate.
        const malicious = suspicious.filter(s =>
            s.reasons && s.reasons.some(r =>
                r.includes('KNOWN_MALICIOUS') ||
                r.includes('OBFUSCATED') || r.includes('NETWORK_EXFIL')
            )
        );
        return {
            suspicious,
            malicious,
            hasSuspicious: suspicious.length > 0,
            hasMalicious: malicious.length > 0,
            suspiciousCount: suspicious.length,
            maliciousCount: malicious.length
        };
    }

    // ── Extract ThreatIntel Evidence ──────────────────────

    static _extractThreatIntelEvidence(ti) {
        if (!ti) return { hasMatches: false, matches: [], severity: null, confidence: 0 };
        const matches = ti.getMatches ? ti.getMatches() : (ti.matches || []);
        return {
            hasMatches: matches.length > 0,
            matches: matches,
            severity: matches.length > 0 ? matches[0].severity : null,
            confidence: matches.length > 0 ? matches[0].confidence : 0
        };
    }

    // ── Extract Native Artifact Evidence ──────────────────

    static _extractNativeArtifactEvidence(na) {
        if (!na) return { isNative: false, severity: null, indicators: null };
        return {
            isNative: true,
            severity: na.severity || null,
            indicators: na.indicators || null,
            format: na.format || null
        };
    }

    // ── Extract Supply-Chain Identity Evidence ────────────

    static _extractSupplyChainIdentityEvidence(sci) {
        if (!sci) return { hasAnomaly: false, compositeScore: 0, signals: null };
        return {
            hasAnomaly: sci.compositeScore >= 0.2,
            compositeScore: sci.compositeScore || 0,
            signals: sci.signals || null,
            verdict: sci.verdict || 'PASS'
        };
    }

    // ── Extract Prototype Pollution Evidence ──────────────

    static _extractPrototypePollutionEvidence(pp) {
        if (!pp) return { hasSink: false, hasUserControlled: false, hasCausalPath: false };
        return {
            hasSink: pp.sinks && pp.sinks.length > 0,
            hasUserControlled: pp.sources && pp.sources.userControlled && pp.sources.userControlled.length > 0,
            hasCausalPath: pp.hasCausalPath || false,
            severity: pp.severity || null,
            verdict: pp.verdict || 'PASS'
        };
    }

    // ── Step 1: Evidence Strength ─────────────────────────

    static _classifyEvidenceStrength(evidencePaths, capabilityFindings, depEvidence, vulnFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        // ThreatIntel CONFIRMED = highest priority (MALICIOUS_INTENT)
        if (tiEvidence.hasMatches) {
            return EVIDENCE_CLASSES.MALICIOUS_INTENT;
        }

        // Vulnerability intelligence is an independent signal
        const hasVulnerability = vulnFindings && vulnFindings.length > 0;

        if (evidencePaths.length === 0 && capabilityFindings.length === 0 && !depEvidence.hasSuspicious && !hasVulnerability && !ppEvidence.hasCausalPath) {
            return EVIDENCE_CLASSES.NONE;
        }

        // Malicious dependency = MALICIOUS_INTENT (highest priority)
        if (depEvidence.hasMalicious) {
            return EVIDENCE_CLASSES.MALICIOUS_INTENT;
        }

        // Prototype Pollution with causal path = MALICIOUS_INTENT
        if (ppEvidence.hasCausalPath && ppEvidence.hasUserControlled) {
            return EVIDENCE_CLASSES.MALICIOUS_INTENT;
        }

        // Vulnerability intelligence = VULNERABILITY_INTELLIGENCE (independent signal)
        // VulnIntel takes precedence over PRESENCE and NONE.
        // It does NOT override MALICIOUS_INTENT or CAUSAL_STRONG.
        if (hasVulnerability) {
            // If we also have strong causal evidence, let the causal path decide
            const hasStrongPath = evidencePaths.some(p =>
                p.confidence >= CONFIDENCE_THRESHOLD &&
                p.severity >= BLOCK_THRESHOLD &&
                p.intent !== 'UNKNOWN'
            );
            if (!hasStrongPath) {
                return EVIDENCE_CLASSES.VULNERABILITY_INTELLIGENCE;
            }
            // Strong causal path exists — fall through to evidence path analysis
            // but VulnIntel still contributes to the final risk
        }

        if (evidencePaths.length === 0 && capabilityFindings.length === 0 && depEvidence.hasSuspicious) {
            return EVIDENCE_CLASSES.CAUSAL_WEAK;
        }

        if (evidencePaths.length === 0 && capabilityFindings.length > 0) {
            // Check if any capability is confirmed by EvidenceGraph
            const confirmedCaps = capabilityFindings.filter(c => c.confirmed);
            if (confirmedCaps.length > 0) {
                // Confirmed capability = CAUSAL_STRONG (EvidenceGraph confirmed the path)
                return EVIDENCE_CLASSES.CAUSAL_STRONG;
            }
            return EVIDENCE_CLASSES.PRESENCE;
        }

        const hasStrongPath = evidencePaths.some(p =>
            p.confidence >= CONFIDENCE_THRESHOLD &&
            p.severity >= BLOCK_THRESHOLD &&
            p.intent !== 'UNKNOWN'
        );

        const hasWeakPath = evidencePaths.some(p =>
            p.confidence >= 0.3 &&
            p.severity >= REVIEW_THRESHOLD
        );

        const hasMaliciousIntent = evidencePaths.some(p =>
            p.intent !== 'UNKNOWN' &&
            p.intent !== 'LEGITIMATE' &&
            p.intent !== 'BENIGN_BEHAVIOR'
        );

        if (hasStrongPath && hasMaliciousIntent) return EVIDENCE_CLASSES.MALICIOUS_INTENT;
        if (hasStrongPath) return EVIDENCE_CLASSES.CAUSAL_STRONG;
        if (hasWeakPath) return EVIDENCE_CLASSES.CAUSAL_WEAK;

        return EVIDENCE_CLASSES.PRESENCE;
    }

    // ── Step 2: Intent ────────────────────────────────────

    static _determineIntent(evidencePaths, capabilityFindings, persona, filename, content, depEvidence) {
        // Malicious dependency = MALICIOUS intent
        if (depEvidence.hasMalicious) {
            return INTENT.MALICIOUS;
        }

        // Suspicious dependency (typosquat, etc.) = SUSPICIOUS intent
        if (depEvidence.hasSuspicious) {
            return INTENT.SUSPICIOUS;
        }

        if (evidencePaths.length === 0) return INTENT.UNKNOWN;

        // Check for explicit malicious intent
        for (const path of evidencePaths) {
            if (path.intent && path.intent !== 'UNKNOWN' && path.intent !== 'LEGITIMATE' && path.intent !== 'BENIGN_BEHAVIOR') {
                // Check if this is actually legitimate for the persona
                if (this._isLegitimateForPersona(path, persona, filename)) {
                    return INTENT.BENIGN_BEHAVIOR;
                }
                return INTENT.MALICIOUS;
            }
        }

        // Check for legitimate behavior
        for (const path of evidencePaths) {
            if (this._isLegitimateBehavior(path, persona, filename)) {
                return INTENT.LEGITIMATE;
            }
        }

        // Check for suspicious but not clearly malicious
        for (const path of evidencePaths) {
            if (path.source.type !== 'UNKNOWN' && path.sink.type !== 'UNKNOWN') {
                return INTENT.SUSPICIOUS;
            }
        }

        return INTENT.UNKNOWN;
    }

    static _isLegitimateForPersona(path, persona, filename) {
        const key = persona || 'LIBRARY';
        const behaviors = LEGITIMATE_BEHAVIORS[key] || LEGITIMATE_BEHAVIORS.LIBRARY;

        for (const b of behaviors) {
            if (b.source === path.source.type && b.sink === path.sink.type) {
                return true;
            }
        }
        return false;
    }

    static _isLegitimateBehavior(path, persona, filename) {
        const key = persona || 'LIBRARY';
        const behaviors = LEGITIMATE_BEHAVIORS[key] || LEGITIMATE_BEHAVIORS.LIBRARY;

        for (const b of behaviors) {
            if (b.source === path.source.type && b.sink === path.sink.type) {
                return true;
            }
        }
        return false;
    }

    // ── Step 3: Confidence ────────────────────────────────

    static _computeConfidence(evidenceClass, intent, evidencePaths, activation, persona, depEvidence, vulnFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        let confidence = 0;

        // Base from evidence class
        const classWeights = {
            [EVIDENCE_CLASSES.NONE]: 0,
            [EVIDENCE_CLASSES.PRESENCE]: 0.1,
            [EVIDENCE_CLASSES.CAUSAL_WEAK]: 0.3,
            [EVIDENCE_CLASSES.CAUSAL_STRONG]: 0.6,
            [EVIDENCE_CLASSES.MALICIOUS_INTENT]: 0.8
        };
        confidence += classWeights[evidenceClass] || 0;

        // Intent modifier
        const intentWeights = {
            [INTENT.UNKNOWN]: 0,
            [INTENT.LEGITIMATE]: -0.2,
            [INTENT.BENIGN_BEHAVIOR]: -0.3,
            [INTENT.SUSPICIOUS]: 0.1,
            [INTENT.MALICIOUS]: 0.3
        };
        confidence += intentWeights[intent] || 0;

        // Activation modifier
        confidence += (ACTIVATION_MODIFIERS[activation] || 0.1) * 0.2;

        // Persona modifier
        confidence += (PERSONA_RISK[persona] || 0.2) * 0.1;

        // Path confidence average
        if (evidencePaths.length > 0) {
            const avgConf = evidencePaths.reduce((s, p) => s + (p.confidence || 0), 0) / evidencePaths.length;
            confidence += avgConf * 0.2;
        }

        return Math.max(0, Math.min(1.0, confidence));
    }

    // ── Step 4: Risk ──────────────────────────────────────

    static _computeRisk(evidenceClass, intent, confidence, activation, persona, evidencePaths, depEvidence, vulnFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        let risk = 0;

        // Base risk from evidence class
        const classRisk = {
            [EVIDENCE_CLASSES.NONE]: 0,
            [EVIDENCE_CLASSES.PRESENCE]: 1,
            [EVIDENCE_CLASSES.CAUSAL_WEAK]: 3,
            [EVIDENCE_CLASSES.CAUSAL_STRONG]: 5,
            [EVIDENCE_CLASSES.MALICIOUS_INTENT]: 8
        };
        risk += classRisk[evidenceClass] || 0;

        // Intent risk
        const intentRisk = {
            [INTENT.UNKNOWN]: 0,
            [INTENT.LEGITIMATE]: -2,
            [INTENT.BENIGN_BEHAVIOR]: -3,
            [INTENT.SUSPICIOUS]: 1,
            [INTENT.MALICIOUS]: 3
        };
        risk += intentRisk[intent] || 0;

        // Activation multiplier
        const activationMod = ACTIVATION_MODIFIERS[activation] || 0.1;
        if (activation === 'INSTALL') risk += 2;

        // Persona modifier
        const personaMod = PERSONA_RISK[persona] || 0.2;
        risk = risk * (0.5 + personaMod);

        // Confidence scaling
        risk = risk * (0.5 + confidence * 0.5);

        // Max evidence severity as cap
        if (evidencePaths.length > 0) {
            const maxSev = Math.max(...evidencePaths.map(p => p.severity || 0));
            if (risk > maxSev) risk = maxSev;
        }

        return Math.max(0, Math.min(10, Math.round(risk * 10) / 10));
    }

    // ── Step 5: Verdict ───────────────────────────────────

    static _determineVerdict(evidenceClass, intent, risk, confidence, activation, vulnFindings, legacyVerdict, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        let baseVerdict = 'PASS';

        // RULE 0: ThreatIntel CONFIRMED = BLOCK (highest priority)
        if (tiEvidence.hasMatches) {
            baseVerdict = 'BLOCK';
        }

        // RULE 1: Isolated capability presence NEVER produces BLOCK
        else if (evidenceClass === EVIDENCE_CLASSES.PRESENCE) {
            baseVerdict = risk >= REVIEW_THRESHOLD ? 'REVIEW' : 'PASS';
        }

        // RULE 2: No evidence = no block
        else if (evidenceClass === EVIDENCE_CLASSES.NONE) {
            baseVerdict = 'PASS';
        }

        // RULE 2b: Causal weak + suspicious (typosquat, etc.) = REVIEW minimum
        // Identity anomaly alone should never BLOCK, but must not PASS silently
        else if (evidenceClass === EVIDENCE_CLASSES.CAUSAL_WEAK && intent === INTENT.SUSPICIOUS) {
            baseVerdict = 'REVIEW';
        }

        // RULE 3: Legitimate behavior = no block
        else if (intent === INTENT.LEGITIMATE || intent === INTENT.BENIGN_BEHAVIOR) {
            baseVerdict = 'PASS';
        }

        // RULE 4: Vulnerability intelligence — VULNERABLE_VERSION ≠ EXPLOITABLE_IN_CONTEXT
        else if (evidenceClass === EVIDENCE_CLASSES.VULNERABILITY_INTELLIGENCE) {
            const maxSeverity = vulnFindings ? Math.max(...vulnFindings.map(f => f.severity || 0)) : 0;
            const hasReachability = vulnFindings ? vulnFindings.some(f => f.reachability === 'REACHABLE') : false;
            const notReachable = vulnFindings ? vulnFindings.every(f => f.reachability === 'NOT_REACHABLE') : false;
            const hasActivation = vulnFindings ? vulnFindings.some(f => f.activation === 'ENTRY_POINT' || f.activation === 'RUNTIME') : false;

            if (notReachable && maxSeverity < 7) {
                baseVerdict = 'PASS';
            } else if (notReachable) {
                baseVerdict = 'REVIEW';
            } else if (!hasReachability) {
                // UNKNOWN reachability → REVIEW (NEVER BLOCK)
                baseVerdict = 'REVIEW';
            } else if (hasReachability && hasActivation && maxSeverity >= 8) {
                baseVerdict = 'BLOCK';
            } else {
                baseVerdict = 'REVIEW';
            }
        }

        // RULE 5: BLOCK requires causal evidence + malicious intent + sufficient confidence
        // UNKNOWN activation must NEVER produce BLOCK
        else if (evidenceClass === EVIDENCE_CLASSES.MALICIOUS_INTENT &&
            intent === INTENT.MALICIOUS &&
            confidence >= CONFIDENCE_THRESHOLD &&
            risk >= BLOCK_THRESHOLD &&
            activation !== 'UNKNOWN') {
            baseVerdict = 'BLOCK';
        }

        // RULE 6: Strong causal evidence with high risk = REVIEW
        else if (evidenceClass === EVIDENCE_CLASSES.CAUSAL_STRONG &&
            risk >= REVIEW_THRESHOLD &&
            confidence >= 0.3) {
            baseVerdict = 'REVIEW';
        }

        // RULE 7: Weak evidence or suspicious = REVIEW at most
        else if (risk >= REVIEW_THRESHOLD) {
            baseVerdict = 'REVIEW';
        }

        // ── Channel-Specific Overrides ─────────────────────

        // Supply-Chain Identity (B4 contract C1): IDENTITY alone -> REVIEW, never BLOCK.
        // Escalates a silent PASS to the REVIEW floor. Never creates a BLOCK from
        // identity alone; a BLOCK already grounded in behavioral evidence
        // (RULE 0 / RULE 5) is preserved untouched.
        if (sciEvidence.hasAnomaly && sciEvidence.compositeScore >= 0.8 && baseVerdict === 'PASS') {
            baseVerdict = 'REVIEW';
        }

        // Native Artifact: never BLOCK alone, only REVIEW
        if (naEvidence.isNative && naEvidence.severity === 'CRITICAL' && baseVerdict === 'PASS') {
            baseVerdict = 'REVIEW';
        }

        // Prototype Pollution: causal path = BLOCK (if not already)
        if (ppEvidence.hasCausalPath && ppEvidence.hasUserControlled && baseVerdict !== 'BLOCK') {
            baseVerdict = 'BLOCK';
        }

        // ── Invariant A: BLOCK Monotonicity ───────────────────
        // If legacy verdict was BLOCK, we must not downgrade to PASS
        // unless we have explicit exculpatory evidence.
        if (legacyVerdict === 'BLOCK' && baseVerdict === 'PASS') {
            const isExculpatory = (
                (evidenceClass === EVIDENCE_CLASSES.CAUSAL_STRONG) &&
                (intent === INTENT.LEGITIMATE || intent === INTENT.BENIGN_BEHAVIOR) &&
                (confidence >= 0.5)
            );
            if (!isExculpatory) {
                return 'REVIEW';
            }
        }

        return baseVerdict;
    }

    // ── Step 6: Reasons ───────────────────────────────────

    static _buildReasons(evidenceClass, intent, risk, confidence, activation, persona, evidencePaths, depEvidence, vulnFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        const reasons = [];

        reasons.push({ factor: 'evidenceClass', value: evidenceClass, weight: 0.3 });
        reasons.push({ factor: 'intent', value: intent, weight: 0.25 });
        reasons.push({ factor: 'confidence', value: confidence.toFixed(2), weight: 0.15 });

        if (depEvidence.hasMalicious) {
            reasons.push({ factor: 'dependencyMalicious', value: depEvidence.maliciousCount + ' malicious deps', weight: 0.9 });
        } else if (depEvidence.hasSuspicious) {
            reasons.push({ factor: 'dependencySuspicious', value: depEvidence.suspiciousCount + ' suspicious deps', weight: 0.4 });
        }

        if (tiEvidence.hasMatches) {
            reasons.push({ factor: 'THREAT_INTEL', value: tiEvidence.matches.length + ' matches, severity ' + tiEvidence.severity, weight: 0.95 });
        }
        if (naEvidence.isNative) {
            reasons.push({ factor: 'NATIVE_ARTIFACT', value: naEvidence.format + ' binary, severity ' + naEvidence.severity, weight: 0.3 });
        }
        if (sciEvidence.hasAnomaly) {
            reasons.push({ factor: 'SUPPLY_CHAIN_IDENTITY', value: 'score ' + sciEvidence.compositeScore.toFixed(2), weight: sciEvidence.compositeScore });
        }
        if (ppEvidence.hasCausalPath) {
            reasons.push({ factor: 'PROTOTYPE_POLLUTION_CAUSAL', value: 'attacker-controlled source reaches mutation sink', weight: 0.8 });
        } else if (ppEvidence.hasSink) {
            reasons.push({ factor: 'PROTOTYPE_POLLUTION_SINK', value: 'mutation sink present', weight: 0.2 });
        }

        // Vulnerability intelligence reasons
        if (vulnFindings && vulnFindings.length > 0) {
            const maxSeverity = Math.max(...vulnFindings.map(f => f.severity || 0));
            const hasReachability = vulnFindings.some(f => f.reachability === 'REACHABLE');
            const notReachable = vulnFindings.every(f => f.reachability === 'NOT_REACHABLE');
            const hasActivation = vulnFindings.some(f => f.activation === 'ENTRY_POINT' || f.activation === 'RUNTIME');

            reasons.push({
                factor: 'VULNERABLE_VERSION',
                value: `${vulnFindings.length} advisories, max severity ${maxSeverity}`,
                weight: maxSeverity / 10
            });

            if (notReachable) {
                reasons.push({ factor: 'NOT_REACHABLE', value: 'code not reachable', weight: -0.3 });
            } else if (hasReachability) {
                reasons.push({ factor: 'REACHABLE_VULNERABLE_CODE', value: 'vulnerable code path reachable', weight: 0.5 });
            } else {
                reasons.push({ factor: 'UNKNOWN_REACHABILITY', value: 'reachability unknown', weight: 0.1 });
            }

            if (hasActivation) {
                reasons.push({ factor: 'CAUSAL_EXPLOIT_PATH', value: 'activation context present', weight: 0.3 });
            }
        }

        reasons.push({ factor: 'risk', value: risk.toFixed(1), weight: 0.15 });
        reasons.push({ factor: 'activation', value: activation, weight: 0.08 });
        reasons.push({ factor: 'persona', value: persona, weight: 0.07 });

        if (evidencePaths.length > 0) {
            for (const p of evidencePaths.slice(0, 3)) {
                reasons.push({
                    factor: 'evidencePath',
                    value: `${p.source} [${p.intent || 'UNKNOWN'}]`,
                    weight: p.confidence || 0
                });
            }
        }

        return reasons;
    }

    // ── Step 7: Provenance ────────────────────────────────

    static _buildProvenance(evidencePaths, capabilityFindings, activation, persona, depEvidence, vulnFindings, tiEvidence, naEvidence, sciEvidence, ppEvidence) {
        const vulnProvenance = vulnFindings && vulnFindings.length > 0 ? {
            vulnerabilityCount: vulnFindings.length,
            maxSeverity: Math.max(...vulnFindings.map(f => f.severity || 0)),
            hasReachability: vulnFindings.some(f => f.reachability === 'REACHABLE'),
            notReachable: vulnFindings.every(f => f.reachability === 'NOT_REACHABLE'),
            hasActivation: vulnFindings.some(f => f.activation === 'ENTRY_POINT' || f.activation === 'RUNTIME'),
            advisories: vulnFindings.map(f => f.advisory).filter(Boolean),
            cves: vulnFindings.map(f => f.cve).filter(Boolean)
        } : null;

        return {
            evidencePathCount: evidencePaths.length,
            capabilityFindingCount: capabilityFindings.length,
            hasCausalEvidence: evidencePaths.some(p => p.confidence >= CONFIDENCE_THRESHOLD),
            hasMaliciousIntent: evidencePaths.some(p => p.intent === 'MALICIOUS'),
            dependencyMalicious: depEvidence.hasMalicious,
            dependencySuspicious: depEvidence.hasSuspicious,
            threatIntel: tiEvidence.hasMatches ? { matchCount: tiEvidence.matches.length, severity: tiEvidence.severity } : null,
            nativeArtifact: naEvidence.isNative ? { format: naEvidence.format, severity: naEvidence.severity } : null,
            supplyChainIdentity: sciEvidence.hasAnomaly ? { compositeScore: sciEvidence.compositeScore, verdict: sciEvidence.verdict } : null,
            prototypePollution: ppEvidence.hasSink ? { hasCausalPath: ppEvidence.hasCausalPath, hasUserControlled: ppEvidence.hasUserControlled } : null,
            activationContext: activation,
            packagePersona: persona,
            vulnerabilityIntelligence: vulnProvenance,
            timestamp: new Date().toISOString()
        };
    }
}

module.exports = EvidenceDecision;
