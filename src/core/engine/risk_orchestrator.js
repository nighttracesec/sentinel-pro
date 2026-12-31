/* eslint-disable */
/**
 * Sentinel: Risk Orchestrator (v3.8)
 * 
 * PATENT PENDING. Proprietary algorithms for security signal aggregation 
 * and decision quantization. Unauthorized copying or conceptual derivation 
 * is prohibited under BSL 1.1.
 */

'use strict';

const crypto = require('crypto');
const ScoringEngine = require('./scoring_engine');
const PolicyEngine = require('./policy_engine');

const SESSION_CACHE = new Map();
const COOLDOWN_MS = 60000;

let EPHEMERAL_DEV_HMAC_KEY = null;
let WARNED_DEV_HMAC_KEY = false;

function isLowEntropy(secret) {
    if (!secret || secret.length < 32) return true;
    const trimmed = secret.trim();
    if (trimmed === 's3cr3t_s4lt' || /^(.)\1+$/.test(trimmed)) return true;
    const uniqueChars = new Set(trimmed).size;
    return uniqueChars < 8;
}

function resolveTraceHmacKey() {
    const configured = process.env.SENTINEL_TRACE_HMAC_KEY || process.env.SENTINEL_TRACE_SALT;
    const isProd = process.env.NODE_ENV === 'production';

    if (configured) {
        if (isLowEntropy(configured)) {
            if (isProd) {
                throw new Error('FATAL: SENTINEL_TRACE_HMAC_KEY (or SENTINEL_TRACE_SALT) is cryptographically weak, low-entropy, or default. Must be a high-entropy secret (>=32 chars, CSPRNG generated) in production.');
            }
        }
        return configured;
    }

    if (isProd) {
        throw new Error('FATAL: SENTINEL_TRACE_HMAC_KEY (or SENTINEL_TRACE_SALT) environment variable is required in production.');
    }

    if (!EPHEMERAL_DEV_HMAC_KEY) {
        EPHEMERAL_DEV_HMAC_KEY = crypto.randomBytes(32).toString('hex');
    }
    if (!WARNED_DEV_HMAC_KEY) {
        WARNED_DEV_HMAC_KEY = true;
        if (process.env.NODE_ENV !== 'test') {
            console.warn('[SENTINEL-WARN] SENTINEL_TRACE_HMAC_KEY not configured. Generated ephemeral CSPRNG key for development. Traces will not correlate across process restarts or multiple instances.');
        }
    }
    return EPHEMERAL_DEV_HMAC_KEY;
}

const TRUST_LEVELS = {
    AUTHORIZED: 2,
    PARTNER: 1,
    RESTRICTED: 0
};

// ─── Scoring Configuration (Standard Engine) ───
// These weights represent the community standard. Enterprise licenses 
// provide access to dynamically tuned weights via the Global Intelligence Sync.
const CONFIG = {
    WEIGHTS: {
        INTERNAL_SIGNALS: 0.50,
        NETWORK_REPUTATION: 0.30,
        TEMPORAL_DYNAMICS: 0.20
    },
    DEFENSE: {
        JITTER_ENABLED: true,
        QUANTIZATION_BANDS: [0.1, 0.25, 0.5, 0.75, 0.9],
        // Note: Advanced stochastic jitter algorithms are redacted in the community engine.
        STANDARD_JITTER_RANGE: 0.05 
    }
};

class RiskOrchestrator {

    static quantizeWithJitter(score, jitterAmount = 0.05, fingerprint = '', user = 'anonymous') {
        const buckets = CONFIG.DEFENSE.QUANTIZATION_BANDS;
        let nearest = buckets[0];
        let minDist = Math.abs(score - nearest);
        for (const b of buckets) {
            const dist = Math.abs(score - b);
            if (dist < minDist) {
                minDist = dist;
                nearest = b;
            }
        }
        const hourWindow = Math.floor(Date.now() / (1000 * 60 * 60));
        const seed = `${fingerprint}:${user}:${hourWindow}`;
        const hash = crypto.createHash('sha256').update(seed).digest();
        const rawByte = hash.readUInt8(0);
        const jitter = ((rawByte / 255) * (jitterAmount * 2)) - jitterAmount;
        return Math.max(0, Math.min(1, nearest + jitter));
    }

    static resolveTraceSalt() {
        return resolveTraceHmacKey();
    }

    static resolveTraceHmacKey() {
        return resolveTraceHmacKey();
    }

    static _generateTrace(fingerprint, user) {
        const key = resolveTraceHmacKey();
        return crypto.createHmac('sha256', key)
            .update(`${fingerprint}:${user}:${Math.floor(Date.now() / (1000 * 60 * 60))}`)
            .digest('hex').substring(0, 16);
    }

    static _calcProbingStats(fingerprint) {
        if (!fingerprint) return { intensity: 0, delayMs: 0 };
        const now = Date.now();
        const records = (SESSION_CACHE.get(fingerprint) || []).filter(t => now - t < COOLDOWN_MS);
        records.push(now);
        SESSION_CACHE.set(fingerprint, records);
        const count = records.length;
        let delayMs = 0;
        if (count >= 7) delayMs = Math.floor(Math.random() * 5000) + 3000;
        else if (count >= 4) delayMs = Math.floor(Math.random() * 2000) + 1000;
        return { intensity: count, delayMs };
    }

    static getRiskBand(score) {
        const RISK_BANDS = {
            NEGLIGIBLE:       { min: 0.00, max: 0.15, priority: 'P4', action: 'NO_ACTION',                 label: 'Negligible Risk', message: 'No significant threats detected. Safe for deployment.' },
            LOW:              { min: 0.15, max: 0.35, priority: 'P3', action: 'MONITOR',                    label: 'Low Risk', message: 'Minor security anomalies detected. Recommended monitoring.' },
            MODERATE:         { min: 0.35, max: 0.60, priority: 'P2', action: 'REVIEW_RECOMMENDED',         label: 'Moderate Risk', message: 'Behavioral patterns suggest potential risk. Manual review recommended.' },
            HIGH:             { min: 0.60, max: 0.80, priority: 'P1', action: 'INVESTIGATION_REQUIRED',     label: 'High Risk', message: 'Suspicious signals detected in sensitive paths. Investigation required.' },
            HIGH_AGGREGATED:  { min: 0.80, max: 0.95, priority: 'P1', action: 'PATTERN_INVESTIGATION',      label: 'High Aggregated Risk', message: 'Multiple risk factors identified. Chain of execution suggests high threat.' },
            CRITICAL:         { min: 0.95, max: 1.00, priority: 'P0', action: 'IMMEDIATE_REMEDIATION',      label: 'Critical Risk', message: 'Exploitable vulnerability or malicious payload confirmed. Stop deployment.' }
        };
        for (const [name, band] of Object.entries(RISK_BANDS)) {
            if (score >= band.min && score < band.max) return { name, ...band, score };
        }
        return { name: 'CRITICAL', ...RISK_BANDS.CRITICAL, score };
    }

    static arbitrate(signals, profileName = 'balanced', oracleCtx = {}) {
        const { isAuthorized = true, fingerprint = '', user = 'anonymous' } = oracleCtx;
        
        let trustLevel = TRUST_LEVELS.RESTRICTED;
        if (isAuthorized) trustLevel = TRUST_LEVELS.AUTHORIZED;
        else if (user.toLowerCase().includes('partner') || user.toLowerCase().includes('agent')) trustLevel = TRUST_LEVELS.PARTNER;

        const exposure = PolicyEngine.resolveExposure(trustLevel);
        const probing = RiskOrchestrator._calcProbingStats(fingerprint);
        const traceId = RiskOrchestrator._generateTrace(fingerprint, user);

        // LOCKDOWN Check (Anti-Exfiltration)
        if (exposure.isLockdown && probing.intensity > 10) {
            return { decision: 'BLOCK', verdict: 'BLOCK', score: 1.0, impactScore: 1.0, decisionConfidence: 1.0, riskBand: RiskOrchestrator.getRiskBand(1.0), lockdown: true, traceId, fingerprint, reasoningTrace: ['LOCKDOWN'], metrics: { signals: (signals || []).length } };
        }

        if (!signals || signals.length === 0) {
            // Fail-closed invariant: an analysis that did not complete cleanly must
            // never yield a PASS. The caller signals incompleteness via oracleCtx
            // (degraded / analysisIncomplete) — anything else with no signals is a
            // genuine clean scan and may pass.
            const degraded = oracleCtx.degraded === true || oracleCtx.analysisIncomplete === true;
            if (degraded) {
                return {
                    decision: 'UNKNOWN',
                    verdict: 'UNKNOWN',
                    score: 0,
                    impactScore: 0,
                    decisionConfidence: 0.05,
                    riskBand: RiskOrchestrator.getRiskBand(0),
                    traceId,
                    fingerprint,
                    trustLevel,
                    policy: PolicyEngine.getPolicyInfo(),
                    degraded: true,
                    reasoningTrace: ['DEGRADED_ANALYSIS'],
                    metrics: { signals: 0 },
                    rationale: { reason: 'Analysis incomplete or degraded — no clean verdict can be issued.', topContributor: null, contributors: [] }
                };
            }
            return { decision: 'PASS', verdict: 'PASS', score: 0, impactScore: 0, decisionConfidence: 0.8, riskBand: RiskOrchestrator.getRiskBand(0), traceId, fingerprint, trustLevel, policy: PolicyEngine.getPolicyInfo(), reasoningTrace: ['NO_SIGNALS'], metrics: { signals: 0 }, rationale: { reason: 'No suspicious signals detected', topContributor: null, contributors: [] } };
        }

        // A1/A2: normalize numeric 0-10 severities to the canonical string contract
        // so scoring and the severe-BLOCK gate behave identically for numeric callers.
        const severityToCanonical = (sig) => {
            const raw = sig.severity;
            if (typeof raw === 'string' && raw.trim() !== '') {
                const map = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', WARNING: 'MEDIUM', MEDIUM: 'MEDIUM', LOW: 'LOW', INFO: 'INFO' };
                return map[raw.trim().toUpperCase()] || 'MEDIUM';
            }
            const v = Number.isFinite(raw) ? raw : (Number.isFinite(sig.riskLevel) ? sig.riskLevel : 5);
            if (v >= 9) return 'CRITICAL';
            if (v >= 7) return 'HIGH';
            if (v >= 5) return 'MEDIUM';
            if (v >= 2) return 'LOW';
            return 'INFO';
        };
        const normalizedSignals = signals.map(s => ({ ...s, severity: severityToCanonical(s) }));

        const fileRisks = [];
        const fileMap = {};
        for (const s of normalizedSignals) {
            const file = s._fullPath || s._file || 'unknown';
            if (!fileMap[file]) fileMap[file] = [];
            fileMap[file].push(s);
        }
        for (const file in fileMap) fileRisks.push(ScoringEngine.calculateFileRisk(fileMap[file], file));

        let finalScore = ScoringEngine.calculateGlobalScore(fileRisks);
        if (trustLevel === TRUST_LEVELS.RESTRICTED && probing.intensity > 5) finalScore = Math.min(1.0, finalScore * 1.05);

        const threshold = profileName === 'strict' ? 0.60 : 0.70;
        // A1/A2 fail-closed severe gate (canonical): a CRITICAL signal (or a HIGH
        // with riskLevel >= 9, or a CRITICAL with a fatal intent) must never be
        // diluted to REVIEW by the dampened aggregate. Floor the score to the BLOCK
        // threshold so a severe finding hard-blocks the scan.
        const SEVERE_INTENTS = /EXFILTRATION|EXECUTION|MALICIOUS|LOCKDOWN/;
        const severeGate = normalizedSignals.some(s => {
            const risk = Number.isFinite(s.riskLevel) ? s.riskLevel : 0;
            const intent = String(s.intent || '').toUpperCase();
            return (s.severity === 'CRITICAL' && (risk >= 9 || SEVERE_INTENTS.test(intent))) ||
                   (s.severity === 'HIGH' && risk >= 9);
        });
        if (severeGate) finalScore = Math.max(finalScore, threshold);
        // REVIEW is the fail-closed middle ground: any detected signal with a
        // below-threshold aggregate is surfaced for review instead of being
        // silently treated as PASS.
        const decision = finalScore >= threshold ? 'BLOCK' : (signals.length > 0 ? 'REVIEW' : 'PASS');

        const reportedScore = (exposure.redaction === 'none') 
            ? finalScore 
            : RiskOrchestrator.quantizeWithJitter(finalScore, exposure.jitter, fingerprint, user);

        const roundedScore = Math.round(reportedScore * 100) / 100;

        return {
            decision,
            verdict: decision,
            score: roundedScore,
            impactScore: roundedScore,
            decisionConfidence: decision === 'BLOCK' ? 0.95 : decision === 'REVIEW' ? 0.7 : 0.8,
            riskBand: RiskOrchestrator.getRiskBand(finalScore),
            traceId,
            fingerprint,
            probingIntensity: probing.intensity,
            delayMs: probing.delayMs,
            trustLevel,
            policy: PolicyEngine.getPolicyInfo(),
            reasoningTrace: [`Signals:${signals.length}`, `FinalScore:${finalScore.toFixed(3)}`],
            metrics: { signals: signals.length, files: fileRisks.length },
            rationale: {
                reason: decision === 'BLOCK' ? 'Aggregated Risk Threshold Exceeded' : decision === 'REVIEW' ? 'Findings detected — review recommended' : 'Risk within acceptable bounds',
                topContributor: RiskOrchestrator._applyPolicyFilter(signals[0], exposure.redaction),
                contributors: signals.slice(0, 3).map(s => RiskOrchestrator._applyPolicyFilter(s, exposure.redaction))
            }
        };
    }

    static _applyPolicyFilter(signal, mode) {
        if (!signal || mode === 'none') return signal;
        
        // Phase 13.5: Tactical Silence Redaction
        const redacted = { 
            severity: signal.severity, 
            riskLevel: signal.riskLevel,
            source: 'sentinel-policy-firewall'
        };

        if (mode === 'balanced') {
            redacted.type = signal.type || 'SUSPICIOUS_BEHAVIOR';
            redacted.category = signal.category || 'POLICY_VIOLATION';
            redacted.description = signal.description || 'Action flagged by security policy.';
            redacted.evidence = '[CONTENT_REDACTED]';
        } else {
            // Aggressive Mode: Absolute intelligence suppression
            redacted.type = 'POLICY_ENFORCEMENT_SIGNAL';
            redacted.description = 'Access to specific threat intelligence is restricted under organizational policy.';
            redacted.evidence = '[REDACTED — Authorized access required]';
        }
        return redacted;
    }
}

module.exports = RiskOrchestrator;
