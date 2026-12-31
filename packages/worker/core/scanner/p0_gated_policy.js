/**
 * P0 GATED POLICY — frozen integration signal (M0, read-only evidence).
 *
 * Implements EXACTLY the user-frozen contract:
 *   P0_HIGH_CONFIDENCE_TARGET AND Cloud == CLEAN → Cloud → REVIEW
 *   + evidence pack P0 (attachment only, no scoring modification).
 *
 * Prohibited transitions (invariant, never fires):
 *   - P0 → BLOCK
 *   - P0 override of Cloud verdict (REVIEW/NOTICE/WATCH/BLOCK unchanged)
 *   - P0 escalation of WATCH or NOTICE
 *   - P0 conversion of UNKNOWN or TIMEOUT
 *   - P0 bypass of allowBlocked
 *   - Downgrade of any non-PASS verdict (BLOCK/REVIEW/NOTICE/WATCH never modified)
 *
 * Determinism: no RNG, no Date.now(), ordered keys. Two identical calls on the
 * same inputs produce byte-identical output.
 */

'use strict';

/**
 * Canonical p0Signal shape (caller must provide):
 *   {
 *     mode: 'REAL' | 'SKIPPED',
 *     verdict: 'CANDIDATE_BLOCK' | string,   // capability verdict
 *     confidence: 0..1,                       // capability edge confidence (metadata)
 *     allowBlocked: boolean,                  // false to escalate
 *     evidence: {                             // frozen CASE-A shape
 *       target: { host: string, file: string, line: number, snippet: string },
 *       sink:   { api: string, file: string, line: number, snippet: string },
 *       source: { file: string, line: number, snippet: string },
 *       payload: { file: string, line: number, snippet: string },
 *       causalChain: { drawnAs: string, complete: boolean, missing: string[] },
 *       intent: { assets: string, reach: string }
 *     } | null
 *   }
 *
 * @param {Object} verdictState — current post-arbitration verdict from M0/Cloud
 *   { verdict: string, impactScore: number, decisionConfidence: number, rationale: string }
 * @param {Object} p0Signal — capability signal (see shape above)
 * @returns {Object} — { verdictState, escalated: boolean, evidencePack: Object|null }
 */
function applyP0GatedSignal(verdictState, p0Signal) {
    // ── Guard: no signal, or signal invalid → no change ──────────────────────
    if (!p0Signal || typeof p0Signal !== 'object') {
        return { verdictState, escalated: false, evidencePack: null };
    }

    const { mode, verdict, confidence, allowBlocked } = p0Signal;

    // ── Policy gate (all must hold for escalation) ───────────────────────────
    // 1. Cloud verdict must be CLEAN/PASS (finalVerdict === 'PASS')
    // 2. P0 must be REAL mode (not SKIPPED/UNKNOWN — see SHADOW-READY doc)
    // 3. P0 verdict must be CANDIDATE_BLOCK — the capability emits this ONLY for
    //    a full confirmed high-confidence causal chain (source→payload→target→
    //    sink) + sensitive source + resolved hook target. High confidence is
    //    therefore structural, not a numeric threshold the caller can game.
    // 4. allowBlocked must be false (target is NOT in allow-list)
    const hasFullChain = verdict === 'CANDIDATE_BLOCK';
    const cloudIsClean = verdictState.verdict === 'PASS';
    const notAllowBlocked = allowBlocked === false;
    const isReal = mode === 'REAL';

    if (!(hasFullChain && cloudIsClean && notAllowBlocked && isReal)) {
        return { verdictState, escalated: false, evidencePack: null };
    }

    // ── Escalation (CLEAN → REVIEW only, never BLOCK, never downgrade) ──────
    const REVIEW_FLOOR = 8;  // product mapping: REVIEW ≥ 8; ≥ 6 = WATCH; < 6 = NOTICE
    const newRationale = verdictState.rationale +
        ` [P0_GATED: HIGH_CONFIDENCE_EXFIL_HOOK_TARGET → REVIEW (no BLOCK, no override, evidence attached)]`;

    const newState = {
        ...verdictState,
        verdict: 'REVIEW',
        impactScore: Math.max(verdictState.impactScore || 0, REVIEW_FLOOR),
        decisionConfidence: Math.max(verdictState.decisionConfidence || 0, 0.9),
        rationale: newRationale
    };

    // ── Evidence pack (attachment only, canonical CASE-A shape) ───────────────
    const ev = p0Signal.evidence;
    const evidencePack = {
        capability: 'HIGH_CONFIDENCE_EXFIL_HOOK_TARGET',
        verdict: 'CANDIDATE_BLOCK',
        confidence: typeof confidence === 'number' ? confidence : 0.9,
        allowBlocked: false,
        target: ev && ev.target ? ev.target.host : null,
        causalChain: ev && ev.causalChain ? ev.causalChain.drawnAs : null,
        mechanism: 'post-arbitration-gated-evidence-signal',
        frozenPolicy: 'CLEAN + HIGH_CONFIDENCE → REVIEW (never BLOCK)',
        evidence: ev || null
    };

    return { verdictState: newState, escalated: true, evidencePack };
}

module.exports = { applyP0GatedSignal };
