/**
 * Evidence Pack verifier (evidence-pack/schema/v1) — adversarial contract check.
 *
 * Deliberately INDEPENDENT from the builder: canonicalization and hashing are
 * RE-IMPLEMENTED here under the same public rule, so a bug in the builder's
 * helpers cannot make verification pass. The useful form is:
 *
 *   construct valid pack
 *   → mutate it EXTERNALLY (tamper + attacker re-seal)
 *   → verifyEvidencePack(pack [, observed])
 *   → FAIL with the specific reason
 *
 * Rules verified:
 *   E1 shape        schema/package/mode/hash format coherence; REAL/SKIPPED/N/A
 *                   are distinct states that cannot collapse.
 *   E2 causality    ENTAILED ⇒ causal chain + sink + source present. A chain that
 *                   was stripped of a causal edge fails.
 *   E4 truthfulness every silent absence must be declared in `limitations`
 *                   (hostless edges, unresolved source, skipped shadow). N/A and
 *                   SKIPPED carry no verdicts. Hosts are never invented.
 *   E5 sealing      seal = sha256(canonicalJson(pack with hashes.pack='')) and
 *                   content hash = sha256(canonicalJson(pack without hashes));
 *                   recomputed independently, byte-stable (key-sorted).
 *   fidelity        when an OBSERVED run is supplied, the pack must match the
 *                   scanner's actual observations (verdict, host, source, chain) —
 *                   evidence that actually existed can never degrade to SKIPPED/N/A,
 *                   and invented hosts/sources/edges are rejected.
 *
 * The verifier NEVER inspects scoring/risk/arbitration: those live in the report
 * and are out of scope of the evidence contract.
 */
import { createHash } from 'node:crypto';
import type { EvidencePack, M1ExfilEvidence, M1Verdict } from '@/types';

export const EVIDENCE_PACK_SCHEMA_VERSION = 'evidence-pack/schema/v1';

const HEX64 = /^[0-9a-f]{64}$/;
const HEX16_OR_64 = /^[0-9a-f]{16}$|^[0-9a-f]{64}$/;

export interface ObservedEvidence {
    h6aVerdict?: M1Verdict | null;
    exfil?: M1ExfilEvidence | null;
}

export interface VerifyReport {
    valid: boolean;
    reasons: string[];
    checks: { id: string; label: string; ok: boolean }[];
}

/** Independent canonicalization: key-sorted recursive JSON (same public rule, separate code). */
export function canonicalizeForVerify(value: unknown): string {
    const visit = (v: unknown): string => {
        if (v === null) return 'null';
        if (typeof v === 'string') return JSON.stringify(v);
        if (typeof v === 'number' || typeof v === 'boolean') return String(v);
        if (Array.isArray(v)) return `[${v.map(visit).join(',')}]`;
        if (typeof v === 'object') {
            const record = v as Record<string, unknown>;
            return `{${Object.keys(record)
                .sort()
                .map((k) => `${JSON.stringify(k)}:${visit(record[k])}`)
                .join(',')}}`;
        }
        return 'null';
    };
    return visit(value);
}

function sha256Hex(input: string): string {
    return createHash('sha256').update(input).digest('hex');
}

/** Recomputes the pack integrity seal (attacker-usable; used by mutation tests). */
export function recomputeSeal(pack: EvidencePack): string {
    return sha256Hex(canonicalizeForVerify({ ...pack, hashes: { ...pack.hashes, pack: '' } }));
}

/** Recomputes the content hash (canonical pack content, hashes block excluded). */
export function recomputeContentHash(pack: EvidencePack): string {
    const { hashes: _hashes, ...content } = pack;
    return sha256Hex(canonicalizeForVerify(content));
}

function pushCheck(report: VerifyReport, id: string, label: string, ok: boolean, reason?: string): void {
    report.checks.push({ id, label, ok });
    if (!ok) report.reasons.push(`${id}: ${reason ?? label}`);
}

export function verifyEvidencePack(pack: EvidencePack | null, observed?: ObservedEvidence): VerifyReport {
    const out: VerifyReport = { valid: true, reasons: [], checks: [] };
    if (!pack) {
        pushCheck(out, 'shape.present', 'pack object present', false, 'pack is null');
        out.valid = false;
        return out;
    }

    // ---- E1 shape ----
    pushCheck(out, 'shape.schema', 'schema version pinned', pack.schema === EVIDENCE_PACK_SCHEMA_VERSION, `expected ${EVIDENCE_PACK_SCHEMA_VERSION}, got ${pack.schema}`);
    const modes = ['REAL', 'SKIPPED', 'N/A'] as const;
    pushCheck(out, 'shape.mode', 'mode is a contract state', (modes as readonly string[]).includes(pack.evidence.mode), `invalid mode ${pack.evidence.mode}`);
    pushCheck(out, 'shape.package', 'package identity present', pack.package.repo.length > 0 && pack.package.prNumber > 0 && pack.package.engineVersion > 0 && pack.package.decision.length > 0, 'package fields incomplete');
    pushCheck(out, 'shape.hashContent', 'content hash is sha256 hex', HEX64.test(pack.hashes.content), `content hash malformed: ${pack.hashes.content}`);
    pushCheck(out, 'shape.hashDecision', 'decision hash is trace-shaped', HEX16_OR_64.test(pack.hashes.decision), `decision hash malformed: ${pack.hashes.decision}`);
    pushCheck(out, 'shape.hashArtifact', 'artifact hash is null-or-sha256', pack.hashes.artifact === null || HEX64.test(pack.hashes.artifact), 'artifact hash malformed');
    pushCheck(out, 'shape.hashSeal', 'pack seal is sha256 hex', HEX64.test(pack.hashes.pack), 'pack seal malformed');

    // ---- E5 sealing (independent recompute) ----
    const seal = recomputeSeal(pack);
    pushCheck(out, 'seal.integrity', 'pack seal matches content', seal === pack.hashes.pack, 'tampered pack: seal does not match');
    const contentHash = recomputeContentHash(pack);
    pushCheck(out, 'content.integrity', 'content hash matches canonical content', contentHash === pack.hashes.content, 'tampered canonical content');

    // ---- E2 + E4 mode coherence ----
    const ev = pack.evidence;
    const causalPresent = ev.h6aVerdict !== null || ev.exfilVerdict !== null;
    if (pack.evidence.mode === 'N/A') {
        pushCheck(out, 'mode.na', 'N/A carries no causal evidence', !causalPresent && ev.chain.length === 0 && ev.sink === null && ev.source === null, 'N/A carries invented causal evidence');
    } else if (pack.evidence.mode === 'SKIPPED') {
        const declaredSkipped = ev.skippedReason !== undefined || pack.limitations.some((l) => l.includes('m1 shadow skipped'));
        pushCheck(out, 'mode.skipped', 'SKIPPED carries no verdicts/chain', !causalPresent && ev.chain.length === 0 && ev.sink === null && ev.source === null, 'SKIPPED carries verdicts/chain');
        pushCheck(out, 'truthfulness.skippedDeclared', 'SKIPPED is declared in limitations', declaredSkipped, 'SKIPPED without declaration');
    } else {
        // REAL — at least one causal piece of evidence
        pushCheck(out, 'mode.real', 'REAL carries at least one verdict', causalPresent, 'REAL with no causal evidence');
        if (ev.exfilVerdict === 'ENTAILED') {
            pushCheck(out, 'causal.entailedSource', 'ENTAILED requires a causal source', ev.source !== null, 'ENTAILED without source');
            pushCheck(out, 'causal.entailedSink', 'ENTAILED requires a sink', ev.sink !== null, 'ENTAILED without sink');
            pushCheck(out, 'causal.entailedChain', 'ENTAILED requires ≥1 causal edge', ev.chain.length > 0, 'ENTAILED with empty chain');
        } else if (ev.exfilVerdict === 'NOT_ENTAILED') {
            // NOT_ENTAILED may legitimately carry an empty chain — no fabrication concern.
            pushCheck(out, 'causal.notEntailed', 'NOT_ENTAILED keeps a real verdict', true);
        } else if (ev.exfilVerdict === 'UNKNOWN') {
            const declaredUnknown = pack.limitations.some((l) => l.includes('UNKNOWN') || l.includes('unresolved') || l.includes('inconclusive'));
            pushCheck(out, 'truthfulness.unknownDeclared', 'UNKNOWN is declared, never inferred', declaredUnknown, 'UNKNOWN verdict without declared limitation');
        }
    }

    // ---- E4 truthfulness: every silent absence is declared ----
    const sawHostless = ev.sink?.host === '' || ev.target?.host === '' || ev.chain.some((e) => e.host === '');
    if (sawHostless) {
        pushCheck(out, 'truthfulness.hostlessDeclared', 'hostless edges are declared', pack.limitations.some((l) => l.includes('host unresolved')), 'hostless edges without declared limitation');
    }
    const sawNullSource = ev.source === null && pack.evidence.mode === 'REAL';
    if (sawNullSource) {
        pushCheck(out, 'truthfulness.unresolvedSourceDeclared', 'unresolved source is declared', pack.limitations.some((l) => l.includes('causal source unresolved')), 'unresolved source without declared limitation');
    }

    // ---- fidelity: match the scanner's actual observations when provided ----
    if (observed?.exfil) {
        if (pack.evidence.mode !== 'REAL') {
            pushCheck(out, 'fidelity.modeMismatch', 'evidence that existed cannot downgrade to SKIPPED/N/A', false, `observed evidence present but pack mode is ${pack.evidence.mode}`);
        } else {
            const packObs = {
                verdict: ev.exfilVerdict,
                confidence: ev.exfilConfidence,
                source: ev.source,
                sink: ev.sink,
                target: ev.target,
                chain: ev.chain,
                transformations: ev.propagation,
                egressObserved: ev.observation.egressObserved,
                execObserved: ev.observation.execObserved,
            };
            const realObs = {
                verdict: observed.exfil.verdict,
                confidence: observed.exfil.confidence,
                source: observed.exfil.source,
                sink: observed.exfil.sink,
                target: observed.exfil.target,
                chain: observed.exfil.causalChain,
                transformations: observed.exfil.transformations,
                egressObserved: observed.exfil.egressObserved,
                execObserved: observed.exfil.execObserved,
            };
            pushCheck(out, 'fidelity.exfil', 'exfil evidence matches the observation', canonicalizeForVerify(packObs) === canonicalizeForVerify(realObs), 'evidence diverges from scanner observation');
        }
    }
    if (observed?.h6aVerdict !== undefined && observed?.h6aVerdict !== null && pack.evidence.mode === 'REAL') {
        pushCheck(out, 'fidelity.h6a', 'h6a verdict matches the observation', ev.h6aVerdict === observed.h6aVerdict, 'h6a verdict diverges from observation');
    }

    out.valid = out.reasons.length === 0;
    return out;
}