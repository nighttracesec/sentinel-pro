/**
 * Evidence Pack builder (contract: evidence-pack/schema/v1).
 *
 * Derives a stable, versioned, hash-sealed evidence pack from the OBSERVABLE
 * report (level1/level3 + optional m1Shadow run). Pure/deterministic: same
 * artifact + same engine/policy → identical pack (including `hashes.pack`).
 *
 * Architectural invariant: PRESENTATION ONLY. The pack is evidence for humans
 * and audit trails; it never feeds scoring, risk orchestration, arbitration or
 * the decision badge. Honest UNKNOWNs are recorded in `limitations` — it never
 * invents host/source/target.
 *
 * Hash semantics (contract evidence-pack/schema/v1) — unambiguous rules:
 *   hashes.content  sha256 of the CANONICAL CONTENT of the pack, with the whole
 *                   `hashes` block excluded. Content = schema + package + artifact
 *                   + evidence + decisionContext + limitations. Any mutation of
 *                   evidence/provenance/decision facts changes it.
 *                   Rule: sha256(canonicalJson(pack_without_hashes)),
 *                   canonicalJson = recursive key-sorted JSON (order-independent).
 *   hashes.decision Orchestrator decision-context id (risk_orchestrator traceId:
 *                   HMAC-SHA256(SENTINEL_TRACE_SALT, fingerprint:user:hour bucket)).
 *                   It binds the Cloud decision to its POLICY INPUTS (identity /
 *                   authorization, input fingerprint) plus a time bucket — it is
 *                   decision + policy inputs, NOT the outcome alone. Changing the
 *                   inputs of the decision run changes it.
 *   hashes.artifact M1 artifact fingerprint (artifactSha256): the address of the
 *                   artifact domain the shadow consumed.
 *   hashes.pack     Integrity seal over the ENTIRE pack except hashes.pack itself:
 *                   sha256(canonicalJson(pack with hashes.pack = '')) — any byte
 *                   tampering is detected.
 *
 * Scope: only /api/scan/pr (scanPR) emits Evidence Packs. /api/forensics/analyze
 * is a manual pipeline WITHOUT M1: its reports carry level3.evidence = null and
 * pack evidence.mode = N/A. Absence is a KNOWN state — never false success.
 */
import { createHash } from 'node:crypto';
import type { EvidencePack, M1EvidenceBlock, M1ShadowRun, M1Verdict } from '@/types';

export const EVIDENCE_PACK_SCHEMA_VERSION = 'evidence-pack/schema/v1' as const;

interface EvidencePackReportLike {
    level1: {
        status: string;
        score: number;
        confidence: string;
        riskBandLabel?: string;
        primarySignal?: string;
    };
    level3: {
        hash: string;
        content_hash?: string;
        rawMathTrace?: string;
        evidence: M1EvidenceBlock | null;
    };
    scan_degraded?: boolean;
}

export interface EvidencePackContext {
    repo: string;
    prNumber: number;
    engineVersion: number;
    report: EvidencePackReportLike;
    m1Shadow?: M1ShadowRun;
}

function sha256Hex(input: string): string {
    return createHash('sha256').update(input).digest('hex');
}

/** Canonical JSON (recursively sorted keys) so packing is byte-stable across runs. */
export function canonicalJson(value: unknown): string {
    if (value === null) return 'null';
    if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
    if (typeof value === 'object') {
        const obj = value as Record<string, unknown>;
        const keys = Object.keys(obj).sort();
        return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}

export function buildEvidencePack(ctx: EvidencePackContext): EvidencePack {
    const { report, m1Shadow } = ctx;
    const l1 = report.level1;
    const l3 = report.level3;
    const evidence = l3.evidence;

    const mode = evidence ? evidence.mode : 'N/A';
    const exfil = evidence?.exfil ?? null;

    const limitations: string[] = [];
    if (report.scan_degraded === true) {
        limitations.push('scan analysis incomplete — no clean verdict can be issued');
    }
    if (mode === 'SKIPPED') {
        limitations.push(m1Shadow?.skippedReason ? `m1 shadow skipped: ${m1Shadow.skippedReason}` : 'm1 shadow skipped — no causal evidence emitted');
    } else if (mode === 'REAL') {
        if (exfil && exfil.verdict === 'UNKNOWN' && exfil.reason) {
            limitations.push(`exfil causality UNKNOWN: ${exfil.reason}`);
        }
        if (exfil && exfil.source === null) {
            limitations.push('causal source unresolved (honest UNKNOWN)');
        }
        if (exfil && exfil.causalChain.some((edge) => edge.host === '')) {
            limitations.push('host unresolved on one or more sink edges (honest UNKNOWN, not inferred)');
        }
    }

    const engines = ['orchestrator'];
    if (mode === 'REAL') {
        if (evidence?.verdict) engines.push('m1-h6a');
        if (exfil) engines.push('m1-exfil');
    } else if (mode === 'SKIPPED') {
        engines.push('m1-shadow-skipped');
    }

const filesSha256 = evidence?.artifacts.filesSha256 ?? m1Shadow?.filesSha256 ?? null;
const artifactSha256 = (evidence?.artifacts.artifactSha256 ?? m1Shadow?.artifactSha256 ?? null) || null;
const sourceFiles = evidence?.artifacts.sourceFiles ?? m1Shadow?.sourceFiles ?? [];

    const pack: EvidencePack = {
        schema: EVIDENCE_PACK_SCHEMA_VERSION,
        package: {
            repo: ctx.repo,
            prNumber: ctx.prNumber,
            engineVersion: ctx.engineVersion,
            decision: l1.status,
        },
        artifact: {
            filesSha256,
            artifactSha256,
            sourceFiles,
            contentHash: l3.content_hash ?? '',
        },
        evidence: {
            mode,
            ...(mode === 'SKIPPED' && m1Shadow?.skippedReason ? { skippedReason: m1Shadow.skippedReason } : {}),
            h6aVerdict: evidence?.verdict?.verdict ?? null,
            h6aConfidence: evidence?.verdict?.confidence ?? null,
            exfilVerdict: exfil?.verdict ?? null,
            exfilConfidence: exfil?.confidence ?? null,
            source: exfil?.source ?? null,
            propagation: exfil?.transformations ?? [],
            sink: exfil?.sink ?? null,
            target: exfil?.target ?? null,
            chain: exfil?.causalChain ?? [],
            observation: {
                egressObserved: exfil?.egressObserved ?? null,
                execObserved: exfil?.execObserved ?? null,
            },
        },
        decisionContext: {
            verdict: l1.status,
            score: l1.score,
            confidence: l1.confidence,
            band: l1.riskBandLabel ?? 'Safe',
            primarySignal: l1.primarySignal ?? 'NONE',
            reasoningTraceHash: sha256Hex(l3.rawMathTrace ?? ''),
            engines,
        },
        limitations,
        hashes: {
            content: '',
            decision: l3.hash,
            artifact: artifactSha256,
            pack: '',
        },
    };

    // content = canonical content of the pack excluding the whole hashes block.
    const { hashes: _hashesPlaceholder, ...packContent } = pack;
    pack.hashes.content = sha256Hex(canonicalJson(packContent));
    // pack = integrity seal over everything except hashes.pack itself.
    pack.hashes.pack = sha256Hex(canonicalJson({ ...pack, hashes: { ...pack.hashes, pack: '' } }));
    return pack;
}