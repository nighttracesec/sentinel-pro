/**
 * M1Shadow Adapter — the ONLY production boundary between the Cloud runtime
 * and the Sentinel-X / M1 causal engine (contract: sentinel-x/m1-shadow/v1).
 *
 * Architectural invariant (contract v3, shadow-first / phase 0):
 *   M0 / Sentinel Core remains the SOLE global decision authority. M1 runs
 *   strictly in SHADOW: it observes the exact same artifact M0 consumed and
 *   emits additional CAUSAL EVIDENCE for the presentation layer only. Its
 *   output NEVER feeds back into scoring, risk orchestrator, arbitration or
 *   the global decision badge.
 *
 * This file is the single boundary between product code and the promoted M1
 * engine (src/core/engine/sentinel_x/). pr_scanner_service must never import
 * that tree directly. The M1 engine never reads decisions; errors here are
 * trapped and degrade to { mode: 'SKIPPED' } — M0 behavior is byte-identical
 * with or without this adapter.
 */

const cjsRequire = require;

export const M1_SHADOW_CONTRACT_VERSION = 'sentinel-x/m1-shadow/v1';

export type M1Verdict = 'ENTAILED' | 'NOT_ENTAILED' | 'UNKNOWN';

export interface M1H6aVerdict {
    hypothesis: 'H6a';
    verdict: M1Verdict;
    mechanism: string | null;
    evidenceStrength: 'strong' | 'moderate' | 'weak' | 'none' | null;
    confidence: number;
    /** Present when verdict is UNKNOWN (completeness.unknownReason). */
    reason: string | null;
    /** Human-readable causal steps (from H6a proof). Empty when NOT_ENTAILED. */
    proofChain: string[];
    whyM1Won: string[];
    assistedProofCount: number;
    analysisState: {
        analysisComplete: boolean;
        analysisTruncated: boolean;
        budgetExceeded: boolean;
        unsupportedConstructs: string[];
    };
}

/**
 * H-EXFIL-DATA causal evidence (contract sibling of H6a). Same shadow-first
 * invariant: presentation only, never feeds scoring/arbitration. Carries the
 * structured chain SOURCE (exec/env/recon seed) → TRANSFORM → NETWORK SINK for
 * every verified data-flow edge produced by the exfilCausality engine.
 */
export interface M1ExfilEvidence {
    hypothesis: 'H-EXFIL-DATA' | 'P0-EXFIL-DATA';
    verdict: M1Verdict;
    confidence: number;
    /** Proof/reason: whyOf() — human-readable explanation of the verdict. */
    reason: string;
    source: { kind: string; label: string; line: number } | null;
    transformations: string[];
    /** The network egress sink the data reached (api/channel/host/line). */
    target: { api: string; channel: string; host: string; line: number } | null;
    sink: { api: string; channel: string; host: string; line: number } | null;
    /** Verified data-flow edges: file/line, sourceKinds, sourceLabels, sinkApi, host, viaSummary, confidence. */
    causalChain: Array<{
        filePath: string;
        line: number;
        sourceKinds: string[];
        sourceLabels: string[];
        sinkApi: string;
        channel: string;
        host: string;
        viaSummary: boolean;
        confidence: number;
    }>;
    egressObserved: number;
    execObserved: number;
}

export interface M1ShadowRun {
    contractVersion: string;
    mode: 'REAL' | 'SKIPPED';
    skippedReason?: string;
    /** Artifact identity: the same files M0 processed (rule: no arbitrary inputs). */
    id: string;
    /**
     * sha256 over `files.map(f => f.patch || '').join('\n')` — the EXACT
     * content address PRScannerService computes as its `contentHash`, over the
     * SAME array instance the caller passes. This is the M0↔M1 identity anchor:
     * it binds M1's input to the full PR artifact M0 consumed, not to a
     * reconstruction. `artifactSha256` then covers only the JS/manifest subset.
     */
    filesSha256: string;
    /** Content address (ordered `name\ncontent`) of the subset M1 analyzed. */
    artifactSha256: string;
    sourceFiles: string[];
    input: { fileCount: number; filesSelected: number; sourceFiles: number; bytes: number };
    verdict?: M1H6aVerdict;
    /** H-EXFIL-DATA causal evidence (present whenever mode === 'REAL'). */
    exfilEvidence?: M1ExfilEvidence;
    driver?: {
        latencyMs: number;
        memoryBytes: number;
        graphNodes: number;
        graphEdges: number;
        analyzerMode: string;
        implementedHypotheses: string[];
        timestamp: string;
    };
}

export interface PRFileLike {
    filename?: string;
    path?: string;
    patch?: string;
    status?: string;
}

export interface EnrichableFinding {
    type: string;
    _file?: string;
    origin?: string;
    analysis_type?: string;
    riskLevel?: number;
    metadata?: Record<string, unknown>;
}

/** Finding types the H6a causal verdict speaks to (download→write→exec/require identity). */
const CAUSAL_ATTACH_TYPES = new Set([
    'DYNAMIC_REQUIRE',
    'UNSAFE_EVAL',
    'OS_COMMAND_EXECUTION',
    'OS_COMMAND_INJECTION',
    'SHELL_PIVOT',
    'MALICIOUS_DOWNLOAD_EXEC_CHAIN',
    'DOWNLOAD_AND_EXECUTE',
    'STAGED_KILL_CHAIN',
    'CAPABILITY_CHAIN',
    'BEHAVIOR_GRAPH',
    'DESTRUCTIVE_COMMAND',
]);

/** Finding types the H-EXFIL-DATA causal verdict speaks to (data → network egress). */
const EXFIL_ATTACH_TYPES = new Set([
    'OUTBOUND_NETWORK',
    'NETWORK_REQUEST',
    'CREDENTIAL_EXFILTRATION',
    'FILE_EXFILTRATION',
    'DATA_EXFILTRATION',
    'COORDINATED_NETWORK_EXFIL',
    'SUSPICIOUS_NETWORK_CALL',
]);

const SOURCE_RE = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;
const MANIFEST_RE = /(^|\/)package\.json$/i;

const MAX_SOURCE_FILES = 200;
const MAX_FINDINGS_ENRICHED = 8;
const DEFAULT_MAX_TIME_MS = 2500;
const MAX_ENTRY_BYTES = 512 * 1024;

function normPath(p: string | undefined): string {
    return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/{2,}/g, '/');
}

function sha256Hex(input: string): string {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const crypto = require('crypto');
    return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/** Project driver.exfilCausality → canonical M1ExfilEvidence (presentation only). */
function exfilEvidenceOf(ec: {
    verdict?: string;
    confidence?: number;
    why?: string;
    egressObserved?: number;
    execObserved?: number;
    provenance?: {
        source?: { sourceKind?: string; sourceLabel?: string; line?: number } | null;
        transformations?: string[];
        sink?: { api?: string; channel?: string; host?: string; line?: number } | null;
        edges?: Array<{
            filePath?: string;
            line?: number;
            sourceKinds?: string[];
            sourceLabels?: string[];
            sinkApi?: string;
            channel?: string;
            host?: string;
            viaSummary?: boolean;
            confidence?: number;
        }>;
    };
}): M1ExfilEvidence {
    const prov = ec.provenance;
    const edges = (Array.isArray(prov?.edges) ? prov.edges : []).filter(Boolean);
    return {
        hypothesis: 'H-EXFIL-DATA',
        verdict: ec.verdict === 'ENTAILED' || ec.verdict === 'NOT_ENTAILED' ? ec.verdict : 'UNKNOWN',
        confidence: Number(ec.confidence) || 0,
        reason: String(ec.why || ''),
        source: prov?.source
            ? { kind: String(prov.source.sourceKind || ''), label: String(prov.source.sourceLabel || ''), line: Number(prov.source.line) || 0 }
            : null,
        transformations: Array.isArray(prov?.transformations) ? prov.transformations : [],
        target: prov?.sink ? { api: String(prov.sink.api || ''), channel: String(prov.sink.channel || ''), host: String(prov.sink.host || ''), line: Number(prov.sink.line) || 0 } : null,
        sink: prov?.sink ? { api: String(prov.sink.api || ''), channel: String(prov.sink.channel || ''), host: String(prov.sink.host || ''), line: Number(prov.sink.line) || 0 } : null,
        causalChain: edges.map((e) => ({
            filePath: String(e.filePath || ''),
            line: Number(e.line) || 0,
            sourceKinds: Array.isArray(e.sourceKinds) ? e.sourceKinds : [],
            sourceLabels: Array.isArray(e.sourceLabels) ? e.sourceLabels : [],
            sinkApi: String(e.sinkApi || ''),
            channel: String(e.channel || ''),
            host: String(e.host || ''),
            viaSummary: Boolean(e.viaSummary),
            confidence: Number(e.confidence) || 0,
        })),
        egressObserved: Number(ec.egressObserved) || 0,
        execObserved: Number(ec.execObserved) || 0,
    };
}

/** Human-readable Topo steps (source → sink) used to enrich egress findings. */
function exfilChainSteps(ec: {
    provenance?: {
        edges?: Array<{
            filePath?: string;
            line?: number;
            sourceKinds?: string[];
            sourceLabels?: string[];
            sinkApi?: string;
            channel?: string;
            host?: string;
            viaSummary?: boolean;
        }>;
    };
}): string[] {
    const edges = (Array.isArray(ec?.provenance?.edges) ? ec.provenance.edges : []).filter(Boolean);
    return edges
        .slice(0, 5)
        .map((e) => {
            const srcKind = (e.sourceKinds || []).join('+') || 'DATA';
            const srcLabel = (e.sourceLabels || []).slice(0, 2).join(',').slice(0, 48);
            const loc = e.filePath ? `@${e.filePath}:${e.line || 0}` : '';
            const via = e.viaSummary ? ' (via summary)' : '';
            return `${srcKind}(${srcLabel})${loc} → ${e.sinkApi} ${e.channel || ''}${e.host ? ' ' + e.host : ''}${via}`;
        })
        .filter((s) => s.length > 0);
}

/**
 * Mirrors PRScannerService.patchToContent so M1 consumes the SAME content M0
 * analyzed (identical artifact contract). Never accepts external/arbitrary input.
 */
export function patchToContent(patch?: string): string | null {
    if (!patch) return null;
    const trimmed = patch.replace(/^\s+|\s+$/g, '');
    if (!trimmed) return null;
    const isUnifiedDiff = (/^---\s/m.test(patch) && /^\+\+\+\s/m.test(patch)) || /^@@\s/m.test(patch);
    if (!isUnifiedDiff) return patch;
    const lines = patch
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.substring(1));
    return lines.length > 0 ? lines.join('\n') : null;
}

export class M1ShadowAdapter {
    static readonly contractVersion = M1_SHADOW_CONTRACT_VERSION;

    static isEnabled(): boolean {
        return process.env.SENTINEL_X_SHADOW !== 'off';
    }

    /**
     * Runs Sentinel-X (H6a) in shadow over the artifact M0 already consumed.
     * Never throws: any failure becomes { mode: 'SKIPPED' }.
     */
    static run(files: PRFileLike[], id: string, opts?: { maxTimeMs?: number }): M1ShadowRun {
        // M0's content address over the SAME array instance: mirrors
        // PRScannerService.scanPR `contentHash` (raw patch strings, `\n` joined).
        const filesSha256 = sha256Hex(
            files.map((f) => f.patch || '').join('\n'),
        );

        const skipped = (reason: string): M1ShadowRun => ({
            contractVersion: M1_SHADOW_CONTRACT_VERSION,
            mode: 'SKIPPED',
            skippedReason: reason,
            id,
            filesSha256,
            artifactSha256: '',
            sourceFiles: [],
            input: { fileCount: files.length, filesSelected: 0, sourceFiles: 0, bytes: 0 },
        });

        if (!M1ShadowAdapter.isEnabled()) return skipped('DISABLED_BY_ENV');
        if (!files || files.length === 0) return skipped('NO_FILES');

        const selected: { name: string; content: string }[] = [];
        let bytes = 0;
        for (const f of files) {
            if (f.status === 'removed') continue;
            const name = normPath(f.filename || f.path);
            if (!SOURCE_RE.test(name) && !MANIFEST_RE.test(name)) continue;
            const content = patchToContent(f.patch);
            if (!content) continue;
            if (Buffer.byteLength(content, 'utf8') > MAX_ENTRY_BYTES) continue;
            selected.push({ name, content });
            bytes += Buffer.byteLength(content, 'utf8');
            if (selected.length >= MAX_SOURCE_FILES) break;
        }
        if (selected.length === 0) return skipped('NO_SOURCE_FILES');

        // Artifact identity: content-addressed over exactly what M0 processed.
        const artifactSha256 = sha256Hex(selected.map((s) => `${s.name}\n${s.content}`).join('\n---\n'));

        const startedAt = Date.now();
        try {
            // Lazy load: the M1 engine is only demanded when a shadow run is real,
            // and a driver-load failure degrades to SKIPPED (never leaks into M0).
            const m1Driver = cjsRequire('./sentinel_x/driver.js');
            const out = m1Driver.analyze(
                { id, files: selected, maxTimeMs: opts?.maxTimeMs ?? DEFAULT_MAX_TIME_MS },
                {},
            );
            const latencyMs = Date.now() - startedAt;
            const h6 = (out.hypothesisResults || []).find((h: { hypothesis: string }) => h.hypothesis === 'H6a');

            const verdict: M1H6aVerdict = h6
                ? {
                      hypothesis: 'H6a',
                      verdict: h6.verdict === 'ENTAILED' || h6.verdict === 'NOT_ENTAILED' ? h6.verdict : 'UNKNOWN',
                      mechanism: h6.mechanism || null,
                      evidenceStrength: h6.evidenceStrength || null,
                      confidence: Number(out.confidence) || 0,
                      reason: (h6.completeness && h6.completeness.unknownReason) || null,
                      proofChain: (h6.proof || [])
                          .map((p: { step?: string }) => String(p.step || ''))
                          .filter(Boolean)
                          .slice(0, 5),
                      whyM1Won: Array.isArray(h6.whyM1Won) ? h6.whyM1Won : [],
                      assistedProofCount: Array.isArray(h6.assistedProof) ? h6.assistedProof.length : 0,
                      analysisState: {
                          analysisComplete: Boolean(h6.completeness && h6.completeness.analysisComplete),
                          analysisTruncated: Boolean(h6.completeness && h6.completeness.analysisTruncated),
                          budgetExceeded: Boolean(h6.completeness && h6.completeness.budgetExceeded),
                          unsupportedConstructs: Array.isArray(h6.completeness && h6.completeness.unsupportedConstructs)
                              ? h6.completeness.unsupportedConstructs
                              : [],
                      },
                  }
                : {
                      hypothesis: 'H6a',
                      verdict: 'UNKNOWN',
                      mechanism: null,
                      evidenceStrength: null,
                      confidence: 0,
                      reason: 'H6_RESULT_MISSING',
                      proofChain: [],
                      whyM1Won: [],
                      assistedProofCount: 0,
                      analysisState: {
                          analysisComplete: false,
                          analysisTruncated: false,
                          budgetExceeded: false,
                          unsupportedConstructs: [],
                      },
                  };

            return {
                contractVersion: M1_SHADOW_CONTRACT_VERSION,
                mode: 'REAL',
                id,
                filesSha256,
                artifactSha256,
                sourceFiles: selected.map((s) => s.name),
                input: { fileCount: files.length, filesSelected: selected.length, sourceFiles: selected.filter((s) => SOURCE_RE.test(s.name)).length, bytes },
                verdict,
                exfilEvidence: out.exfilCausality ? exfilEvidenceOf(out.exfilCausality) : undefined,
                driver: {
                    latencyMs,
                    memoryBytes: Number(out.memory) || 0,
                    graphNodes: Number(out.analyzerStats && out.analyzerStats.graphNodes) || 0,
                    graphEdges: Number(out.analyzerStats && out.analyzerStats.graphEdges) || 0,
                    analyzerMode: (out.analyzerStats && out.analyzerStats.mode) || 'STANDARD',
                    implementedHypotheses: Array.isArray(out.implementedHypotheses) ? out.implementedHypotheses : [],
                    timestamp: new Date().toISOString(),
                },
            };
        } catch (e) {
            return skipped(`ENGINE_ERROR:${String((e as Error).message || e).slice(0, 160)}`);
        }
    }

    /**
     * Attaches the shadow causal verdict to matching M0 findings. PRESENTATION
     * ONLY — the findings' risk/severity/decision semantics are untouched.
     */
    static enrich<T extends EnrichableFinding>(findings: T[], run: M1ShadowRun): { findings: T[]; attached: number } {
        if (run.mode !== 'REAL') return { findings, attached: 0 };
        const sourceSet = new Set(run.sourceFiles.map((s) => normPath(s)));
        const verdict = run.verdict;
        const exfil = run.exfilEvidence;

        let attached = 0;
        const enriched: T[] = findings
            .slice()
            .sort((a, b) => ((b as { riskLevel?: number }).riskLevel || 0) - ((a as { riskLevel?: number }).riskLevel || 0))
            .map((f) => {
                if (!verdict || attached >= MAX_FINDINGS_ENRICHED) return f;
                const file = normPath(f._file);
                const fileMatches = sourceSet.has(file);
                if (!fileMatches || !CAUSAL_ATTACH_TYPES.has(String(f.type).toUpperCase())) return f;
                attached += 1;

                return {
                    ...f,
                    causalHypothesis: {
                        hypothesis: 'H6a',
                        verdict: verdict.verdict,
                        reason: verdict.verdict === 'UNKNOWN' ? verdict.reason || 'ANALYSIS_INCONCLUSIVE' : undefined,
                    },
                    causalChain: verdict.verdict === 'ENTAILED' && verdict.proofChain.length > 0 ? verdict.proofChain : undefined,
                    origin: 'causal',
                    metadata: {
                        ...(f.metadata || {}),
                        m1Shadow: {
                            contractVersion: M1_SHADOW_CONTRACT_VERSION,
                            verdict: verdict.verdict,
                            evidenceStrength: verdict.evidenceStrength,
                            mechanism: verdict.mechanism,
                            confidence: verdict.confidence,
                            whyM1Won: verdict.whyM1Won,
                            assistedProofCount: verdict.assistedProofCount,
                            analysisState: verdict.analysisState,
                        },
                    },
                } as T;
            });

        if (exfil) {
            const exfilSteps = exfilChainSteps({ provenance: { edges: exfil.causalChain } });
            const enrichedWithExfil = enriched.map((f) => {
                if (attached >= MAX_FINDINGS_ENRICHED || (f as { causalHypothesis?: unknown }).causalHypothesis) return f;
                const file = normPath(f._file);
                const fileMatches = sourceSet.has(file);
                if (!fileMatches || !EXFIL_ATTACH_TYPES.has(String(f.type).toUpperCase())) return f;
                attached += 1;

                return {
                    ...f,
                    causalHypothesis: {
                        hypothesis: 'H-EXFIL-DATA',
                        verdict: exfil.verdict,
                        reason: exfil.verdict === 'UNKNOWN' ? exfil.reason || 'ANALYSIS_INCONCLUSIVE' : undefined,
                    },
                    causalChain: exfil.verdict === 'ENTAILED' && exfilSteps.length > 0 ? exfilSteps : undefined,
                    origin: 'causal',
                    metadata: {
                        ...(f.metadata || {}),
                        m1Shadow: {
                            contractVersion: M1_SHADOW_CONTRACT_VERSION,
                            hypothesis: 'H-EXFIL-DATA',
                            verdict: exfil.verdict,
                            mechanism: exfil.verdict === 'ENTAILED' ? 'data-flow' : null,
                            confidence: exfil.confidence,
                            reason: exfil.reason,
                            egressObserved: exfil.egressObserved,
                            execObserved: exfil.execObserved,
                        },
                    },
                } as T;
            });
            return { findings: enrichedWithExfil, attached };
        }

        return { findings: enriched, attached };
    }
}