/**
 * Sentinel: Executive Report Builder (Presentation Adapter)
 * Converts raw Orchestrator output into a 3-tier Executive Brief for the Frontend.
 */

import type { EngineCoverageSummary } from './engine_coverage';
import type { M1ShadowRun } from './m1_shadow_adapter';

interface ProvenanceItem {
    type: string;
    _file: string;
    line_number: number;
    riskLevel: number;
    severity: string;
    description: string;
    snippet: string;
    origin: string;
    analysis_type: string;
    metadata?: Record<string, unknown>;
    causalChain?: string[];
    causalHypothesis?: { hypothesis?: string; verdict?: 'ENTAILED' | 'NOT_ENTAILED' | 'UNKNOWN'; reason?: string };
}

interface RiskBand {
    name: string;
    label: string;
    message: string;
    priority: string;
    action: string;
}

interface OrchestratorResult {
    impactScore: number;
    reasoningTrace: string;
    provenance: ProvenanceItem[];
    decision_hash: string;
    riskBand?: RiskBand;
    decision?: string;
    filesAnalyzed?: number;
    contentHash?: string;
    engineCoverage?: EngineCoverageSummary;
    degraded?: boolean;
    /** Sentinel-X / M1 shadow evidence — PRESENTATION ONLY. Never feeds scoring. */
    m1Shadow?: M1ShadowRun;
}

export class ExecutiveReportBuilder {
    static build(repo: string, prNumber: number, orchestratorResult: OrchestratorResult) {
        const { impactScore, reasoningTrace, provenance, decision_hash, riskBand, decision, filesAnalyzed, engineCoverage } = orchestratorResult;
        
        const isSuppressed = impactScore === 0 && provenance && provenance.length > 0;
        const isPrioritized = impactScore > 0;
        // Fail-closed: an UNKNOWN verdict or an explicitly degraded scan is never
        // surfaced as PASS, and its confidence is never reported as High.
        const isDegraded = decision === 'UNKNOWN' || orchestratorResult.degraded === true;

        // --- LEVEL 3 (canonical evidence): Sentinel-X / M1 shadow block ---
        // Presentation-only surface of the M1 shadow evidence contract. Never
        // feeds scoring, risk bands or the decision badge.
        const m1Shadow = orchestratorResult.m1Shadow;
        const evidence = m1Shadow ? {
            contractVersion: m1Shadow.contractVersion,
            mode: m1Shadow.mode,
            verdict: m1Shadow.verdict
                ? { hypothesis: m1Shadow.verdict.hypothesis, verdict: m1Shadow.verdict.verdict, confidence: m1Shadow.verdict.confidence, reason: m1Shadow.verdict.reason }
                : null,
            exfil: m1Shadow.exfilEvidence ?? null,
            artifacts: {
                filesSha256: m1Shadow.filesSha256 ?? null,
                artifactSha256: m1Shadow.artifactSha256 ?? null,
                sourceFiles: m1Shadow.sourceFiles ?? [],
            },
        } : null;

        // --- LEVEL 1: Executive Risk Brief ---
        const topFinding = provenance && provenance.length > 0 ? provenance.sort((a, b) => b.riskLevel - a.riskLevel)[0] : null;
        const primaryIntent = topFinding ? topFinding.type : 'CLEAN';
        const topFile = topFinding ? topFinding._file : '';
        const context = topFile.includes('test') || topFile.includes('spec') || topFile.includes('fixture') ? 'test context' : 'production path';

        const level1 = {
            status: decision || (isPrioritized ? 'REVIEW' : 'PASS'),
            score: Math.round(impactScore),
            primarySignal: isDegraded ? 'ANALYSIS_INCOMPLETE' : (isPrioritized ? primaryIntent : (isSuppressed ? 'SUPPRESSED_NOISE' : 'NONE')),
            why: isDegraded ? 'Scan analysis incomplete or degraded — no clean verdict can be issued.' : (riskBand ? riskBand.message : (isPrioritized ? `${primaryIntent} detected in ${context}.` : 'No significant threats detected.')),
            confidence: isDegraded ? 'Low' : (isPrioritized ? (impactScore > 70 ? 'High' : 'Medium') : 'High'),
            estimatedReviewTime: isPrioritized ? (impactScore > 70 ? '5 min' : '30 sec') : '0 sec',
            riskBandLabel: riskBand ? riskBand.label : 'Safe',
            riskBandPriority: riskBand ? riskBand.priority : 'P4',
            recommendedAction: isDegraded ? 'MANUAL_REVIEW_REQUIRED' : (riskBand ? riskBand.action : 'NO_ACTION'),
            filesAnalyzed: filesAnalyzed || 0,
            findingCount: provenance ? provenance.length : 0,
            enginePosture: engineCoverage?.posture,
        };

        // --- LEVEL 2: Contextual Findings ---
        const suppressedFindings = provenance ? provenance.filter(p => p._file.includes('test') || p._file.includes('spec') || p._file.includes('fixture')) : [];
        const productionFindings = provenance ? provenance.filter(p => !p._file.includes('test') && !p._file.includes('spec') && !p._file.includes('fixture')) : [];

        const level2 = {
            suppressedCount: isSuppressed ? suppressedFindings.length : 0,
            productionCount: productionFindings.length,
            noiseType: isSuppressed ? (context === 'test context' ? 'Test Patterns' : 'Framework Internal') : 'None',
            recommendation: isSuppressed ? 'Consider moving keywords to mock files.' : (productionFindings.length > 0 ? 'Review findings in production paths.' : 'Code looks clean.'),
            topFiles: [...new Set((provenance || []).map(p => p._file))].slice(0, 5),
            engineCoverage,
        };

        // --- LEVEL 3: Forensic Evidence Appendix (Grouped by Risk Family) ---
        const sortedProvenance = provenance ? [...provenance].sort((a, b) => b.riskLevel - a.riskLevel) : [];

        // Semantic grouping: collapse findings into risk families
        const RISK_FAMILIES: Record<string, string[]> = {
            'Staged Kill Chains':    ['STAGED_KILL_CHAIN'],
            'Shell Execution':       ['SHELL_PIVOT', 'DESTRUCTIVE_COMMAND'],
            'Command Injection':     ['OS_COMMAND_EXECUTION', 'OS_COMMAND_INJECTION', 'OS_CAPABILITY_IMPORT'],
            'Dynamic Execution':     ['UNSAFE_EVAL', 'DYNAMIC_REQUIRE'],
            'Data Exfiltration':     ['ENV_SECRET_ACCESS', 'POTENTIAL_HARDCODED_SECRET', 'OUTBOUND_NETWORK'],
            'DOM Injection':         ['DOM_XSS'],
            'Prototype Tampering':   ['PROTOTYPE_POLLUTION'],
            'Behavioral Analysis':   ['BEHAVIOR_GRAPH', 'CONTRIBUTOR_ANOMALY'],
            'Capability Chains':     ['CAPABILITY_CHAIN'],
            'Coordinated Exfil':     ['COORDINATED_NETWORK_EXFIL'],
            'Obfuscation':           ['ENTROPY_CRITICAL', 'INVISIBLE_UNICODE_CRITICAL', 'INVISIBLE_UNICODE_WARNING'],
            'Semantic Intent':       ['SEMANTIC_INTENT', 'ADAPTIVE_ENGINE'],
            'Typosquatting':         ['TYPOSQUATTING_TYPOSQUATTING_ATTEMPT', 'TYPOSQUATTING_EXTENSION_CAMOUFLAGE', 'TYPOSQUATTING_SCOPE_CAMOUFLAGE', 'TYPOSQUATTING_VISUAL_SPOOF_HOMOGLYPH', 'TYPOSQUATTING_BRAND_SUFFIX_SPOOF', 'TYPOSQUATTING_TYPOSQUATTING', 'TYPOSQUATTING_SAFE'],
            'Docker Image Trust':    ['DOCKER_IMAGE_MIMICRY_INTENT', 'DOCKER_MALICIOUS_NAME_INTENT', 'DOCKER_UNPINNED_LATEST', 'DOCKER_UNPINNED_TAG', 'DOCKER_UNVERIFIED_PUBLISHER', 'DOCKER_THIRD_PARTY_REGISTRY'],
        };

        const groupedFindings: Array<{ family: string; maxRisk: number; maxSeverity: string; count: number; samples: typeof sortedProvenance }> = [];
        const ungrouped: typeof sortedProvenance = [];

        for (const [family, types] of Object.entries(RISK_FAMILIES)) {
            const matched = sortedProvenance.filter(p => types.includes(p.type));
            if (matched.length > 0) {
                groupedFindings.push({
                    family,
                    maxRisk: Math.max(...matched.map(m => m.riskLevel)),
                    maxSeverity: matched.sort((a, b) => b.riskLevel - a.riskLevel)[0].severity,
                    count: matched.length,
                    samples: matched.slice(0, 2), // max 2 evidence items per family
                });
            }
        }
        // Catch anything not in a known family
        const allFamilyTypes = Object.values(RISK_FAMILIES).flat();
        sortedProvenance.filter(p => !allFamilyTypes.includes(p.type)).forEach(p => ungrouped.push(p));

        const level3 = {
            evidenceCount: sortedProvenance.length,
            riskFamilies: groupedFindings.sort((a, b) => b.maxRisk - a.maxRisk),
            // Flat samples for backward compatibility with existing frontend
            samples: sortedProvenance.slice(0, 8).map((p) => ({
                type: p.type || 'UNKNOWN',
                _file: p._file || 'unknown_file',
                line_number: p.line_number || 0,
                snippet: p.snippet ? p.snippet.trim().substring(0, 150) : '',
                riskLevel: p.riskLevel || 0,
                severity: p.severity || 'INFO',
                description: p.description || `Pattern match: ${p.type}`,
                analysis_type: p.analysis_type || 'static',
                origin: p.origin,
                metadata: p.metadata,
                causalChain: p.causalChain,
                causalHypothesis: p.causalHypothesis,
            })),
            ungroupedCount: ungrouped.length,
            hash: decision_hash,
            rawMathTrace: reasoningTrace,
            content_hash: orchestratorResult.contentHash,
            // Sentinel-X / M1 canonical evidence (presentation-only, null when absent)
            evidence,
        };

        // --- LEVEL 3: Upstream Breakdown Normalization ---
        const breakdown = {
            secrets: 0,
            injections: 0,
            vulnerable_deps: 0,
            files_analyzed: filesAnalyzed || 0,
        };

        if (provenance) {
            for (const p of provenance) {
                const t = String(p.type || '').toUpperCase();
                if (/(SECRET|CREDENTIAL|ENV_FILE|PASSWORD|API_KEY|PRIVATE_KEY|TOKEN)/.test(t)) {
                    breakdown.secrets++;
                } else if (/(INJECTION|XSS|EVAL|DYNAMIC_EXEC|OS_COMMAND|PROTOTYPE_POLLUTION|EXECUTION)/.test(t)) {
                    breakdown.injections++;
                } else if (/(DEPENDENCY|SUPPLY|LIFECYCLE|LOCKFILE|TYPO|REGISTRY|PACKAGE|SBOM)/.test(t)) {
                    breakdown.vulnerable_deps++;
                }
            }
        }

        return {
            repo,
            prNumber,
            level1,
            level2,
            level3,
            breakdown,
            engineCoverage,
            risk_score: impactScore / 100,
            scan_degraded: isDegraded,
            timestamp: new Date().toISOString()
        };
    }
}
