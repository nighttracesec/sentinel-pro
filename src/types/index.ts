/**
 * Sentinel: Core Type Definitions
 */

import type { M1Verdict, M1ExfilEvidence, M1ShadowRun } from '@/core/engine/m1_shadow_adapter';

/**
 * Canonical Sentinel-X / M1 evidence surface (contract: sentinel-x/m1-shadow/v1).
 * The adapter remains the single production source of these shapes. Consumers
 * (report, API, UI) type against this file.
 */
export type { M1Verdict, M1ExfilEvidence, M1ShadowRun };

/** Presentation-only canonical evidence block, surfaced on the report level3. */
export interface M1EvidenceBlock {
  contractVersion: string;
  mode: 'REAL' | 'SKIPPED';
  verdict: { hypothesis: 'H6a' | 'P0'; verdict: M1Verdict; confidence: number; reason: string | null } | null;
  exfil: M1ExfilEvidence | null;
  artifacts: { filesSha256: string | null; artifactSha256: string | null; sourceFiles: string[] };
}

/**
 * Evidence Pack — the stable, versioned, hash-sealed evidence contract of a
 * scan operation (contract: evidence-pack/schema/v1). Built deterministically
 * from the observable report (levels + m1Shadow). PRESENTATION ONLY: it never
 * feeds scoring, risk bands or the decision badge.
 *
 * `evidence.mode` distinguishes three epistemically different states:
 *   REAL    — Sentinel-X analyzed this artifact and emitted causal evidence.
 *   SKIPPED — the M1 shadow was skipped (env/input); this is NOT a verdict.
 *   N/A     — the scan path does not run M1 (e.g. manual forensics route).
 */
export interface EvidencePack {
  schema: 'evidence-pack/schema/v1';
  package: {
    repo: string;
    prNumber: number;
    engineVersion: number;
    decision: string;
  };
  artifact: {
    filesSha256: string | null;
    artifactSha256: string | null;
    sourceFiles: string[];
    contentHash: string;
  };
  evidence: {
    mode: 'REAL' | 'SKIPPED' | 'N/A';
    skippedReason?: string;
    h6aVerdict: M1Verdict | null;
    h6aConfidence: number | null;
    exfilVerdict: M1Verdict | null;
    exfilConfidence: number | null;
    source: { kind: string; label: string; line: number } | null;
    propagation: string[];
    sink: { api: string; channel: string; host: string; line: number } | null;
    target: { api: string; channel: string; host: string; line: number } | null;
    chain: M1ExfilEvidence['causalChain'];
    observation: { egressObserved: number | null; execObserved: number | null };
  };
  decisionContext: {
    verdict: string;
    score: number;
    confidence: string;
    band: string;
    primarySignal: string;
    reasoningTraceHash: string;
    engines: string[];
  };
  /** Honest unknowns — never inferred evidence. */
  limitations: string[];
  /**
   * Hash identities (see evidence_pack.ts for the full contract):
   *   content — sha256 of the canonical pack content (EXCLUDES the hashes block);
   *             mutating evidence/provenance/decision facts changes it.
   *   decision — orchestrator decision-context id (traceId: HMAC over
   *             fingerprint:user:hour) → decision + policy inputs + time bucket.
   *   artifact — M1 artifactSha256 (artifact domain address).
   *   pack     — integrity seal over the entire pack except hashes.pack itself.
   */
  hashes: {
    content: string;
    decision: string;
    artifact: string | null;
    pack: string;
  };
}

export interface GitHubRepo {
  id: number;
  name: string;
  fullName: string;
  description: string;
  visibility: 'PUBLIC' | 'PRIVATE';
  defaultBranch: string;
  url: string;
  updatedAt: string;
  language?: string;
  openIssues: number;
  hasSecretScanning?: boolean;
}

export interface ScanLog {
  id: string;
  repo_id: string;
  event_type: string;
  risk_level: number;
  description: string;
  created_at: string;
  evidence_metadata?: string;
  repositories?: {
    github_full_name: string;
  };
}

export interface AdaptiveMetadata {
  intent_signature?: string[];
  diversity?: number;
  composite?: boolean;
  signal_pattern?: string[];
}

export interface ForensicFinding {
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  riskLevel?: number;
  message: string;
  _file?: string; // Canonical filename reference
  description?: string;
  line_number?: number;
  line?: string;
  evidence?: string;
  impact?: string;
  remediation?: string;
  classification?: string;
  occurrences?: number;
  snippet?: string;
  pr_url?: string;
  source_engine?: 'REGEX' | 'AST' | 'HEURISTIC' | string;
  context?: 'PRODUCTION' | 'TEST_FIXTURE' | 'SANDBOX' | string;
  origin?: string;
  analysis_type?: string;
  causalChain?: string[];
  causalHypothesis?: { hypothesis?: string; verdict?: 'ENTAILED' | 'NOT_ENTAILED' | 'UNKNOWN'; reason?: string };
  metadata?: AdaptiveMetadata & Record<string, unknown>;
}

export interface OracleTrace {
  max_risk: number;
  avg_risk: number;
  raw_global: number;
  dampened_score: number;
  jitter_applied: number;
  final_score: number;
  lambda_used: number;
  gamma_used: number;
  confidence_score: number;
}

export interface ScanJobMetadata {
  scan_type: 'BASELINE' | 'PR';
  engine_version?: number;
  risk_score: number;
  execution_time_ms: number;
  breakdown: {
    secrets: number;
    injections: number;
    vulnerable_deps: number;
    files_analyzed: number;
    total_files?: number;
  };
  findings: ForensicFinding[];
  oracle_trace?: OracleTrace;
  topAlerts?: ForensicFinding[];
  diff_stats?: string;
  large_lines?: number;
  large_lines_detail?: { file: string; line: number; reason: string }[];
  totalFiles?: number;
  filesAnalyzed?: number;
  differential?: {
    new_findings: number;
    resolved_findings: number;
    changed_findings: number;
    risk_delta?: number;
    prev_scan_date: string | null;
  };
  prev_scan_date?: string | null;
  content_hash?: string;
  aiPatterns?: { enabled: boolean; findings?: Record<string, unknown>[] };
  correlation?: Record<string, unknown>;
  verdict?: string;
  status?: string;
  why?: string;
  confidence?: string;
  enginePosture?: string;
  primarySignal?: string;
  recommendedAction?: string;
  riskFamilies?: { label: string; count: number; severity: string; samples: ForensicFinding[] }[];
  author?: { login: string; avatar_url: string; html_url: string; created_at: string; public_repos: number; followers: number };
  github_repo_url?: string;
  pr_number?: number;
  filesScanned?: number;
  contract?: { enabled: boolean; violations?: { rule: string; severity: string; message: string; file?: string }[]; summary?: { blocked: boolean; critical: number } };
  verificationChecks?: { id: string; label: string; status: 'pass' | 'fail' | 'warn' | 'info'; detail?: string }[];
  buildIntelligence?: Record<string, unknown> | null;
  sbom?: Record<string, unknown> | null;
  delta?: Record<string, unknown> | null;
  evidence?: M1EvidenceBlock;
  /** GitHub API evidence displayed beside findings; never an engine input. */
  githubEvidence?: {
    schemaVersion: 1;
    source: 'github';
    fetchedAt: string;
    commitSha: string;
    availability: 'available' | 'partial' | 'unavailable';
    unavailableSources: string[];
    checks: Array<{ name: string; status: string; conclusion: string | null; detailsUrl: string | null; annotations: Array<{ path: string; line: number | null; level: string; message: string }> }>;
    codeScanningAlerts: Array<{ number: number; rule: string; severity: string | null; state: string; htmlUrl: string | null; locations: Array<{ path: string; line: number | null }> }>;
  };
  /** Same-file overlap for explanation only; must not affect risk or verdict. */
  githubSentinelCorrelation?: {
    source: 'presentation_only';
    status: 'MATCHES_FOUND' | 'NO_MATCHES' | 'NO_SENTINEL_FINDINGS';
    matches: Array<{ githubSource: 'check_annotation' | 'code_scanning_alert'; githubLabel: string; path: string; sentinelFindingIndex: number }>;
  };
  engineCoverage?: { languages?: string[]; posture?: string; [key: string]: unknown };
}

export interface ScanJob {
  id: string;
  user_id: string;
  repo_full_name: string;
  repo_hash: string;
  pr_number: number | null;
  status: 'PENDING' | 'QUEUED...' | 'ANALYZING (AST/MALWARE)...' | 'PROCESSING' | 'COMPLETED' | 'FAILED';
  created_at: string;
  metadata: ScanJobMetadata;
}

export interface SPLExecutionResult {
  verdict: string;
  score: number;
  band: string;
  engines: string[];
  findings: Array<{ rule: string; severity: string; file: string; description: string; evidence?: string }>;
  timestamp: string;
  content_hash: string;
  execution_time_ms: number;
  raw_response?: Record<string, unknown>;
  evidence?: M1EvidenceBlock | null;
}

export interface GitHubPR {
  number: number;
  title: string;
  user: { login: string };
  base: { ref: string };
  head: { ref: string };
  changed_files: number;
  additions: number;
  deletions: number;
  author_association: string;
}

export type SecurityRuleId =
  | 'no_eval'
  | 'no_child_process'
  | 'no_sockets'
  | 'no_external_domains'
  | 'no_hardcoded_secrets'
  | 'no_chmod'
  | 'no_prototype_pollution'
  | 'no_dynamic_require'
  | 'no_innerHTML'
  | 'no_process_env_secrets'
  | 'no_sql_injection'
  | 'no_unsafe_imports'
  | 'no_pull_request_target'
  | 'no_write_all_permissions'
  | 'no_binary_files'
  | 'no_large_files';

export const SECURITY_RULE_LABELS: Record<SecurityRuleId, string> = {
  no_eval: 'No eval() or new Function()',
  no_child_process: 'No child_process / shell execution',
  no_sockets: 'No outbound network sockets',
  no_external_domains: 'No external domain calls',
  no_hardcoded_secrets: 'No hardcoded secrets',
  no_chmod: 'No chmod / file permission changes',
  no_prototype_pollution: 'No prototype pollution',
  no_dynamic_require: 'No dynamic require()',
  no_innerHTML: 'No innerHTML / DOM XSS',
  no_process_env_secrets: 'No process.env secret access',
  no_sql_injection: 'No SQL injection risk',
  no_unsafe_imports: 'No unsafe imports',
  no_pull_request_target: 'No pull_request_target workflow trigger',
  no_write_all_permissions: 'No write-all permissions',
  no_binary_files: 'No binary files in PR',
  no_large_files: 'No large files (>500 lines)',
};

export const SECURITY_RULE_DESCRIPTIONS: Record<SecurityRuleId, string> = {
  no_eval: 'Blocks eval(), new Function(), setTimeout(string) — dynamic code execution',
  no_child_process: 'Blocks exec(), spawn(), fork(), child_process — shell access',
  no_sockets: 'Blocks fetch(), axios, http, net, WebSocket — outbound connections',
  no_external_domains: 'Blocks calls to non-whitelisted external domains',
  no_hardcoded_secrets: 'Blocks hardcoded API keys, tokens, passwords in code',
  no_chmod: 'Blocks chmod, chown, file permission modifications',
  no_prototype_pollution: 'Blocks __proto__, constructor.prototype access',
  no_dynamic_require: 'Blocks require() with variable/concatenated paths',
  no_innerHTML: 'Blocks innerHTML, outerHTML, document.write — DOM injection',
  no_process_env_secrets: 'Blocks access to process.env with sensitive var names',
  no_sql_injection: 'Blocks raw SQL query construction with string concat',
  no_unsafe_imports: 'Blocks vm, worker_threads, cluster, dgram, net imports',
  no_pull_request_target: 'Blocks pull_request_target workflow trigger (elevated perms)',
  no_write_all_permissions: 'Blocks write-all or contents:write in workflows',
  no_binary_files: 'Blocks .exe, .dll, .so, .wasm, .dylib in PR diffs',
  no_large_files: 'Blocks files with 500+ lines in PR diffs',
};

export interface SecurityContract {
  id: string;
  user_id: string;
  repo_full_name: string | null;
  rules: Record<SecurityRuleId, boolean>;
  created_at: string;
  updated_at: string;
}

export interface ContractViolation {
  ruleId: SecurityRuleId;
  label: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  findingTypes: string[];
  matchedFindings: number;
  files: string[];
}
