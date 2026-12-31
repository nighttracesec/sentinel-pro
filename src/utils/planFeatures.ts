export type PlanId = 'PRO' | 'PRO_QUANTUM' | 'ENTERPRISE';

export interface PlanSummary {
  id: PlanId;
  name: string;
  price: string;
  priceNumeric: number;
  duration: string;
  description: string;
  highlight: boolean;
}

export interface PlanCapabilities {
  // Behavioral flags — authorization reads these, never plan names.
  prScanning: boolean;
  baselineScanning: boolean;
  githubAppAutoScan: boolean;
  apiAccess: boolean;
  reportSigningCertified: boolean;
  remote_scan: boolean;
  contribute: boolean;
  runtimeFleetEnabled: boolean;
  runtimeMaxHosts: number;
  runtimeIncidentIntel: boolean;
  // Operational quotas
  EDS_MODE: string;
  EXPLAINABILITY_LEVEL: number;
  MAX_REPOS: number;
  RETENTION_DAYS: number;
  SANDBOX_LIMIT: number;
  ORCHESTRATOR_TIER: string;
  MAX_BASELINE_FILES: number;
  // Monthly allowance of full-engine API consumption. Internally charged per
  // API call (usage_logs.api_calls). Commercially each unit is a "pulso"
  // (pulse): the capabilities envelope surfaces it as limits.pulsesPerMonth.
  API_REQUESTS_PER_MONTH: number;
  /** Server-verified hosted scan runs; local/offline scans do not consume this. */
  SCAN_RUNS_PER_MONTH: number;
  MAX_COLLABORATORS: number;
  MAX_SHARE_DURATION_MS: number;
  /** Initial collaboration limits; owner is not counted as an external member. */
  MAX_GROUPS: number;
  MAX_GROUP_MEMBERS: number;
  MAX_GROUP_REPOSITORIES: number;
  MAX_GROUP_INTEGRATION_KEYS: number;
  GROUP_ACTIVITY_RETENTION_DAYS: number;
}

export interface FeatureRow {
  feature: string;
  enterprise: boolean | string;
}

export interface FeatureSection {
  category: string;
  rows: FeatureRow[];
}

export const PLAN_SUMMARIES: PlanSummary[] = [
  {
    id: 'PRO',
    name: 'SENTINEL CLOUD',
    price: '20.00',
    priceNumeric: 20.0,
    duration: '/MONTH',
    description: 'Single plan: 10,000 API pulses per month shared across unlimited accounts and machines. Full access to the Sentinel Cloud engine, Oracle PR/repository intelligence, Audit orchestration, Runtime evidence analysis, and complete scan/event history with machine filters.',
    highlight: true,
  },
];

export const PLAN_ORDER: PlanId[] = ['PRO'];

export const ZERO_CAPABILITIES: PlanCapabilities = {
  prScanning: false,
  baselineScanning: true,   // always free
  githubAppAutoScan: false,
  apiAccess: false,
  reportSigningCertified: false,
  remote_scan: false,
  contribute: false,
  runtimeFleetEnabled: true,
  runtimeMaxHosts: 1,
  runtimeIncidentIntel: false,
  EDS_MODE: 'basic',
  EXPLAINABILITY_LEVEL: 0,
  MAX_REPOS: 0,
  RETENTION_DAYS: 0,
  SANDBOX_LIMIT: 0,
  ORCHESTRATOR_TIER: 'none',
  MAX_BASELINE_FILES: 0,
  API_REQUESTS_PER_MONTH: 0,
  SCAN_RUNS_PER_MONTH: 0,
  MAX_COLLABORATORS: 0,
  MAX_SHARE_DURATION_MS: 0,
  MAX_GROUPS: 0,
  MAX_GROUP_MEMBERS: 0,
  MAX_GROUP_REPOSITORIES: 0,
  MAX_GROUP_INTEGRATION_KEYS: 0,
  GROUP_ACTIVITY_RETENTION_DAYS: 0,
};

export const PLAN_CAPABILITIES: Record<PlanId, PlanCapabilities> = {
  PRO: {
    prScanning: true,
    baselineScanning: true,
    githubAppAutoScan: false,
    apiAccess: false,
    reportSigningCertified: false,
    remote_scan: false,
    contribute: false,
    runtimeFleetEnabled: true,
    runtimeMaxHosts: 3,
    runtimeIncidentIntel: false,
    EDS_MODE: 'standard',
    EXPLAINABILITY_LEVEL: 1,
    MAX_REPOS: 3,
    RETENTION_DAYS: 30,
    SANDBOX_LIMIT: 0,
    ORCHESTRATOR_TIER: 'basic',
    MAX_BASELINE_FILES: 250,
    API_REQUESTS_PER_MONTH: 0,
    SCAN_RUNS_PER_MONTH: 50,
    MAX_COLLABORATORS: 1,
    MAX_SHARE_DURATION_MS: 7 * 24 * 60 * 60 * 1000,
    MAX_GROUPS: 1,
    MAX_GROUP_MEMBERS: 1,
    MAX_GROUP_REPOSITORIES: 1,
    MAX_GROUP_INTEGRATION_KEYS: 1,
    GROUP_ACTIVITY_RETENTION_DAYS: 30,
  },
  PRO_QUANTUM: {
    prScanning: true,
    baselineScanning: true,
    githubAppAutoScan: true,
    apiAccess: true,
    reportSigningCertified: false,
    remote_scan: true,
    contribute: true,
    runtimeFleetEnabled: true,
    runtimeMaxHosts: 10,
    runtimeIncidentIntel: true,
    EDS_MODE: 'aggressive',
    EXPLAINABILITY_LEVEL: 2,
    MAX_REPOS: 10,
    RETENTION_DAYS: 90,
    SANDBOX_LIMIT: 100,
    ORCHESTRATOR_TIER: 'advanced',
    MAX_BASELINE_FILES: 500,
    API_REQUESTS_PER_MONTH: 5000,
    SCAN_RUNS_PER_MONTH: 250,
    MAX_COLLABORATORS: 10,
    MAX_SHARE_DURATION_MS: 90 * 24 * 60 * 60 * 1000,
    MAX_GROUPS: 10,
    MAX_GROUP_MEMBERS: 10,
    MAX_GROUP_REPOSITORIES: 10,
    MAX_GROUP_INTEGRATION_KEYS: 10,
    GROUP_ACTIVITY_RETENTION_DAYS: 90,
  },
  ENTERPRISE: {
    prScanning: true,
    baselineScanning: true,
    githubAppAutoScan: true,
    apiAccess: true,
    reportSigningCertified: true,
    remote_scan: true,
    contribute: true,
    runtimeFleetEnabled: true,
    runtimeMaxHosts: 25,
    runtimeIncidentIntel: true,
    EDS_MODE: 'oracle',
    EXPLAINABILITY_LEVEL: 3,
    MAX_REPOS: 9999,
    RETENTION_DAYS: 365,
    SANDBOX_LIMIT: 999999,
    ORCHESTRATOR_TIER: 'full',
    MAX_BASELINE_FILES: 1000,
    API_REQUESTS_PER_MONTH: 100000,
    SCAN_RUNS_PER_MONTH: 2500,
    MAX_COLLABORATORS: 9999,
    MAX_SHARE_DURATION_MS: 365 * 24 * 60 * 60 * 1000,
    MAX_GROUPS: 100,
    MAX_GROUP_MEMBERS: 100,
    MAX_GROUP_REPOSITORIES: 100,
    MAX_GROUP_INTEGRATION_KEYS: 100,
    GROUP_ACTIVITY_RETENTION_DAYS: 365,
  },
};

export const DETAILED_FEATURES: FeatureSection[] = [
  {
    category: 'Scanner Engine',
    rows: [
      { feature: 'LiteScanner — local regex rules for secrets, OS, network, eval, and obfuscation', enterprise: true },
      { feature: 'JS/TS AST Analysis — Acorn-backed source/sink signals, prototype pollution, reverse shell patterns', enterprise: true },
      { feature: 'Engine Coverage Disclosure — per-scan language depth, confidence, and non-JS limitations', enterprise: true },
      { feature: 'Lifecycle + Lockfile Analysis — package.json scripts, lockfile poisoning, registry hijack', enterprise: true },
      { feature: 'Binary + Entropy + Unicode Detection — WASM profiling, high-entropy payloads, zero-width chars', enterprise: true },
      { feature: 'Config Integrity — .npmrc/.yarnrc registry override, proxy injection, auth bypass', enterprise: true },
      { feature: 'Supply Chain Shield — npm/pip/docker typosquatting (Levenshtein), scope abuse, trust scoring', enterprise: true },
    ],
  },
  {
    category: 'Analysis & Correlation',
    rows: [
      { feature: 'Kill Chain Builder — correlates findings into SUPPLY_CHAIN_EXECUTION, RCE, EXFILTRATION chains', enterprise: true },
      { feature: 'Risk Orchestrator — signal aggregation, jitter quantization, risk band classification (P0–P4)', enterprise: true },
      { feature: 'Scoring Engine — context-weighted, semantic dedup, path-based noise reduction, EDS multiplier', enterprise: true },
      { feature: 'Confidence Scorer — adaptive signal accumulation, intent grouping, campaign fingerprinting', enterprise: true },
      { feature: 'Trigger Level Orchestration — 3-level escalation (fast scan → semantic → deep execution graph)', enterprise: true },
      { feature: 'Author Baseline Analyzer — PR trait comparison vs historical baseline, anomaly detection', enterprise: true },
    ],
  },
  {
    category: 'Reports & Governance',
    rows: [
      { feature: 'Executive Report Builder — 3-tier: Risk Brief, Technical Evidence, Raw Provenance', enterprise: true },
      { feature: 'Policy Engine — exposure levels, redaction modes, enforcement modes (strict/advisory)', enterprise: true },
      { feature: 'PR Policy Engine — path-based rules (no-modify, require-review), wildcard matching', enterprise: true },
      { feature: 'Forensic Audit — git blame trace, responsible author pinpointing', enterprise: true },
      { feature: 'HMAC-SHA256 Report Signing — Enterprise Certified integrity', enterprise: true },
      { feature: 'Cryptographic Audit Trail — SHA-256 chained, tamper-evident, verifiable chain', enterprise: true },
    ],
  },
  {
    category: 'Infrastructure',
    rows: [
      { feature: 'Cloud Dashboard — real-time scan results, trends, differential comparison', enterprise: true },
      { feature: 'GitHub PR Webhook — auto-scan on pull_request opened/synchronized', enterprise: true },
      { feature: 'Max Tracked Repositories', enterprise: 'Up to 9,999' },
      { feature: 'Data Retention (cloud metadata)', enterprise: '365 days' },
      { feature: 'AES-256-GCM Evidence Encryption', enterprise: true },
      { feature: 'API request allowance (separate from scan units)', enterprise: '100,000 requests/month' },
      { feature: 'SSO/SAML, SCIM, SLA, and dedicated support', enterprise: 'Not currently available' },
    ],
  },
  {
    category: 'CLI Tools (all plans)',
    rows: [
      { feature: 'Local SAST scanning — scan any file/directory offline (unlimited repos)', enterprise: true },
      { feature: 'npm Package Verification — downloads tarball, scans without installing', enterprise: true },
      { feature: 'Signal Vault — local SQLite historical tracking', enterprise: true },
      { feature: 'OS Guard — npm/pip/yarn/pnpm/cargo/docker shell interception', enterprise: true },
      { feature: 'File Classification — marks sensitive files, pre-commit hooks', enterprise: true },
      { feature: 'Baseline Management — dependency hash snapshots, drift detection', enterprise: true },
      { feature: 'Integrity Manager — self-validation, PATH poisoning detection', enterprise: true },
    ],
  },
];

export const UPGRADE_PLANS = [
  {
    name: 'PRO',
    price: '39.99',
    duration: 'PER MONTH',
    features: [
      'Up to 3 tracked repositories',
      '50 hosted PR scan runs per month',
      'Manual PR scans and baseline scans',
      '30 days of scan metadata retention',
      'Standard analysis profile; one configured group, member and shared repository',
      'No Cloud API access or GitHub App auto-scan',
    ],
    description: 'For individuals and small teams who want to run Cloud PR and baseline scans on demand.',
  },
  {
    name: 'PRO QUANTUM',
    price: '79.99',
    duration: 'PER MONTH',
    features: [
      'Up to 10 repositories',
      '250 hosted scan runs and 5,000 API requests per month',
      'GitHub App auto-scan on pull requests',
      'Advanced analysis profile and configured sandbox limit of 100',
      '90-day scan metadata retention',
      'Configured collaboration: 10 groups, members and shared repositories',
    ],
    description: 'For engineering teams that need automated PR coverage and operational security context. “Quantum” is the plan name, not a claim of quantum computing.',
  },
  {
    name: 'ENTERPRISE',
    price: '789.99',
    duration: 'PER MONTH',
    features: [
      'Up to 9,999 tracked repositories',
      '2,500 hosted scan runs and 100,000 API requests per month',
      '365 days of scan metadata retention',
      'Certified HMAC report signing',
      'Configured collaboration: 100 groups, members and shared repositories',
      'SSO/SAML, SCIM, custom detection rules, SLA, and dedicated support are not currently available',
    ],
    description: 'For organizations needing higher configured capacity, API access and certified report signing.',
  },
];

export function getCapabilities(plan: string | null | undefined): PlanCapabilities {
  const normalized = (plan || '').trim().toUpperCase().replace(/\s+/g, '_');
  if (!normalized || normalized === 'FREE') {
    return ZERO_CAPABILITIES;
  }
  if (normalized === 'QUANTUM') return PLAN_CAPABILITIES.PRO_QUANTUM;
  return (PLAN_CAPABILITIES as Record<string, PlanCapabilities>)[normalized] || ZERO_CAPABILITIES;
}

export function getPlanIndex(name: string): number {
  const idx = PLAN_ORDER.indexOf(name as PlanId);
  return idx;
}

export function getPlanPrice(planName: string): number {
  const normalized = planName.trim().toUpperCase().replace(/\s+/g, '_');
  const plan = PLAN_SUMMARIES.find(p => p.id === normalized || p.name === planName);
  return plan?.priceNumeric ?? 0;
}

export function getPlanByPrice(amount: number): string | null {
  const map: Record<number, string> = { 39.99: 'PRO', 79.99: 'PRO_QUANTUM', 789.99: 'ENTERPRISE' };
  return map[amount] || null;
}

export function calculateScanUnits(linesOfCode: number, edsMode: string) {
  // Unit cost of one full-engine PR scan. Commercially rendered as "pulso"
  // units; the higher-cost multipliers (oracle/aggressive) burn pulses faster.
  const BASE_PR_SCAN_COST = 1;
  const MULTIPLIER =
    edsMode === "oracle" ? 5 : edsMode === "aggressive" ? 3 : edsMode === "standard" ? 1.5 : 1;
  return BASE_PR_SCAN_COST + linesOfCode * 0.001 + 2 * MULTIPLIER;
}

export function getThrottlingStatus(dailyScansCount: number) {
  if (dailyScansCount <= 100) return { mode: "NORMAL_PRIORITY", latencyMultiplier: 1, warning: null };
  if (dailyScansCount <= 200) return { mode: "LOW_PRIORITY", latencyMultiplier: 2, warning: "High pulse usage detected. Your pulses are running in low-priority mode." };
  return { mode: "DEGRADED_MODE", latencyMultiplier: 5, warning: "Critical pulse usage. Your pulses are running in degraded mode. Upgrade for faster execution." };
}
