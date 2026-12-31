import crypto from 'crypto';
import { analyzeLifecycleScripts, DANGEROUS_COMMANDS, type LifecycleAlert } from '@/lib/scanner/lifecycle_filter';

export const MAX_MANIFEST_BYTES = 262144;
export const SUPPORTED_FORMATS = ['npm'];
export const ENGINE_VERSION = 'sentinel-engine-1.0.0';

export type RemoteScanVerdict = 'MALICIOUS' | 'SUSPICIOUS' | 'KNOWN_SAFE' | 'UNKNOWN';
export type RemoteScanRisk = 'low' | 'medium' | 'high' | 'critical';

export interface RemoteScanFinding {
  id: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'warning' | 'info';
  title: string;
  description: string;
  evidence: string | null;
  script: string | null;
  remediation: string | null;
  category?: string;
  ruleId?: string | null;
}

export interface RemoteScanResult {
  jobId: string;
  status: 'complete';
  engineVersion: string;
  format: 'npm';
  scannedAt: string;
  risk: RemoteScanRisk;
  riskScore: number;
  verdict: RemoteScanVerdict;
  confidence: number;
  findings: RemoteScanFinding[];
  summary: string;
  explanation: string[];
}

export interface DerivedRemoteScanVerdict {
  verdict: RemoteScanVerdict;
  risk: RemoteScanRisk;
  riskScore: number;
  confidence: number;
  findings: RemoteScanFinding[];
  summary: string;
  explanation: string[];
}

const SEVERITY_MAP: Record<LifecycleAlert['severity'], RemoteScanFinding['severity']> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  WARNING: 'warning',
  INFO: 'info',
};

function mapFinding(alert: LifecycleAlert, index: number): RemoteScanFinding {
  const finding: RemoteScanFinding = {
    id: `f-${index + 1}`,
    type: alert.type,
    severity: SEVERITY_MAP[alert.severity] ?? 'info',
    title: alert.message,
    description: alert.impact || alert.message,
    evidence: alert.evidence ?? null,
    script: alert.script ?? null,
    remediation: alert.remediation ?? null,
  };
  if (alert.category) finding.category = alert.category;
  return finding;
}

function normalizedScriptOf(alert: LifecycleAlert): string | null {
  if (!alert.evidence) return null;
  const match = /(?:^|\n)Normalized:\s*([\s\S]*)/.exec(alert.evidence);
  return match ? match[1] : null;
}

function firstDangerousCommand(script: string): string | null {
  const lower = script.toLowerCase();
  for (const cmd of DANGEROUS_COMMANDS) {
    if (lower.includes(cmd)) return cmd;
  }
  return null;
}

function buildExplanation(alert: LifecycleAlert): string {
  if (alert.type === 'DIRECT_URL_DEPENDENCY' && alert.package) {
    return `package '${alert.package}' is loaded from a direct URL`;
  }
  if (alert.type === 'MALICIOUS_LIFECYCLE_SCRIPT' && alert.script) {
    const script = normalizedScriptOf(alert);
    const cmd = script ? firstDangerousCommand(script) : null;
    if (cmd) return `${alert.script} contains dangerous command '${cmd}'`;
  }
  return alert.message;
}

function computeRiskScore(findings: LifecycleAlert[]): number {
  const byKey = new Map<string, number>();
  for (const alert of findings) {
    const key = `${alert.type}|${alert.script ?? ''}`;
    const current = byKey.get(key) ?? 0;
    const level = alert.riskLevel ?? 0;
    if (level > current) byKey.set(key, level);
  }
  let total = 0;
  for (const level of byKey.values()) total += level;
  return Math.min(100, total);
}

function riskLabel(score: number): RemoteScanRisk {
  if (score >= 80) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

function buildSummary(findings: LifecycleAlert[]): string {
  const counts: Record<RemoteScanFinding['severity'], number> = {
    critical: 0,
    high: 0,
    medium: 0,
    warning: 0,
    info: 0,
  };
  for (const alert of findings) {
    counts[SEVERITY_MAP[alert.severity] ?? 'info'] += 1;
  }
  const parts: string[] = [];
  for (const label of ['critical', 'high', 'medium', 'warning'] as const) {
    if (counts[label] > 0) parts.push(`${counts[label]} ${label}`);
  }
  if (parts.length === 0) return 'No suspicious lifecycle hook(s) detected.';
  return `${parts.join(', ')} lifecycle hook(s).`;
}

export function deriveRemoteScanVerdict(alerts: LifecycleAlert[]): DerivedRemoteScanVerdict {
  const scannerErrors = alerts.filter((a) => a.category === 'scanner_error');
  const findings = alerts.filter((a) => a.category !== 'scanner_error');

  if (findings.length === 0 && scannerErrors.length > 0) {
    return {
      verdict: 'UNKNOWN',
      risk: 'low',
      riskScore: 0,
      confidence: 0.3,
      findings: [mapFinding(scannerErrors[0], 0)],
      summary: buildSummary(findings),
      explanation: [scannerErrors[0].message],
    };
  }

  const criticalHigh = findings.filter(
    (a) => a.severity === 'CRITICAL' || a.severity === 'HIGH',
  );
  if (criticalHigh.length > 0) {
    const riskScore = computeRiskScore(findings);
    return {
      verdict: 'MALICIOUS',
      risk: riskLabel(riskScore),
      riskScore,
      confidence: Math.min(0.95, 0.6 + 0.05 * criticalHigh.length),
      findings: findings.map(mapFinding),
      summary: buildSummary(findings),
      explanation: findings.map(buildExplanation),
    };
  }

  const mediumWarning = findings.some(
    (a) => a.severity === 'MEDIUM' || a.severity === 'WARNING',
  );
  if (mediumWarning) {
    const riskScore = computeRiskScore(findings);
    return {
      verdict: 'SUSPICIOUS',
      risk: riskLabel(riskScore),
      riskScore,
      confidence: 0.7,
      findings: findings.map(mapFinding),
      summary: buildSummary(findings),
      explanation: findings.map(buildExplanation),
    };
  }

  return {
    verdict: 'KNOWN_SAFE',
    risk: 'low',
    riskScore: 0,
    confidence: 0.8,
    findings: findings.map(mapFinding),
    summary: buildSummary(findings),
    explanation: findings.map(buildExplanation),
  };
}

export function buildRemoteScanResult(alerts: LifecycleAlert[]): RemoteScanResult {
  const derived = deriveRemoteScanVerdict(alerts);
  return {
    jobId: crypto.randomUUID(),
    status: 'complete',
    engineVersion: ENGINE_VERSION,
    format: 'npm',
    scannedAt: new Date().toISOString(),
    risk: derived.risk,
    riskScore: derived.riskScore,
    verdict: derived.verdict,
    confidence: derived.confidence,
    findings: derived.findings,
    summary: derived.summary,
    explanation: derived.explanation,
  };
}

export function runRemoteManifestScan(manifest: string): RemoteScanResult {
  return buildRemoteScanResult(analyzeLifecycleScripts(manifest));
}
