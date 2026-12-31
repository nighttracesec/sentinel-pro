import type { ForensicFinding } from '@/types';

export type ClusterType = 'file_hotspot' | 'type_trend' | 'co_occurrence' | 'persistent' | 'attack_pattern' | 'attack_chain' | 'campaign';

export interface FindingCluster {
  id: string;
  label: string;
  type: ClusterType;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  score: number;
  count: number;
  description: string;
  findings: Array<{
    type: string;
    severity: string;
    file: string;
    description: string;
    line?: number;
    evidence?: string;
    scan_date?: string;
  }>;
  metadata: Record<string, unknown>;
}

export interface CorrelationReport {
  clusters: FindingCluster[];
  total_findings: number;
  unique_types: number;
  hot_files: string[];
  persistent_count: number;
  risk_score: number;
  summary: string;
}

const ATTACK_CHAINS: Array<{
  name: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  stages: Array<{ type: string; phase: string; weight: number }>;
  description: string;
}> = [
  {
    name: 'Remote Access Trojan Chain',
    severity: 'CRITICAL',
    stages: [
      { type: 'HARDCODED_SECRET', phase: 'Download Payload', weight: 3 },
      { type: 'POTENTIAL_HARDCODED_SECRET', phase: 'Download Payload', weight: 2 },
      { type: 'SHELL_PIVOT', phase: 'Decode/Decrypt', weight: 4 },
      { type: 'OS_COMMAND_EXECUTION', phase: 'Execute Payload', weight: 5 },
      { type: 'UNSAFE_EVAL', phase: 'Execute Payload', weight: 5 },
      { type: 'OUTBOUND_NETWORK', phase: 'C2 Beacon', weight: 5 },
      { type: 'ENV_SECRET_ACCESS', phase: 'Exfiltrate Data', weight: 4 },
    ],
    description: 'Complete RAT chain: download → decode → execute → beacon → exfiltrate. Multiple stages detected across files.',
  },
  {
    name: 'Supply Chain Compromise',
    severity: 'CRITICAL',
    stages: [
      { type: 'OS_CAPABILITY_IMPORT', phase: 'Import Malicious Module', weight: 3 },
      { type: 'UNSAFE_EVAL', phase: 'Dynamic Execution', weight: 5 },
      { type: 'OUTBOUND_NETWORK', phase: 'Beacon Home', weight: 4 },
    ],
    description: 'Supply chain attack: malicious import → dynamic execution → command & control beacon.',
  },
  {
    name: 'Data Exfiltration Pipeline',
    severity: 'CRITICAL',
    stages: [
      { type: 'ENV_SECRET_ACCESS', phase: 'Access Secrets', weight: 3 },
      { type: 'HARDCODED_SECRET', phase: 'Access Secrets', weight: 3 },
      { type: 'OUTBOUND_NETWORK', phase: 'Exfiltrate', weight: 5 },
    ],
    description: 'Data exfiltration: credential access → outbound exfiltration. Active data theft pattern.',
  },
  {
    name: 'Privilege Escalation Chain',
    severity: 'CRITICAL',
    stages: [
      { type: 'PROTOTYPE_POLLUTION', phase: 'Bypass Security', weight: 4 },
      { type: 'UNSAFE_EVAL', phase: 'Execute Arbitrary Code', weight: 5 },
      { type: 'OS_COMMAND_EXECUTION', phase: 'Shell Access', weight: 5 },
    ],
    description: 'Privilege escalation: prototype pollution bypass → code execution → shell access.',
  },
  {
    name: 'Persistent Backdoor Chain',
    severity: 'HIGH',
    stages: [
      { type: 'OUTBOUND_NETWORK', phase: 'Open Reverse Shell', weight: 5 },
      { type: 'ENV_SECRET_ACCESS', phase: 'Steal Credentials', weight: 3 },
    ],
    description: 'Persistent backdoor: reverse shell + credential harvesting for long-term access.',
  },
];

const CO_OCCURRENCE_PATTERNS: Array<{
  label: string;
  types: string[];
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
}> = [
  { label: 'Credential Leak + Network Call', types: ['HARDCODED_SECRET', 'POTENTIAL_HARDCODED_SECRET', 'OUTBOUND_NETWORK'], severity: 'CRITICAL', description: 'Hardcoded credentials paired with outbound network access — active exfiltration risk.' },
  { label: 'Eval + Network', types: ['UNSAFE_EVAL', 'OUTBOUND_NETWORK'], severity: 'CRITICAL', description: 'Dynamic code execution combined with network access — potential RCE beacon.' },
  { label: 'Shell + File Write', types: ['OS_COMMAND_EXECUTION', 'SHELL_PIVOT', 'DESTRUCTIVE_COMMAND'], severity: 'CRITICAL', description: 'Shell access with destructive commands — system compromise risk.' },
  { label: 'SQL Injection + Secret', types: ['SQL_INJECTION_RISK', 'HARDCODED_SECRET'], severity: 'HIGH', description: 'SQL injection with hardcoded database credentials — database compromise risk.' },
  { label: 'DOM XSS + Eval', types: ['DOM_XSS', 'UNSAFE_EVAL'], severity: 'HIGH', description: 'DOM injection with eval — persistent XSS attack surface.' },
  { label: 'Prototype Pollution + Eval', types: ['PROTOTYPE_POLLUTION', 'UNSAFE_EVAL'], severity: 'HIGH', description: 'Prototype pollution with dynamic execution — advanced exploitation chain.' },
  { label: 'AI Patterns + Secrets', types: ['AI_EXCESSIVE_COMMENTS', 'AI_GENERIC_ERROR_HANDLING', 'HARDCODED_SECRET'], severity: 'MEDIUM', description: 'AI-generated code patterns alongside hardcoded secrets — generated code may leak credentials.' },
  { label: 'Env Access + Network', types: ['ENV_SECRET_ACCESS', 'OUTBOUND_NETWORK'], severity: 'CRITICAL', description: 'Environment variable access combined with network call — credential exfiltration.' },
];

function fingerprint(f: ForensicFinding): string {
  return `${f.type}::${f._file || ''}::${(f.description || f.message || '').substring(0, 60)}`;
}

function hashCluster(label: string, items: string[]): string {
  const h = label + items.sort().join('');
  let hash = 0;
  for (let i = 0; i < h.length; i++) {
    const chr = h.charCodeAt(i);
    hash = ((hash << 5) - hash) + chr;
    hash |= 0;
  }
  return `cluster_${Math.abs(hash).toString(16)}`;
}

export function correlateFindings(
  currentFindings: ForensicFinding[],
  historicalScans: Array<{
    id: string;
    created_at: string;
    findings: ForensicFinding[];
  }>,
): CorrelationReport {
  const clusters: FindingCluster[] = [];
  const allFindings = [...currentFindings];
  const allHistorical: Array<{ finding: ForensicFinding; scan_id: string; scan_date: string }> = [];

  for (const scan of historicalScans) {
    for (const f of (scan.findings || [])) {
      allFindings.push(f);
      allHistorical.push({ finding: f, scan_id: scan.id, scan_date: scan.created_at });
    }
  }

  // 1. FILE HOTSPOTS: files with repeated findings across scans
  const fileCounts = new Map<string, { total: number; types: Set<string>; severities: string[]; findings: ForensicFinding[] }>();
  for (const f of allFindings) {
    const file = f._file || 'unknown';
    if (!fileCounts.has(file)) fileCounts.set(file, { total: 0, types: new Set(), severities: [], findings: [] });
    const entry = fileCounts.get(file)!;
    entry.total++;
    entry.types.add(f.type);
    entry.severities.push(f.severity);
    entry.findings.push(f);
  }
  for (const [file, data] of fileCounts) {
    if (data.total >= 3 && data.types.size >= 2) {
      const sev = data.severities.includes('CRITICAL') ? 'CRITICAL' : data.severities.includes('HIGH') ? 'HIGH' : 'MEDIUM';
      clusters.push({
        id: hashCluster('file_hotspot', [file]),
        label: 'Repeated Findings in File',
        type: 'file_hotspot',
        severity: sev,
        score: Math.min(100, data.total * 12 + (data.types.size * 8)),
        count: data.total,
        description: `${file} has ${data.total} findings across ${data.types.size} types across ${historicalScans.length + 1} scans. Frequent finding activity in a single file may indicate a security hotspot.`,
        findings: data.findings.slice(0, 8).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
          scan_date: historicalScans.find(h => h.findings.includes(f))?.created_at,
        })),
        metadata: { file, unique_types: data.types.size, total_scans: historicalScans.length + 1 },
      });
    }
  }

  // 2. TYPE TRENDS: finding types that appear across multiple scans
  const typeScanCount = new Map<string, Set<string>>();
  for (const h of allHistorical) {
    if (!typeScanCount.has(h.finding.type)) typeScanCount.set(h.finding.type, new Set());
    typeScanCount.get(h.finding.type)!.add(h.scan_id);
  }
  for (const f of currentFindings) {
    if (!typeScanCount.has(f.type)) typeScanCount.set(f.type, new Set());
    typeScanCount.get(f.type)!.add('current');
  }
  for (const [type, scans] of typeScanCount) {
    if (scans.size >= 3) {
      const related = allFindings.filter(f => f.type === type);
      const sev = related.some(f => f.severity === 'CRITICAL') ? 'CRITICAL' : related.some(f => f.severity === 'HIGH') ? 'HIGH' : 'MEDIUM';
      clusters.push({
        id: hashCluster('type_trend', [type]),
        label: `Persistent ${type} Pattern`,
        type: 'type_trend',
        severity: sev,
        score: Math.min(100, scans.size * 20),
        count: scans.size,
        description: `Finding type "${type}" appeared in ${scans.size} different scans. This recurring pattern suggests an unresolved security issue or a systemic codebase problem.`,
        findings: related.slice(0, 5).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
        })),
        metadata: { type, scan_count: scans.size },
      });
    }
  }

  // 3. CO-OCCURRENCE: finding types that appear together
  const currentTypes = new Set(currentFindings.map(f => f.type));
  for (const pattern of CO_OCCURRENCE_PATTERNS) {
    const matched = pattern.types.filter(t => currentTypes.has(t));
    if (matched.length >= 2) {
      const related = currentFindings.filter(f => matched.includes(f.type));
      const sev = related.some(f => f.severity === 'CRITICAL') ? 'CRITICAL' : related.some(f => f.severity === 'HIGH') ? 'HIGH' : pattern.severity;
      clusters.push({
        id: hashCluster('co_occurrence', pattern.types),
        label: pattern.label,
        type: 'co_occurrence',
        severity: sev,
        score: Math.min(100, matched.length * 25 + (related.some(f => parseInt(String(f.riskLevel || '0')) >= 8) ? 20 : 0)),
        count: matched.length,
        description: pattern.description,
        findings: related.slice(0, 5).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
        })),
        metadata: { matched_types: matched, pattern_types: pattern.types },
      });
    }
  }

  // 4. PERSISTENT: exact same finding (by fingerprint) across multiple scans
  const fpScans = new Map<string, Set<string>>();
  for (const h of allHistorical) {
    const fp = fingerprint(h.finding);
    if (!fpScans.has(fp)) fpScans.set(fp, new Set());
    fpScans.get(fp)!.add(h.scan_id);
  }
  for (const f of currentFindings) {
    const fp = fingerprint(f);
    if (!fpScans.has(fp)) fpScans.set(fp, new Set(['current']));
    else fpScans.get(fp)!.add('current');
  }
  for (const [fp, scans] of fpScans) {
    if (scans.size >= 3) {
      const related = allFindings.filter(f => fingerprint(f) === fp);
      const sev = (related[0]?.severity === 'CRITICAL' || related[0]?.severity === 'HIGH' || related[0]?.severity === 'LOW') ? related[0].severity : 'MEDIUM';
      clusters.push({
        id: hashCluster('persistent', [fp]),
        label: 'Recurring Finding',
        type: 'persistent',
        severity: sev,
        score: Math.min(100, scans.size * 25),
        count: scans.size,
        description: `This exact finding appeared in ${scans.size} separate scans. It has not been addressed despite repeated detection.`,
        findings: related.slice(0, 3).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
          scan_date: historicalScans.find(h => h.findings.includes(f))?.created_at,
        })),
        metadata: { fingerprint: fp, scan_count: scans.size },
      });
    }
  }

  // 5. ATTACK PATTERNS: high-severity finding clusters that form attack narratives
  const highSeverity = currentFindings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  if (highSeverity.length >= 3) {
    const types = [...new Set(highSeverity.map(f => f.type))];
    const files = [...new Set(highSeverity.map(f => f._file))];
    clusters.push({
      id: hashCluster('attack_pattern', types),
      label: 'High-Severity Finding Cluster',
      type: 'attack_pattern',
      severity: 'CRITICAL',
      score: Math.min(100, highSeverity.length * 20 + types.length * 10),
      count: highSeverity.length,
      description: `${highSeverity.length} HIGH/CRITICAL findings across ${files.length} files (${types.length} types). This concentration of severe findings suggests an active attack or systemic vulnerability.`,
      findings: highSeverity.slice(0, 6).map(f => ({
        type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
        line: f.line_number, evidence: f.evidence,
      })),
      metadata: { file_count: files.length, type_count: types.length, files },
    });
  }

  // 6. ATTACK CHAINS: reconstruct multi-stage attack chains across files
  for (const chain of ATTACK_CHAINS) {
    const matched = chain.stages
      .map(s => ({ stage: s, findings: currentFindings.filter(f => f.type === s.type) }))
      .filter(m => m.findings.length > 0);

    if (matched.length >= 2) {
      const allRelated = matched.flatMap(m => m.findings);
      const completeRatio = matched.length / chain.stages.length;
      const fileCount = new Set(allRelated.map(f => f._file)).size;

      clusters.push({
        id: hashCluster('attack_chain', [chain.name, ...matched.map(m => m.stage.type)]),
        label: chain.name,
        type: 'attack_chain',
        severity: chain.severity,
        score: Math.min(100, Math.round(
          matched.reduce((sum, m) => sum + m.stage.weight, 0) * (0.5 + completeRatio * 0.5) +
          (fileCount > 1 ? 15 : 5),
        )),
        count: matched.length,
        description: `${chain.description} (${completeRatio < 1 ? `Partial chain: ${matched.length}/${chain.stages.length} stages — ` : 'Complete chain — '}${fileCount} file${fileCount > 1 ? 's' : ''})`,
        findings: allRelated.slice(0, 8).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
        })),
        metadata: {
          chain_name: chain.name,
          stages_matched: matched.map(m => ({ phase: m.stage.phase, type: m.stage.type, count: m.findings.length })),
          stages_total: chain.stages.length,
          files_involved: fileCount,
          complete: completeRatio >= 1,
        },
      });
    }
  }

  // 7. CAMPAIGN TRACKING: group findings by intent signature across scans
  const campaignGroups = new Map<string, { label: string; findings: ForensicFinding[]; intentGroups: Set<string>; scanCount: Set<string> }>();
  for (const h of allHistorical) {
    const intentSig = h.finding.metadata?.intent_signature;
    if (Array.isArray(intentSig) && intentSig.length > 0) {
      const key = intentSig.sort().join('::');
      if (!campaignGroups.has(key)) campaignGroups.set(key, { label: intentSig.join(' + '), findings: [], intentGroups: new Set(intentSig), scanCount: new Set() });
      const group = campaignGroups.get(key)!;
      group.findings.push(h.finding);
      group.scanCount.add(h.scan_id);
    }
  }
  for (const f of currentFindings) {
    const intentSig = f.metadata?.intent_signature;
    if (Array.isArray(intentSig) && intentSig.length > 0) {
      const key = intentSig.sort().join('::');
      if (!campaignGroups.has(key)) campaignGroups.set(key, { label: intentSig.join(' + '), findings: [], intentGroups: new Set(intentSig), scanCount: new Set() });
      const group = campaignGroups.get(key)!;
      group.findings.push(f);
      group.scanCount.add('current');
    }
  }
  for (const [, group] of campaignGroups) {
    if (group.scanCount.size >= 2 && group.findings.length >= 2) {
      const sev = group.findings.some(f => f.severity === 'CRITICAL') ? 'CRITICAL' : group.findings.some(f => f.severity === 'HIGH') ? 'HIGH' : 'MEDIUM';
      clusters.push({
        id: hashCluster('campaign', [...group.intentGroups]),
        label: `Campaign: ${group.label}`,
        type: 'campaign',
        severity: sev,
        score: Math.min(100, group.scanCount.size * 15 + group.findings.length * 8),
        count: group.scanCount.size,
        description: `Intent group "${group.label}" appeared in ${group.scanCount.size} scans with ${group.findings.length} total findings. This recurring campaign pattern suggests coordinated activity.`,
        findings: group.findings.slice(0, 5).map(f => ({
          type: f.type, severity: f.severity, file: f._file || '', description: f.description || f.message || '',
          line: f.line_number, evidence: f.evidence,
          scan_date: historicalScans.find(h => h.findings.includes(f))?.created_at,
        })),
        metadata: {
          intent_groups: [...group.intentGroups],
          scan_count: group.scanCount.size,
          total_findings: group.findings.length,
        },
      });
    }
  }

  // Sort by score descending
  clusters.sort((a, b) => b.score - a.score);

  const hotFiles = [...fileCounts.entries()]
    .filter(([, d]) => d.total >= 2)
    .sort((a, b) => b[1].total - a[1].total)
    .slice(0, 5)
    .map(([file]) => file);

  const persistentCount = [...fpScans.values()].filter(s => s.size >= 2).length;
  const totalRisk = clusters.reduce((sum, c) => {
    const weights: Record<string, number> = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1 };
    return sum + (weights[c.severity] || 0) * c.count;
  }, 0);
  const riskScore = Math.min(100, Math.round(totalRisk / Math.max(clusters.length, 1)));

  let summary: string;
  if (clusters.length === 0) summary = 'No significant finding correlations detected.';
  else if (riskScore >= 60) summary = `${clusters.length} correlation clusters found. High risk: ${clusters.filter(c => c.severity === 'CRITICAL').length} critical patterns detected. Immediate investigation recommended.`;
  else if (riskScore >= 30) summary = `${clusters.length} correlation clusters found. ${persistentCount} persistent findings require attention.`;
  else summary = `${clusters.length} correlation clusters found. Minor patterns detected — routine review advised.`;

  return {
    clusters: clusters.slice(0, 15),
    total_findings: allFindings.length,
    unique_types: new Set(allFindings.map(f => f.type)).size,
    hot_files: hotFiles,
    persistent_count: persistentCount,
    risk_score: riskScore,
    summary,
  };
}
