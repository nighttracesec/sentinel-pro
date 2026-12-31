import type { ForensicFinding } from '@/types';

const SEVERITY_WEIGHT: Record<string, number> = {
  'CRITICAL': 10,
  'HIGH': 5,
  'MEDIUM': 2,
  'LOW': 1,
  'INFO': 0,
};

export interface RiskTarget {
  name: string;
  findingCount: number;
  fileCount: number;
  totalRiskScore: number;
  averageRiskScore: number;
  maxSeverity: string;
  weightedScore: number;
  findings: ForensicFinding[];
  files: string[];
}

export interface DistributedRiskReport {
  targets: RiskTarget[];
  concentration: Array<{ name: string; percentage: number }>;
  weightedConcentration: Array<{ name: string; percentage: number }>;
  primaryTarget: RiskTarget | null;
  weightedPrimaryTarget: string | null;
  giniCoefficient: number;
  weightedGiniCoefficient: number;
}

const TARGET_KEYWORDS: Array<{ name: string; keywords: string[] }> = [
  {
    name: 'Authentication',
    keywords: ['auth', 'login', 'session', 'token', 'jwt', 'password', 'credential', 'oauth', 'sso'],
  },
  {
    name: 'Authorization',
    keywords: ['permission', 'role', 'acl', 'rbac', 'admin', 'privilege', 'access.control'],
  },
  {
    name: 'Data Storage',
    keywords: ['database', 'sql', 'query', 'mongo', 'redis', 's3', 'blob', 'storage', 'cache'],
  },
  {
    name: 'Code Execution',
    keywords: ['eval', 'exec', 'spawn', 'child_process', 'shell', 'command', 'function()'],
  },
  {
    name: 'Network',
    keywords: ['fetch', 'axios', 'http', 'socket', 'websocket', 'request', 'network'],
  },
  {
    name: 'Secrets',
    keywords: ['secret', 'key', 'token', 'password', 'env', 'credential', 'api_key'],
  },
  {
    name: 'Supply Chain',
    keywords: ['dependency', 'package', 'npm', 'lockfile', 'registry', 'typosquat'],
  },
  {
    name: 'File System',
    keywords: ['file', 'fs', 'path', 'read', 'write', 'upload', 'download'],
  },
  {
    name: 'UI / DOM',
    keywords: ['innerhtml', 'dom', 'xss', 'document.write', 'outerhtml'],
  },
];

const SEVERITY_ORDER: Record<string, number> = {
  'CRITICAL': 4,
  'HIGH': 3,
  'MEDIUM': 2,
  'LOW': 1,
  'INFO': 0,
};

function giniCoefficient(values: number[]): number {
  const n = values.length;
  if (n === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  let sum = 0;
  for (let i = 0; i < n; i++) {
    sum += (2 * i - n + 1) * sorted[i];
  }
  return sum / (n * sorted.reduce((a, b) => a + b, 0));
}

function targetFromKeyword(filename: string, finding: ForensicFinding): string[] {
  const matches: string[] = [];
  for (const target of TARGET_KEYWORDS) {
    for (const kw of target.keywords) {
      if (filename.toLowerCase().includes(kw)) {
        matches.push(target.name);
        break;
      }
      const ft = finding.type.toLowerCase();
      if (ft.includes(kw)) {
        matches.push(target.name);
        break;
      }
    }
  }
  return matches;
}

export function computeDistributedRisk(
  findings: ForensicFinding[],
  filenames?: string[]
): DistributedRiskReport {
  const targetMap = new Map<string, RiskTarget>();

  for (const f of findings) {
    const file = f._file || 'unknown';
    const targets = targetFromKeyword(file, f);

    const defaultTargets = targets.length > 0 ? targets : ['Unclassified'];
    for (const t of defaultTargets) {
      if (!targetMap.has(t)) {
        targetMap.set(t, {
          name: t,
          findingCount: 0,
          fileCount: 0,
          totalRiskScore: 0,
          averageRiskScore: 0,
          maxSeverity: 'LOW',
          weightedScore: 0,
          findings: [],
          files: [],
        });
      }
      const entry = targetMap.get(t)!;
      entry.findings.push(f);
      entry.findingCount++;
      entry.totalRiskScore += f.riskLevel || 0;
      entry.averageRiskScore = entry.totalRiskScore / entry.findingCount;
      entry.weightedScore += SEVERITY_WEIGHT[f.severity] || 0;
      if (!entry.files.includes(file)) entry.files.push(file);
      entry.fileCount = entry.files.length;
      if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[entry.maxSeverity]) {
        entry.maxSeverity = f.severity;
      }
    }
  }

  if (filenames) {
    for (const fn of filenames) {
      for (const target of TARGET_KEYWORDS) {
        for (const kw of target.keywords) {
          if (fn.toLowerCase().includes(kw)) {
            if (!targetMap.has(target.name)) {
              targetMap.set(target.name, {
                name: target.name,
                findingCount: 0,
                fileCount: 0,
                totalRiskScore: 0,
                averageRiskScore: 0,
                maxSeverity: 'LOW',
                weightedScore: 0,
                findings: [],
                files: [],
              });
            }
            const entry = targetMap.get(target.name)!;
            if (!entry.files.includes(fn)) {
              entry.files.push(fn);
              entry.fileCount = entry.files.length;
            }
            break;
          }
        }
      }
    }
  }

  const targets = Array.from(targetMap.values())
    .sort((a, b) => b.weightedScore - a.weightedScore);

  const totalFindings = targets.reduce((s, t) => s + t.findingCount, 0);
  const totalWeightedScore = targets.reduce((s, t) => s + t.weightedScore, 0);

  const concentration = targets.map(t => ({
    name: t.name,
    percentage: totalFindings > 0 ? Math.round((t.findingCount / totalFindings) * 100) : 0,
  })).sort((a, b) => b.percentage - a.percentage);

  const weightedConcentration = targets.map(t => ({
    name: t.name,
    percentage: totalWeightedScore > 0 ? Math.round((t.weightedScore / totalWeightedScore) * 100) : 0,
  })).sort((a, b) => b.percentage - a.percentage);

  const primaryTarget = targets[0] || null;
  const weightedPrimaryTarget = primaryTarget?.name || null;

  const gini = giniCoefficient(targets.map(t => t.findingCount));
  const weightedGini = giniCoefficient(targets.map(t => t.weightedScore));

  return { targets, concentration, weightedConcentration, primaryTarget, weightedPrimaryTarget, giniCoefficient: gini, weightedGiniCoefficient: weightedGini };
}
