import type { ForensicFinding } from '@/types';

export interface DiffFinding {
  type: string;
  severity: string;
  file: string;
  description: string;
  line?: number;
  evidence?: string;
}

export interface DiffBreakdown {
  secrets: { new: number; resolved: number; changed: number };
  injections: { new: number; resolved: number; changed: number };
  vulnerable_deps: { new: number; resolved: number; changed: number };
  ai_patterns: { new: number; resolved: number; changed: number };
}

export interface DetectedTransformation {
  type: 'refactored' | 'renamed' | 'moved' | 'split_commit' | 'risk_migration';
  label: string;
  severity: string;
  from: { file: string; type: string; description: string };
  to: { file: string; type: string; description: string };
  risk_impact: number;
}

export interface SecurityDiff {
  new_findings: number;
  resolved_findings: number;
  changed_findings: number;
  prev_scan_date: string | null;
  risk_delta: number;
  prev_risk_score: number;
  current_risk_score: number;
  new_items: DiffFinding[];
  resolved_items: DiffFinding[];
  changed_items: DiffFinding[];
  breakdown: DiffBreakdown;
  transformations?: DetectedTransformation[];
}

function fingerprint(f: ForensicFinding): string {
  return `${f.type}::${f._file || ''}::${(f.description || '').substring(0, 80)}`;
}

function contentFingerprint(f: ForensicFinding): string {
  return `${f.type}::${(f.description || '').substring(0, 80)}`;
}

function findFinding(
  findings: ForensicFinding[],
  fp: string,
): ForensicFinding | undefined {
  return findings.find(f => fingerprint(f) === fp);
}

export function detectTransformations(
  current: ForensicFinding[],
  previous: ForensicFinding[],
): DetectedTransformation[] {
  const transforms: DetectedTransformation[] = [];

  // 1. Refactored / Renamed / Moved: same type+description, different file
  const currByContent = new Map<string, ForensicFinding[]>();
  for (const f of current) {
    const cp = contentFingerprint(f);
    if (!currByContent.has(cp)) currByContent.set(cp, []);
    currByContent.get(cp)!.push(f);
  }

  const prevByContent = new Map<string, ForensicFinding[]>();
  for (const f of previous) {
    const cp = contentFingerprint(f);
    if (!prevByContent.has(cp)) prevByContent.set(cp, []);
    prevByContent.get(cp)!.push(f);
  }

  for (const [cp, prevList] of prevByContent) {
    const currList = currByContent.get(cp);
    if (currList) {
      for (const prevF of prevList) {
        const sameFile = currList.find(cf => cf._file === prevF._file);
        if (!sameFile && currList.length > 0) {
          const currF = currList[0];
          const prevFile = prevF._file || '';
          const currFile = currF._file || '';
          const label = prevFile && currFile && prevFile !== currFile
            ? (prevFile.split('/').pop() === currFile.split('/').pop()
              ? `Moved to different directory: ${prevFile} → ${currFile}`
              : `Renamed/moved: ${prevFile} → ${currFile}`)
            : `Code restructured (${prevF.type})`;

          transforms.push({
            type: prevFile && currFile && prevFile !== currFile ? 'moved' : 'refactored',
            label,
            severity: prevF.severity,
            from: { file: prevFile, type: prevF.type, description: prevF.description || '' },
            to: { file: currFile, type: currF.type, description: currF.description || '' },
            risk_impact: 0,
          });
        }
      }
    }
  }

  // 2. Risk Migration: finding disappears from file A and appears in file B
  const prevFps = new Map(previous.map(f => [fingerprint(f), f]));
  const currFps = new Map(current.map(f => [fingerprint(f), f]));

  for (const prevF of previous) {
    const prevFp = fingerprint(prevF);
    if (!currFps.has(prevFp)) {
      const migrated = current.find(cf =>
        cf.type === prevF.type &&
        cf._file !== prevF._file &&
        (cf.description || '').substring(0, 40) === (prevF.description || '').substring(0, 40),
      );
      if (migrated) {
        transforms.push({
          type: 'risk_migration',
          label: `Risk migrated: ${prevF.type} from ${prevF._file || '?'} → ${migrated._file || '?'}`,
          severity: migrated.severity,
          from: { file: prevF._file || '', type: prevF.type, description: prevF.description || '' },
          to: { file: migrated._file || '', type: migrated.type, description: migrated.description || '' },
          risk_impact: (migrated.riskLevel || 0) - (prevF.riskLevel || 0),
        });
      }
    }
  }

  // 3. Split commit detection: same type, same file, different descriptions but related
  const prevTypes = new Set(previous.map(f => `${f.type}::${f._file}`));
  for (const currF of current) {
    const key = `${currF.type}::${currF._file}`;
    if (!prevTypes.has(key)) {
      const partialPrev = previous.filter(p =>
        p.type === currF.type &&
        p._file === currF._file &&
        currF.description &&
        p.description &&
        (currF.description.includes(p.description.substring(0, 30)) ||
         p.description.includes(currF.description.substring(0, 30))),
      );
      if (partialPrev.length > 0) {
        transforms.push({
          type: 'split_commit',
          label: `Commit split detected: ${currF.type} evolved across commits`,
          severity: currF.severity,
          from: { file: currF._file || '', type: currF.type, description: partialPrev[0].description || '' },
          to: { file: currF._file || '', type: currF.type, description: currF.description || '' },
          risk_impact: (currF.riskLevel || 0) - (partialPrev[0].riskLevel || 0),
        });
      }
    }
  }

  return transforms;
}

export function computeSecurityDiff(
  current: {
    findings: ForensicFinding[];
    topAlerts?: ForensicFinding[];
    breakdown: { secrets: number; injections: number; vulnerable_deps: number; files_analyzed: number };
    risk_score: number;
  },
  previous: {
    findings: ForensicFinding[];
    topAlerts?: ForensicFinding[];
    breakdown: { secrets: number; injections: number; vulnerable_deps: number; files_analyzed: number };
    risk_score: number;
    created_at: string;
  },
): SecurityDiff {
  const currFindings = current.findings || current.topAlerts || [];
  const prevFindings = previous.findings || previous.topAlerts || [];

  const currFps = new Map(currFindings.map(f => [fingerprint(f), f]));
  const prevFps = new Map(prevFindings.map(f => [fingerprint(f), f]));

  const newItems: DiffFinding[] = [];
  const resolvedItems: DiffFinding[] = [];
  const changedItems: DiffFinding[] = [];

  for (const f of currFindings) {
    const fp = fingerprint(f);
    const prevMatch = prevFps.get(fp);
    if (prevMatch) {
      if (prevMatch.severity !== f.severity) {
        changedItems.push({
          type: f.type,
          severity: `${prevMatch.severity} → ${f.severity}`,
          file: f._file || '',
          description: f.description || '',
          line: f.line_number,
          evidence: f.evidence,
        });
      }
    } else {
      const prevSimilar = prevFindings.find(p => p.type === f.type && p._file === f._file);
      if (prevSimilar && prevSimilar.severity !== f.severity) {
        changedItems.push({
          type: f.type,
          severity: `${prevSimilar.severity} → ${f.severity}`,
          file: f._file || '',
          description: f.description || '',
          line: f.line_number,
          evidence: f.evidence,
        });
      } else {
        newItems.push({
          type: f.type,
          severity: f.severity,
          file: f._file || '',
          description: f.description || '',
          line: f.line_number,
          evidence: f.evidence,
        });
      }
    }
  }

  for (const f of prevFindings) {
    const fp = fingerprint(f);
    if (!currFps.has(fp)) {
      resolvedItems.push({
        type: f.type,
        severity: f.severity,
        file: f._file || '',
        description: f.description || '',
        line: f.line_number,
        evidence: f.evidence,
      });
    }
  }

  const categorize = (items: DiffFinding[], target: keyof DiffBreakdown): number =>
    items.filter(i => {
      const t = i.type.toUpperCase();
      if (target === 'secrets') return t.includes('SECRET') || t.includes('CREDENTIAL') || t.includes('TOKEN');
      if (target === 'injections') return t.includes('INJECTION') || t.includes('EVAL') || t.includes('XSS') || t.includes('SQL');
      if (target === 'vulnerable_deps') return t.includes('DEP') || t.includes('SUPPLY') || t.includes('CVE');
      if (target === 'ai_patterns') return t.startsWith('AI_');
      return false;
    }).length;

  const breakdown: DiffBreakdown = {
    secrets: { new: categorize(newItems, 'secrets'), resolved: categorize(resolvedItems, 'secrets'), changed: categorize(changedItems, 'secrets') },
    injections: { new: categorize(newItems, 'injections'), resolved: categorize(resolvedItems, 'injections'), changed: categorize(changedItems, 'injections') },
    vulnerable_deps: { new: categorize(newItems, 'vulnerable_deps'), resolved: categorize(resolvedItems, 'vulnerable_deps'), changed: categorize(changedItems, 'vulnerable_deps') },
    ai_patterns: { new: categorize(newItems, 'ai_patterns'), resolved: categorize(resolvedItems, 'ai_patterns'), changed: categorize(changedItems, 'ai_patterns') },
  };

  const transformations = detectTransformations(currFindings, prevFindings);

  return {
    new_findings: newItems.length,
    resolved_findings: resolvedItems.length,
    changed_findings: changedItems.length,
    prev_scan_date: previous.created_at,
    risk_delta: current.risk_score - previous.risk_score,
    prev_risk_score: previous.risk_score,
    current_risk_score: current.risk_score,
    new_items: newItems,
    resolved_items: resolvedItems,
    changed_items: changedItems,
    breakdown,
    transformations: transformations.length > 0 ? transformations : undefined,
  };
}

export function getTrendLabel(delta: number): string {
  if (delta > 10) return 'CRITICAL_UP';
  if (delta > 3) return 'UP';
  if (delta < -10) return 'CRITICAL_DOWN';
  if (delta < -3) return 'DOWN';
  return 'STABLE';
}

export function getTrendColor(trend: string): string {
  switch (trend) {
    case 'CRITICAL_UP': return 'text-red-600';
    case 'UP': return 'text-orange-500';
    case 'CRITICAL_DOWN': return 'text-green-600';
    case 'DOWN': return 'text-green-500';
    default: return 'text-gray-500';
  }
}
