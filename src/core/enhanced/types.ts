import type { ForensicFinding } from '@/types';

export interface EnhancedDetectionResult {
  category: string;
  label: string;
  findings: ForensicFinding[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

export interface EnhancedScanResult {
  scannedAt: string;
  categories: EnhancedDetectionResult[];
  totalFindings: number;
  totalCritical: number;
  totalHigh: number;
  totalMedium: number;
  totalLow: number;
}

export type DetectorFunction = (filename: string, patch: string) => ForensicFinding[];

export function buildSummary(findings: ForensicFinding[]): EnhancedDetectionResult['summary'] {
  return {
    total: findings.length,
    critical: findings.filter(f => f.severity === 'CRITICAL').length,
    high: findings.filter(f => f.severity === 'HIGH').length,
    medium: findings.filter(f => f.severity === 'MEDIUM').length,
    low: findings.filter(f => f.severity === 'LOW').length,
  };
}
