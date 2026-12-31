import type { ForensicFinding } from '@/types';
import { ALL_DETECTORS } from './detectors/index';
import { type EnhancedDetectionResult, type EnhancedScanResult, buildSummary } from './types';

export function runEnhancedDetection(files: Array<{ filename: string; patch?: string }>): EnhancedScanResult {
  const categories: EnhancedDetectionResult[] = [];

  for (const detector of ALL_DETECTORS) {
    const allFindings: ForensicFinding[] = [];

    for (const file of files) {
      if (!file.patch) continue;
      const findings = detector.detect(file.filename, file.patch);
      allFindings.push(...findings);
    }

    categories.push({
      category: detector.category,
      label: detector.label,
      findings: allFindings,
      summary: buildSummary(allFindings),
    });
  }

  const allFindings = categories.flatMap(c => c.findings);
  return {
    scannedAt: new Date().toISOString(),
    categories,
    totalFindings: allFindings.length,
    totalCritical: allFindings.filter(f => f.severity === 'CRITICAL').length,
    totalHigh: allFindings.filter(f => f.severity === 'HIGH').length,
    totalMedium: allFindings.filter(f => f.severity === 'MEDIUM').length,
    totalLow: allFindings.filter(f => f.severity === 'LOW').length,
  };
}

export function runEnhancedDetectionOnPatch(
  filename: string,
  patch: string
): { findings: ForensicFinding[]; categories: EnhancedDetectionResult[] } {
  const categories: EnhancedDetectionResult[] = [];

  for (const detector of ALL_DETECTORS) {
    const findings = detector.detect(filename, patch);
    if (findings.length > 0) {
      categories.push({
        category: detector.category,
        label: detector.label,
        findings,
        summary: buildSummary(findings),
      });
    }
  }

  return {
    findings: categories.flatMap(c => c.findings),
    categories,
  };
}
