import { describe, expect, it } from 'vitest';
import { buildEngineCoverage, classifyEngineCoverage } from '../../core/engine/engine_coverage';
import { ExecutiveReportBuilder } from '../../core/engine/report_builder';

describe('engine coverage disclosure', () => {
  it('classifies JS/TS files as AST-backed', () => {
    const coverage = classifyEngineCoverage('src/app/api/scan/route.ts');

    expect(coverage.depth).toBe('ast');
    expect(coverage.confidence).toBe('high');
    expect(coverage.limitation).toContain('inter-file data flow');
  });

  it('classifies non-JS source files as regex-only until parsers exist', () => {
    const coverage = classifyEngineCoverage('pkg/install/setup.py');

    expect(coverage.language).toBe('Python');
    expect(coverage.depth).toBe('regex');
    expect(coverage.limitation).toContain('No language parser');
  });

  it('summarizes mixed-language PR coverage for executive reports', () => {
    const summary = buildEngineCoverage([
      { filename: 'src/app.ts' },
      { filename: 'setup.py' },
      { filename: 'go.mod' },
    ]);

    expect(summary.astFiles).toBe(1);
    expect(summary.regexOnlyFiles).toBe(1);
    expect(summary.manifestFiles).toBe(1);
    expect(summary.posture).toContain('JS/TS AST-first');
    expect(summary.languages).toContain('Python');
  });

  it('includes coverage in report level 1, level 2, and top-level payload', () => {
    const engineCoverage = buildEngineCoverage([
      { filename: 'src/app.ts' },
      { filename: 'scanner/main.go' },
    ]);

    const report = ExecutiveReportBuilder.build('owner/repo', 7, {
      impactScore: 0,
      reasoningTrace: '{}',
      provenance: [],
      decision_hash: 'abc123',
      filesAnalyzed: 2,
      engineCoverage,
    });

    expect(report.level1.enginePosture).toBe(engineCoverage.posture);
    expect(report.level2.engineCoverage).toBe(engineCoverage);
    expect(report.engineCoverage!.regexOnlyFiles).toBe(1);
  });
});
