import { describe, expect, it } from 'vitest';
import scoringEngine from '../../core/engine/scoring_engine';

const TRUSTED_AUTHORS = ['javier20dev25', 'Javier Astaroth'];

function makeAlert(overrides: Record<string, unknown> = {}) {
  return {
    type: 'EXEC_DETECTED',
    severity: 'HIGH',
    origin: 'pr',
    analysis_type: 'static',
    line: 10,
    ...overrides,
  };
}

describe('ScoringEngine trust modeling', () => {
  it('does not reduce risk for a self-declared git author string', () => {
    const baseline = scoringEngine.calculateFileRisk([makeAlert()], 'src/app.js');

    for (const author of TRUSTED_AUTHORS) {
      const scored = scoringEngine.calculateFileRisk(
        [makeAlert({ forensics: { author } })],
        'src/app.js',
      );
      expect(scored).toBe(baseline);
    }
  });

  it('treats an arbitrary forensics author identically to none', () => {
    const baseline = scoringEngine.calculateFileRisk([makeAlert()], 'src/app.js');
    const scored = scoringEngine.calculateFileRisk(
      [makeAlert({ forensics: { author: 'someone-else' } })],
      'src/app.js',
    );
    expect(scored).toBe(baseline);
  });

  it('does not change aggregate risk when only authors differ across findings', () => {
    const findings = [
      makeAlert({ type: 'EVAL_DETECTED', line: 1 }),
      makeAlert({ type: 'SECRET_INLINE', line: 2 }),
    ];
    const withAuthors = findings.map((f, i) => ({
      ...f,
      forensics: { author: TRUSTED_AUTHORS[i % TRUSTED_AUTHORS.length] },
    }));

    const baseline = scoringEngine.calculateFileRisk(findings, 'src/app.js');
    const scored = scoringEngine.calculateFileRisk(withAuthors, 'src/app.js');
    expect(scored).toBe(baseline);
  });

  it('treats missing forensics, empty forensics, and explicit author as equal risk', () => {
    const cases: Record<string, unknown>[] = [
      {},
      { forensics: {} },
      { forensics: { author: 'javier20dev25' } },
      { forensics: { author: 'Javier Astaroth' } },
      { forensics: { author: 'attacker-name' } },
    ];
    const scores = cases.map((extra) => scoringEngine.calculateFileRisk([makeAlert(extra)], 'src/app.js'));
    expect(new Set(scores).size).toBe(1);
  });
});
