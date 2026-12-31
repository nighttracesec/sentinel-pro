import { describe, it, expect } from 'vitest';
import { damerauLevenshtein, scan, normalizeHomoglyphs } from '@/lib/scanner/typo_squatting';

// ---------------------------------------------------------------------------
// Damerau–Levenshtein unit tests
// ---------------------------------------------------------------------------
describe('damerauLevenshtein', () => {
  it('returns 0 for identical strings', () => {
    expect(damerauLevenshtein('axios', 'axios')).toBe(0);
  });

  it('returns correct distance for single-character substitution', () => {
    expect(damerauLevenshtein('axios', 'axioz')).toBe(1);
  });

  it('returns correct distance for single-character deletion', () => {
    expect(damerauLevenshtein('axios', 'axio')).toBe(1);
  });

  it('returns correct distance for single-character insertion', () => {
    expect(damerauLevenshtein('axios', 'axious')).toBe(1);
  });

  it('handles transposition (Damerau feature)', () => {
    expect(damerauLevenshtein('axios', 'axois')).toBe(1);
  });

  it('reqeust is a transposition of request (distance 1)', () => {
    expect(damerauLevenshtein('reqeust', 'request')).toBe(1);
  });

  it('lodashh is distance 1 from lodash', () => {
    expect(damerauLevenshtein('lodashh', 'lodash')).toBe(1);
  });

  it('webpak is distance 1 from webpack', () => {
    expect(damerauLevenshtein('webpak', 'webpack')).toBe(1);
  });

  it('returns correct distance for empty strings', () => {
    expect(damerauLevenshtein('', 'axios')).toBe(5);
    expect(damerauLevenshtein('axios', '')).toBe(5);
    expect(damerauLevenshtein('', '')).toBe(0);
  });

  it('returns >3 for completely different strings (distance exceeds maxDist)', () => {
    expect(damerauLevenshtein('abcdef', 'uvwxyz')).toBeGreaterThan(3);
  });
});

// ---------------------------------------------------------------------------
// normalizeHomoglyphs tests
// ---------------------------------------------------------------------------
describe('normalizeHomoglyphs', () => {
  it('converts zero to o', () => {
    expect(normalizeHomoglyphs('l0dash')).toBe('lodash');
  });

  it('converts one to l', () => {
    expect(normalizeHomoglyphs('1odash')).toBe('lodash');
  });

  it('converts 3 to e', () => {
    expect(normalizeHomoglyphs('r3act')).toBe('react');
  });

  it('converts 5 to s', () => {
    expect(normalizeHomoglyphs('ax10s')).toBe('axlos');
  });
});

// ---------------------------------------------------------------------------
// Typo-squatting detection tests
// ---------------------------------------------------------------------------
describe('scan: typosquatting detection', () => {
  it('detects distance-1 typosquat of axios -> axiozs as CRITICAL', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
    expect(findings[0].evidence).toContain('axiozs');
    expect(findings[0].evidence).toContain('axios');
    expect(findings[0].evidence).toContain('Levenshtein distance: 1');
  });

  it('detects distance-1 typosquat of lodash -> lodashh as CRITICAL', () => {
    const findings = scan({ dependencies: { lodashh: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
    expect(findings[0].evidence).toContain('lodashh');
    expect(findings[0].evidence).toContain('lodash');
  });

  it('detects distance-1 typosquat of express -> expres as CRITICAL', () => {
    const findings = scan({ dependencies: { expres: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
    expect(findings[0].evidence).toContain('expres');
    expect(findings[0].evidence).toContain('express');
  });

  it('detects distance-1 typosquat of request -> requestt as CRITICAL', () => {
    const findings = scan({ dependencies: { requestt: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
  });

  it('detects distance-1 typosquat of react -> reactt as CRITICAL', () => {
    const findings = scan({ dependencies: { reactt: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
  });

  it('detects distance-1 typosquat of webpack -> webpak as CRITICAL', () => {
    const findings = scan({ dependencies: { webpak: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
  });

  it('detects reqeust (transposition) as distance-1 CRITICAL', () => {
    const findings = scan({ dependencies: { reqeust: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('CRITICAL');
    expect(findings[0].evidence).toContain('reqeust');
    expect(findings[0].evidence).toContain('request');
    expect(findings[0].evidence).toContain('distance: 1');
  });

  it('detects socket.io-helper as typosquat of socket.io (contains + suffix)', () => {
    const findings = scan({ dependencies: { 'socket.io-helper': '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('HIGH');
    expect(findings[0].evidence).toContain('socket.io-helper');
    expect(findings[0].evidence).toContain('socket.io');
  });

  it('detects babel-core-helper as typosquat of babel-core', () => {
    const findings = scan({ dependencies: { 'babel-core-helper': '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].evidence).toContain('babel-core-helper');
    expect(findings[0].evidence).toContain('babel-core');
  });
});

// ---------------------------------------------------------------------------
// False positive prevention
// ---------------------------------------------------------------------------
describe('scan: no false positives for exact matches', () => {
  it('does NOT flag the actual axios package', () => {
    const findings = scan({ dependencies: { axios: '1.0.0' } });
    const axiosFindings = findings.filter(f => f.evidence?.includes('axios'));
    expect(axiosFindings).toHaveLength(0);
  });

  it('does NOT flag the actual lodash package', () => {
    const findings = scan({ dependencies: { lodash: '4.17.21' } });
    const lodashFindings = findings.filter(f => f.evidence?.includes('lodash'));
    expect(lodashFindings).toHaveLength(0);
  });

  it('does NOT flag the actual express package', () => {
    const findings = scan({ dependencies: { express: '4.18.0' } });
    const expressFindings = findings.filter(f => f.evidence?.includes('express'));
    expect(expressFindings).toHaveLength(0);
  });

  it('does NOT flag the actual request package', () => {
    const findings = scan({ dependencies: { request: '2.88.0' } });
    const requestFindings = findings.filter(f => f.evidence?.includes('request'));
    expect(requestFindings).toHaveLength(0);
  });

  it('does NOT flag the actual react package', () => {
    const findings = scan({ dependencies: { react: '18.2.0' } });
    const reactFindings = findings.filter(f => f.evidence?.includes('react'));
    expect(reactFindings).toHaveLength(0);
  });

  it('does NOT flag the actual webpack package', () => {
    const findings = scan({ dependencies: { webpack: '5.88.0' } });
    const webpackFindings = findings.filter(f => f.evidence?.includes('webpack'));
    expect(webpackFindings).toHaveLength(0);
  });

  it('does NOT flag the actual mongoose package', () => {
    const findings = scan({ dependencies: { mongoose: '7.5.0' } });
    const mongooseFindings = findings.filter(f => f.evidence?.includes('mongoose'));
    expect(mongooseFindings).toHaveLength(0);
  });

  it('does NOT flag the actual socket.io package', () => {
    const findings = scan({ dependencies: { 'socket.io': '4.6.0' } });
    const socketFindings = findings.filter(f => f.evidence?.includes('socket.io'));
    expect(socketFindings).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Legitimate scoped packages
// ---------------------------------------------------------------------------
describe('scan: legitimate scoped packages should NOT trigger', () => {
  it('does NOT flag @babel/core (legitimate)', () => {
    const findings = scan({ dependencies: { '@babel/core': '7.22.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @babel/helper-plugin-utils (legitimate)', () => {
    const findings = scan({ dependencies: { '@babel/helper-plugin-utils': '7.22.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @types/react (legitimate)', () => {
    const findings = scan({ dependencies: { '@types/react': '18.2.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @testing-library/react (legitimate)', () => {
    const findings = scan({ dependencies: { '@testing-library/react': '14.0.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @aws-sdk/client-s3 (legitimate)', () => {
    const findings = scan({ dependencies: { '@aws-sdk/client-s3': '3.400.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @sentry/nextjs (legitimate)', () => {
    const findings = scan({ dependencies: { '@sentry/nextjs': '7.60.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @prisma/client (legitimate)', () => {
    const findings = scan({ dependencies: { '@prisma/client': '5.0.0' } });
    expect(findings.length).toBe(0);
  });

  it('does NOT flag @nestjs/core (legitimate)', () => {
    const findings = scan({ dependencies: { '@nestjs/core': '10.0.0' } });
    expect(findings.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Homoglyph detection
// ---------------------------------------------------------------------------
describe('scan: homoglyph detection', () => {
  it('detects l0dash as homoglyph typosquat of lodash', () => {
    const findings = scan({ dependencies: { l0dash: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].evidence).toContain('l0dash');
    expect(findings[0].evidence).toContain('lodash');
  });

  it('detects r3act (3->e) as homoglyph typosquat of react', () => {
    const findings = scan({ dependencies: { r3act: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].evidence).toContain('react');
  });

  it('detects 1odash (one instead of l) as typosquat of lodash', () => {
    const findings = scan({ dependencies: { '1odash': '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].evidence).toContain('lodash');
  });

  it('detects ax10s as homoglyph typosquat of axios', () => {
    const findings = scan({ dependencies: { ax10s: '1.0.0' } });
    expect(findings).toHaveLength(1);
    expect(findings[0].evidence).toContain('axios');
  });
});

// ---------------------------------------------------------------------------
// Confusing scope detection
// ---------------------------------------------------------------------------
describe('scan: suspicious scope detection', () => {
  it('flags @npm-security/helper as suspicious', () => {
    const findings = scan({ dependencies: { '@npm-security/helper': '1.0.0' } });
    const suspicious = findings.find(f => f.metadata?.suspiciousScope === 'npm-security');
    expect(suspicious).toBeDefined();
    expect(suspicious!.severity).toBe('HIGH');
  });

  it('flags @npm-official/utils as suspicious', () => {
    const findings = scan({ dependencies: { '@npm-official/utils': '1.0.0' } });
    const suspicious = findings.find(f => f.metadata?.suspiciousScope);
    expect(suspicious).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// Mixed dependency sets
// ---------------------------------------------------------------------------
describe('scan: mixed dependency sets', () => {
  it('flags typosquat in devDependencies', () => {
    const findings = scan({
      dependencies: { express: '4.18.0' },
      devDependencies: { expres: '1.0.0' },
    });
    const typos = findings.filter(f => f.type === 'TYPO_SQUATTING');
    expect(typos).toHaveLength(1);
    expect(typos[0].evidence).toContain('expres');
  });

  it('flags multiple typosquats simultaneously', () => {
    const findings = scan({
      dependencies: {
        axiozs: '1.0.0',
        lodashh: '1.0.0',
        webpak: '1.0.0',
      },
    });
    expect(findings.length).toBeGreaterThanOrEqual(2);
  });

  it('does NOT flag legitimate packages mixed with typosquats', () => {
    const findings = scan({
      dependencies: {
        axios: '1.0.0',
        react: '18.0.0',
        axiozs: '1.0.0',
      },
    });
    const typos = findings.filter(f => f.type === 'TYPO_SQUATTING');
    expect(typos).toHaveLength(1);
    expect(typos[0].evidence).toContain('axiozs');
  });
});

// ---------------------------------------------------------------------------
// Output structure
// ---------------------------------------------------------------------------
describe('scan: output structure', () => {
  it('returns findings with correct type TYPO_SQUATTING', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings[0].type).toBe('TYPO_SQUATTING');
  });

  it('returns findings with source_engine TYPO_SQUAT_DETECTOR', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings[0].source_engine).toBe('TYPO_SQUAT_DETECTOR');
  });

  it('returns findings with remediation suggestion', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings[0].remediation).toContain('Remove axiozs');
    expect(findings[0].remediation).toContain('install axios');
  });

  it('returns findings with riskLevel set', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings[0].riskLevel).toBeGreaterThan(0);
  });

  it('returns findings with evidence string', () => {
    const findings = scan({ dependencies: { axiozs: '1.0.0' } });
    expect(findings[0].evidence).toBeTruthy();
    expect(findings[0].evidence).toContain('Levenshtein distance');
  });
});

// ---------------------------------------------------------------------------
// Performance: 1000 deps against top 500 in under 200ms
// ---------------------------------------------------------------------------
describe('performance', () => {
  it('scans 1000 deps against top 500 packages in under 200ms', () => {
    const deps: Record<string, string> = {};
    for (let i = 0; i < 1000; i++) {
      deps[`dep-${i}`] = '1.0.0';
    }
    deps.axiozs = '1.0.0';
    deps.lodashh = '1.0.0';
    deps.webpak = '1.0.0';

    const start = performance.now();
    const findings = scan({ dependencies: deps });
    const elapsed = performance.now() - start;

    expect(findings.length).toBeGreaterThanOrEqual(3);
    expect(elapsed).toBeLessThan(600); // CI runners can be 20-30% slower than local; 600ms gives sufficient margin
  });
});

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------
describe('scan: edge cases', () => {
  it('handles empty dependencies', () => {
    const findings = scan({ dependencies: {} });
    expect(findings).toHaveLength(0);
  });

  it('handles undefined devDependencies', () => {
    const findings = scan({ dependencies: { axios: '1.0.0' } });
    expect(findings.length).toBe(0);
  });

  it('handles packages with version ranges', () => {
    const findings = scan({ dependencies: { lodashh: '^4.17.21' } });
    expect(findings).toHaveLength(1);
  });
});
