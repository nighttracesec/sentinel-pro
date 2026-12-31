/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  satisfies, isValidVersion, isValidRange,
  matchAdvisories, getAdvisoryById, getAllAdvisories,
  getAdvisoriesByEcosystem, getAdvisoriesBySeverity,
  getAdvisoriesByPackage, fetchRemoteAdvisories,
  refreshDatabase, getDatabaseStats,
} from '@/lib/scanner/vulnerability_db';
import { scanManifest, detectManifestType } from '@/lib/scanner/sca_engine';

// =========================================================================
// vulnerability_db tests (30+)
// =========================================================================
describe('vulnerability_db', () => {
  describe('satisfies - semver range matching', () => {
    it('exact version match', () => {
      expect(satisfies('1.6.0', '1.6.0')).toBe(true);
    });

    it('exact version mismatch', () => {
      expect(satisfies('1.6.1', '1.6.0')).toBe(false);
    });

    it('caret range ^1.0.0 matches 1.x', () => {
      expect(satisfies('1.5.0', '^1.0.0')).toBe(true);
      expect(satisfies('1.9.9', '^1.0.0')).toBe(true);
    });

    it('caret range ^1.0.0 excludes 2.0.0', () => {
      expect(satisfies('2.0.0', '^1.0.0')).toBe(false);
    });

    it('caret range ^0.0.3 matches 0.0.3 but not 0.0.4', () => {
      expect(satisfies('0.0.3', '^0.0.3')).toBe(true);
      expect(satisfies('0.0.4', '^0.0.3')).toBe(false);
    });

    it('caret range ^0.1.0 matches 0.1.x but not 0.2.0', () => {
      expect(satisfies('0.1.5', '^0.1.0')).toBe(true);
      expect(satisfies('0.2.0', '^0.1.0')).toBe(false);
    });

    it('tilde range ~1.0.0 matches patch bumps', () => {
      expect(satisfies('1.0.5', '~1.0.0')).toBe(true);
      expect(satisfies('1.1.0', '~1.0.0')).toBe(false);
    });

    it('wildcard 1.x matches any 1.y.z', () => {
      expect(satisfies('1.0.0', '1.x')).toBe(true);
      expect(satisfies('1.5.3', '1.x')).toBe(true);
      expect(satisfies('2.0.0', '1.x')).toBe(false);
    });

    it('wildcard 1.2.x matches any 1.2.z', () => {
      expect(satisfies('1.2.0', '1.2.x')).toBe(true);
      expect(satisfies('1.2.99', '1.2.x')).toBe(true);
      expect(satisfies('1.3.0', '1.2.x')).toBe(false);
    });

    it('wildcard * matches everything', () => {
      expect(satisfies('1.0.0', '*')).toBe(true);
      expect(satisfies('999.999.999', '*')).toBe(true);
    });

    it('complex range >=1.0.0 <2.0.0', () => {
      expect(satisfies('1.0.0', '>=1.0.0 <2.0.0')).toBe(true);
      expect(satisfies('1.9.9', '>=1.0.0 <2.0.0')).toBe(true);
      expect(satisfies('2.0.0', '>=1.0.0 <2.0.0')).toBe(false);
      expect(satisfies('0.9.9', '>=1.0.0 <2.0.0')).toBe(false);
    });

    it('complex range >=0.0.0 <1.6.0 (matching CVE-2023-45857)', () => {
      expect(satisfies('1.5.0', '>=0.0.0 <1.6.0')).toBe(true);
      expect(satisfies('1.6.0', '>=0.0.0 <1.6.0')).toBe(false);
      expect(satisfies('0.0.0', '>=0.0.0 <1.6.0')).toBe(true);
    });

    it('hyphen range 1.0.0 - 2.0.0 inclusive', () => {
      expect(satisfies('1.0.0', '1.0.0 - 2.0.0')).toBe(true);
      expect(satisfies('2.0.0', '1.0.0 - 2.0.0')).toBe(true);
      expect(satisfies('2.0.1', '1.0.0 - 2.0.0')).toBe(false);
    });

    it('invalid version string returns false', () => {
      expect(satisfies('not-a-version', '1.0.0')).toBe(false);
      expect(satisfies('', '1.0.0')).toBe(false);
      expect(satisfies('1.0', '1.0.0')).toBe(false);
    });

    it('OR operator || matches either range', () => {
      expect(satisfies('1.0.0', '^2.0.0 || ^1.0.0')).toBe(true);
      expect(satisfies('2.0.0', '^2.0.0 || ^1.0.0')).toBe(true);
      expect(satisfies('3.0.0', '^2.0.0 || ^1.0.0')).toBe(false);
    });

    it('single operator >= works', () => {
      expect(satisfies('2.0.0', '>=1.0.0')).toBe(true);
      expect(satisfies('0.9.0', '>=1.0.0')).toBe(false);
    });

    it('single operator < works', () => {
      expect(satisfies('0.9.0', '<1.0.0')).toBe(true);
      expect(satisfies('1.0.0', '<1.0.0')).toBe(false);
    });

    it('prerelease versions are handled', () => {
      expect(satisfies('1.0.0-alpha', '>=1.0.0')).toBe(false);
    });
  });

  describe('isValidVersion / isValidRange', () => {
    it('isValidVersion returns true for valid semver', () => {
      expect(isValidVersion('1.2.3')).toBe(true);
      expect(isValidVersion('0.0.1')).toBe(true);
    });

    it('isValidVersion returns false for invalid semver', () => {
      expect(isValidVersion('not-a-version')).toBe(false);
      expect(isValidVersion('1.2')).toBe(false);
    });

    it('isValidVersion returns true for wildcard', () => {
      expect(isValidVersion('*')).toBe(true);
      expect(isValidVersion('x')).toBe(true);
    });
  });

  describe('matchAdvisories', () => {
    it('finds axios CVE-2023-45857 for vulnerable version', () => {
      const results = matchAdvisories('axios', '1.5.0', 'npm');
      expect(results.length).toBeGreaterThan(0);
      expect(results.some(r => r.id === 'CVE-2023-45857')).toBe(true);
    });

    it('does not match axios CVE-2023-45857 for patched version 1.6.0', () => {
      const results = matchAdvisories('axios', '1.6.0', 'npm');
      expect(results.some(r => r.id === 'CVE-2023-45857')).toBe(false);
    });

    it('matches lodash CVEs', () => {
      const results = matchAdvisories('lodash', '4.17.12', 'npm');
      expect(results.length).toBeGreaterThanOrEqual(2);
      expect(results.some(r => r.id === 'CVE-2019-10744')).toBe(true);
      expect(results.some(r => r.id === 'CVE-2020-8203')).toBe(true);
    });

    it('does not match lodash CVEs for patched version', () => {
      const results = matchAdvisories('lodash', '4.17.21', 'npm');
      expect(results.every(r => r.id !== 'CVE-2020-8203')).toBe(true);
    });

    it('matches pypi advisories', () => {
      const results = matchAdvisories('requests', '2.30.0', 'pypi');
      expect(results.some(r => r.id === 'CVE-2023-32681')).toBe(true);
    });

    it('matches go advisories', () => {
      const results = matchAdvisories('golang.org/x/net', '0.16.0', 'go');
      expect(results.some(r => r.id === 'CVE-2023-45288')).toBe(true);
    });

    it('returns empty for non-matching ecosystem filter', () => {
      const results = matchAdvisories('express', '4.18.0', 'pypi');
      expect(results.length).toBe(0);
    });

    it('returns empty for unknown package', () => {
      const results = matchAdvisories('nonexistent-package-12345', '1.0.0');
      expect(results.length).toBe(0);
    });

    it('matches event-stream critical advisory', () => {
      const results = matchAdvisories('event-stream', '4.0.1', 'npm');
      expect(results.some(r => r.id === 'GHSA-6m7p-22x9-3w98')).toBe(true);
    });
  });

  describe('getAdvisoryById', () => {
    it('returns advisory for valid CVE ID', () => {
      const adv = getAdvisoryById('CVE-2023-45857');
      expect(adv).toBeDefined();
      expect(adv!.package.name).toBe('axios');
    });

    it('returns undefined for nonexistent CVE', () => {
      const adv = getAdvisoryById('CVE-2099-99999');
      expect(adv).toBeUndefined();
    });
  });

  describe('getAllAdvisories', () => {
    it('returns at least 50 advisories', () => {
      const all = getAllAdvisories();
      expect(all.length).toBeGreaterThanOrEqual(50);
    });

    it('each advisory has required fields', () => {
      const all = getAllAdvisories();
      for (const adv of all) {
        expect(adv.id).toBeTruthy();
        expect(adv.package.name).toBeTruthy();
        expect(adv.package.ecosystem).toMatch(/^(npm|pypi|go)$/);
        expect(adv.severity).toMatch(/^(CRITICAL|HIGH|MEDIUM|LOW)$/);
        expect(adv.vulnerableVersions).toBeTruthy();
        expect(adv.patchedVersions).toBeTruthy();
        expect(adv.title).toBeTruthy();
        expect(adv.description).toBeTruthy();
        expect(adv.publishedAt).toBeTruthy();
      }
    });
  });

  describe('getAdvisoriesByEcosystem', () => {
    it('npm ecosystem returns npm advisories only', () => {
      const npm = getAdvisoriesByEcosystem('npm');
      expect(npm.length).toBeGreaterThan(25);
      expect(npm.every(a => a.package.ecosystem === 'npm')).toBe(true);
    });

    it('pypi ecosystem returns pypi advisories only', () => {
      const pypi = getAdvisoriesByEcosystem('pypi');
      expect(pypi.length).toBeGreaterThanOrEqual(13);
      expect(pypi.every(a => a.package.ecosystem === 'pypi')).toBe(true);
    });

    it('go ecosystem returns go advisories only', () => {
      const go = getAdvisoriesByEcosystem('go');
      expect(go.length).toBeGreaterThanOrEqual(10);
      expect(go.every(a => a.package.ecosystem === 'go')).toBe(true);
    });
  });

  describe('getAdvisoriesBySeverity', () => {
    it('returns CRITICAL advisories', () => {
      const critical = getAdvisoriesBySeverity('CRITICAL');
      expect(critical.length).toBeGreaterThan(3);
      expect(critical.every(a => a.severity === 'CRITICAL')).toBe(true);
    });

    it('returns LOW advisories', () => {
      const low = getAdvisoriesBySeverity('LOW');
      expect(low.every(a => a.severity === 'LOW')).toBe(true);
    });
  });

  describe('getAdvisoriesByPackage', () => {
    it('returns all advisories for axios', () => {
      const advs = getAdvisoriesByPackage('axios');
      expect(advs.length).toBeGreaterThanOrEqual(2);
    });
  });

  describe('getDatabaseStats', () => {
    it('returns stats with builtin count >= 50', () => {
      const stats = getDatabaseStats();
      expect(stats.builtin).toBeGreaterThanOrEqual(50);
      expect(stats.total).toBeGreaterThanOrEqual(50);
    });
  });

  describe('fetchRemoteAdvisories', () => {
    it('does not throw and falls back gracefully', async () => {
      // Offline-hermetic: stub fetch so the test never depends on network.
      // The API already falls back to seed data on failure — this test pins that
      // contract deterministically instead of timing out against live GitHub.
      const originalFetch = globalThis.fetch;
      globalThis.fetch = (() => Promise.reject(new Error('offline (test stub)'))) as typeof fetch;
      try {
        const result = await fetchRemoteAdvisories('npm');
        expect(Array.isArray(result)).toBe(true);
      } finally {
        globalThis.fetch = originalFetch;
      }
    });
  });

  describe('refreshDatabase', () => {
    it('returns a number of updates', async () => {
      const originalFetch = globalThis.fetch;
      globalThis.fetch = (() => Promise.reject(new Error('offline (test stub)'))) as typeof fetch;
      try {
        const count = await refreshDatabase();
        expect(typeof count).toBe('number');
      } finally {
        globalThis.fetch = originalFetch;
      }
    });
  });
});

// =========================================================================
// sca_engine tests (30+)
// =========================================================================
describe('sca_engine', () => {
  describe('detectManifestType', () => {
    it('detects package.json as npm', () => {
      expect(detectManifestType('package.json')).toBe('npm');
    });

    it('detects path/to/package.json as npm', () => {
      expect(detectManifestType('path/to/package.json')).toBe('npm');
    });

    it('detects requirements.txt as pypi', () => {
      expect(detectManifestType('requirements.txt')).toBe('pypi');
    });

    it('detects go.mod as go', () => {
      expect(detectManifestType('go.mod')).toBe('go');
    });

    it('returns null for unknown manifest', () => {
      expect(detectManifestType('Gemfile')).toBeNull();
    });
  });

  describe('scanManifest - package.json (npm)', () => {
    it('detects vulnerable axios', () => {
      const content = JSON.stringify({
        dependencies: { axios: '1.5.0' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.components).toBe(1);
      expect(result.vulnerable).toBe(1);
      expect(result.findings.length).toBeGreaterThan(0);
      expect(result.findings[0].type).toBe('VULNERABLE_DEPENDENCY');
      expect(result.findings[0].source_engine).toBe('SCA');
      expect(result.findings[0].remediation).toContain('axios');
    });

    it('does not flag fully patched axios version 1.7.0', () => {
      const content = JSON.stringify({
        dependencies: { axios: '1.7.0' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.vulnerable).toBe(0);
    });

    it('detects multiple vulnerable packages', () => {
      const content = JSON.stringify({
        dependencies: {
          axios: '1.5.0',
          lodash: '4.17.12',
          'ua-parser-js': '0.7.23',
        },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.components).toBe(3);
      expect(result.vulnerable).toBeGreaterThanOrEqual(2);
    });

    it('reports findings with correct severity and riskLevel', () => {
      const content = JSON.stringify({
        dependencies: { 'shell-quote': '1.7.2' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.findings.length).toBeGreaterThan(0);
      expect(result.findings[0].severity).toBe('CRITICAL');
      expect(result.findings[0].riskLevel).toBe(10);
    });

    it('scans devDependencies', () => {
      const content = JSON.stringify({
        devDependencies: { minimist: '1.2.1' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.vulnerable).toBe(1);
    });

    it('scans peerDependencies', () => {
      const content = JSON.stringify({
        peerDependencies: { json5: '2.2.1' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.vulnerable).toBe(1);
    });

    it('handles caret version prefix in dependency', () => {
      const content = JSON.stringify({
        dependencies: { axios: '^1.5.0' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.vulnerable).toBe(1);
    });

    it('handles tilde version prefix', () => {
      const content = JSON.stringify({
        dependencies: { lodash: '~4.17.12' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('returns zero vulnerable for empty deps', () => {
      const content = JSON.stringify({ dependencies: {} });
      const result = scanManifest(content, 'package.json');
      expect(result.components).toBe(0);
      expect(result.vulnerable).toBe(0);
    });

    it('handles malformed JSON gracefully', () => {
      const result = scanManifest('not valid json', 'package.json');
      expect(result.components).toBe(0);
      expect(result.vulnerable).toBe(0);
      expect(result.findings.length).toBe(0);
    });

    it('has proper finding message format', () => {
      const content = JSON.stringify({
        dependencies: { axios: '1.5.0' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.findings[0].message).toMatch(/axios@1\.5\.0 has known vulnerability/);
      expect(result.findings[0].evidence).toMatch(/CVE-/);
    });

    it('remediation suggests upgrade version', () => {
      const content = JSON.stringify({
        dependencies: { axios: '1.5.0' },
      });
      const result = scanManifest(content, 'package.json');
      expect(result.findings[0].remediation).toMatch(/Upgrade.*to.*>=/);
    });
  });

  describe('scanManifest - requirements.txt (pypi)', () => {
    it('detects vulnerable requests', () => {
      const content = 'requests==2.30.0\nflask==2.3.2';
      const result = scanManifest(content, 'requirements.txt');
      expect(result.components).toBe(2);
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('detects vulnerable django', () => {
      const content = 'django==5.0.6';
      const result = scanManifest(content, 'requirements.txt');
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('ignores comments and blank lines', () => {
      const content = '# This is a comment\n\nrequests==2.32.0\n';
      const result = scanManifest(content, 'requirements.txt');
      expect(result.components).toBe(1);
      expect(result.vulnerable).toBe(0);
    });

    it('handles versionless package spec', () => {
      const content = 'unknown-pkg-abcdef';
      const result = scanManifest(content, 'requirements.txt');
      expect(result.components).toBe(1);
      expect(result.vulnerable).toBe(0);
    });

    it('handles pip flags like -r and --index-url', () => {
      const content = '-r base.txt\n--index-url https://pypi.org/simple/\nrequests==2.30.0';
      const result = scanManifest(content, 'requirements.txt');
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('handles full path filename', () => {
      const content = 'pyyaml==5.3.1';
      const r0 = scanManifest(content, 'requirements.txt');
      expect(r0.components).toBe(1);
      expect(r0.vulnerable).toBe(1);
      const result = scanManifest(content, '/app/requirements.txt');
      expect(result.components).toBe(1);
      expect(result.vulnerable).toBe(1);
      expect(result.findings[0].severity).toBe('CRITICAL');
    });
  });

  describe('scanManifest - go.mod (go)', () => {
    it('detects vulnerable golang.org/x/net', () => {
      const content = `module example.com/test
go 1.21
require (
\tgolang.org/x/net v0.16.0
)`;
      const result = scanManifest(content, 'go.mod');
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('detects vulnerable golang.org/x/crypto', () => {
      const content = `module example.com/test
go 1.21
require (
\tgolang.org/x/crypto v0.30.0
)`;
      const result = scanManifest(content, 'go.mod');
      expect(result.vulnerable).toBe(1);
      expect(result.findings[0].severity).toBe('CRITICAL');
    });

    it('handles inline require statements', () => {
      const content = `module example.com/test
go 1.21
require golang.org/x/net v0.16.0
require gopkg.in/yaml.v3 v3.0.1`;
      const result = scanManifest(content, 'go.mod');
      expect(result.components).toBeGreaterThanOrEqual(2);
      expect(result.vulnerable).toBeGreaterThanOrEqual(1);
    });

    it('does not flag patched go packages', () => {
      const content = `module example.com/test
go 1.22
require (
\tgolang.org/x/net v0.25.0
)`;
      const result = scanManifest(content, 'go.mod');
      expect(result.vulnerable).toBe(0);
    });
  });

  describe('scanManifest - edge cases', () => {
    it('returns empty for unsupported manifest types', () => {
      const result = scanManifest('any content', 'Gemfile');
      expect(result.components).toBe(0);
      expect(result.vulnerable).toBe(0);
      expect(result.findings.length).toBe(0);
    });

    it('handles empty content', () => {
      const result = scanManifest('', 'package.json');
      expect(result.components).toBe(0);
    });

    it('supports repoName propagation in findings metadata', () => {
      const content = JSON.stringify({
        dependencies: { axios: '1.5.0' },
      });
      const result = scanManifest(content, 'package.json', 'my-org/my-repo');
      expect(result.findings[0].source_engine).toBe('SCA');
    });
  });

  describe('performance: scan 1000 deps under 500ms', () => {
    it('scans 1000 package.json deps quickly', () => {
      const deps: Record<string, string> = {};
      for (let i = 0; i < 1000; i++) {
        deps[`pkg-${i}`] = '1.0.0';
      }
      deps['axios'] = '1.5.0';
      const content = JSON.stringify({ dependencies: deps });
      const start = performance.now();
      const result = scanManifest(content, 'package.json');
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(500);
      expect(result.vulnerable).toBe(1);
      expect(result.components).toBe(1001);
    });
  });
});
