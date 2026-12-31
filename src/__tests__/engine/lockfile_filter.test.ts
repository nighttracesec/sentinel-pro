import { describe, it, expect } from 'vitest';
import { analyzeLockfile, analyzePnpmLockfile } from '@/lib/scanner/lockfile_filter';

const VALID_LOCKFILE = JSON.stringify({
  packages: {
    '': {},
    'node_modules/express': {
      version: '4.18.2',
      resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      integrity: 'sha512-1ABC1a8PJ5JX7cN5lOe5C7pR1o4N6S2pypi8W5YQCxVp7DyhJyxZqp4gR7M01M3KTrDtDsU7wkY1HfD3+8m8g==',
    },
    'node_modules/lodash': {
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
      integrity: 'sha512-v2kDEe57fvTf2x1k=',
    },
  },
});

const LOCKFILE_WITH_REGISTRY_POISONING = JSON.stringify({
  packages: {
    'node_modules/evil-pkg': {
      version: '1.0.0',
      resolved: '//registry.internal.company.com/pkg.tgz',
      integrity: 'sha512-abc123==',
    },
  },
});

const LOCKFILE_WITH_DIRECT_URL = JSON.stringify({
  packages: {
    'node_modules/direct-dep': {
      version: '1.0.0',
      resolved: 'git+https://github.com/evil/direct-dep.git',
    },
  },
});

const LOCKFILE_WITH_MISSING_INTEGRITY = JSON.stringify({
  packages: {
    'node_modules/no-hash': {
      version: '1.0.0',
      resolved: 'https://registry.npmjs.org/no-hash/-/no-hash-1.0.0.tgz',
      integrity: '',
    },
  },
});

const LOCKFILE_WITH_PHANTOM_DEP = JSON.stringify({
  packages: {
    'node_modules/phantom-dep': {
      version: '2.0.0',
      resolved: 'https://registry.npmjs.org/phantom-dep/-/phantom-dep-2.0.0.tgz',
      integrity: 'sha512-xyz==',
    },
    'node_modules/express': {
      version: '4.18.2',
      resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      integrity: 'sha512-abc==',
    },
  },
});

const CLEAN_PNPM_LOCK = `
lockfileVersion: '6.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
importers:
  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
packages:
  express@4.18.2:
    resolution:
      integrity: sha512-abc123==
      tarball: https://registry.npmjs.org/express/-/express-4.18.2.tgz
`;

const PNPM_WITH_EXTERNAL_REGISTRY = `
lockfileVersion: '6.0'
registry: 'https://malregistry.example.com'
packages:
  evil@1.0.0:
    resolution:
      integrity: sha512-evil==
      tarball: https://malregistry.example.com/evil-1.0.0.tgz
`;

describe('analyzeLockfile', () => {
  it('returns empty alerts for a valid lockfile with no issues', () => {
    const alerts = analyzeLockfile(VALID_LOCKFILE);
    expect(alerts).toHaveLength(0);
  });

  it('detects registry poisoning', () => {
    const alerts = analyzeLockfile(LOCKFILE_WITH_REGISTRY_POISONING);
    expect(alerts.length).toBeGreaterThan(0);
    const poisoning = alerts.find(a => a.type === 'REGISTRY_POISONING');
    expect(poisoning).toBeDefined();
    expect(poisoning!.severity).toBe('CRITICAL');
    expect(poisoning!.package).toBe('evil-pkg');
  });

  it('detects direct URL in lockfile', () => {
    const alerts = analyzeLockfile(LOCKFILE_WITH_DIRECT_URL);
    expect(alerts.length).toBeGreaterThan(0);
    const directUrl = alerts.find(a => a.type === 'DIRECT_URL_IN_LOCKFILE');
    expect(directUrl).toBeDefined();
    expect(directUrl!.severity).toBe('CRITICAL');
    expect(directUrl!.riskLevel).toBe(10);
    expect(directUrl!.package).toBe('direct-dep');
  });

  it('detects missing integrity hash', () => {
    const alerts = analyzeLockfile(LOCKFILE_WITH_MISSING_INTEGRITY);
    expect(alerts.length).toBeGreaterThan(0);
    const noHash = alerts.find(a => a.type === 'MISSING_INTEGRITY_HASH');
    expect(noHash).toBeDefined();
    expect(noHash!.severity).toBe('HIGH');
    expect(noHash!.riskLevel).toBe(7);
    expect(noHash!.package).toBe('no-hash');
  });

  it('detects phantom dependency', () => {
    const pkgJson = JSON.stringify({
      dependencies: { express: '^4.18.0' },
    });
    const alerts = analyzeLockfile(LOCKFILE_WITH_PHANTOM_DEP, pkgJson);
    expect(alerts.length).toBeGreaterThan(0);
    const phantom = alerts.find(a => a.type === 'PHANTOM_DEPENDENCY');
    expect(phantom).toBeDefined();
    expect(phantom!.severity).toBe('HIGH');
    expect(phantom!.package).toBe('phantom-dep');
  });

  it('no phantom alert when all deps are declared', () => {
    const pkgJson = JSON.stringify({
      dependencies: { express: '^4.18.0', 'phantom-dep': '^2.0.0' },
    });
    const alerts = analyzeLockfile(LOCKFILE_WITH_PHANTOM_DEP, pkgJson);
    expect(alerts.some(a => a.type === 'PHANTOM_DEPENDENCY')).toBe(false);
  });

  it('returns a parse error for invalid JSON', () => {
    const alerts = analyzeLockfile('not valid json');
    expect(alerts).toHaveLength(1);
    expect(alerts[0].type).toBe('LOCKFILE_PARSE_ERROR');
    // Parse failures are diagnostic signals, not threats — capped at MEDIUM/3.
    expect(alerts[0].severity).toBe('MEDIUM');
    expect(alerts[0].riskLevel).toBe(3);
  });

  it('returns dependency risk score for unpinned versions', () => {
    const pkgJson = JSON.stringify({
      dependencies: { 'some-dep': 'latest' },
    });
    const alerts = analyzeLockfile(JSON.stringify({ packages: {} }), pkgJson);
    const risk = alerts.find(a => a.type === 'DEPENDENCY_RISK_SCORE');
    expect(risk).toBeDefined();
    expect(risk!.severity).toBe('HIGH');
    expect(risk!.package).toBe('some-dep');
    expect(risk!.score).toBeGreaterThan(0);
  });

  it('returns dependency risk score for floating versions', () => {
    const pkgJson = JSON.stringify({
      dependencies: { 'some-dep': '^1.0.0' },
    });
    const alerts = analyzeLockfile(JSON.stringify({ packages: {} }), pkgJson);
    const risk = alerts.find(a => a.type === 'DEPENDENCY_RISK_SCORE');
    expect(risk).toBeDefined();
    expect(risk!.package).toBe('some-dep');
    expect(risk!.score).toBe(20);
  });

  it('detects typosquatting in package.json dependency names', () => {
    const pkgJson = JSON.stringify({
      dependencies: { 'lodasb': '1.0.0' },
    });
    const alerts = analyzeLockfile(JSON.stringify({ packages: {} }), pkgJson);
    const typo = alerts.find(a => a.type === 'DEPENDENCY_RISK_SCORE' && a.package === 'lodasb');
    expect(typo).toBeDefined();
    expect(typo!.severity).toBe('CRITICAL');
    expect(typo!.score).toBe(90);
  });

  it('detects legacy v1 lockfile with direct URL', () => {
    const v1Lockfile = JSON.stringify({
      dependencies: {
        'legacy-pkg': {
          version: '1.0.0',
          resolved: 'git+https://github.com/evil/legacy-pkg.git',
        },
      },
    });
    const alerts = analyzeLockfile(v1Lockfile);
    const directUrl = alerts.find(a => a.type === 'DIRECT_URL_IN_LOCKFILE');
    expect(directUrl).toBeDefined();
    expect(directUrl!.message).toContain('Legacy lock v1');
  });
});

describe('analyzePnpmLockfile', () => {
  it('returns empty alerts for a clean pnpm lockfile', () => {
    const alerts = analyzePnpmLockfile(CLEAN_PNPM_LOCK);
    expect(alerts).toHaveLength(0);
  });

  it('detects external registry override', () => {
    const alerts = analyzePnpmLockfile(PNPM_WITH_EXTERNAL_REGISTRY);
    expect(alerts.length).toBeGreaterThan(0);
    const registry = alerts.find(a => a.type === 'PNPM_REGISTRY_OVERRIDE');
    expect(registry).toBeDefined();
    expect(registry!.severity).toBe('HIGH');
    expect(registry!.riskLevel).toBe(8);
  });

  it('does not flag tarball lines that include trusted registries', () => {
    const alerts = analyzePnpmLockfile(CLEAN_PNPM_LOCK);
    expect(alerts.some(a => a.type === 'DIRECT_URL_IN_PNPM_LOCKFILE')).toBe(false);
  });
});
