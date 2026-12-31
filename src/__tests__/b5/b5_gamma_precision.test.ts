import { describe, it, expect } from 'vitest';
import scanner from '../../../packages/worker/core/scanner/index.js';

describe('B5-Gamma and B5-Precision Validation Suite', () => {

  // --- B5-GAMMA (LIFECYCLE_NETWORK) TESTS ---
  it('B5-Gamma: Install lifecycle script + network capability escalates to REVIEW', () => {
    const alerts = [
      { type: 'SEMANTIC_NETWORK_CAPABILITY', riskLevel: 3, severity: 'MEDIUM', description: 'Network egress capability' },
      { type: 'building-block-network-import', riskLevel: 2, severity: 'LOW', description: 'Imports http module' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'download.js', content: 'https.get("https://payload.org/a")' },
      [], 'balanced',
      {
        packageJson: {
          name: 'mal-gamma-test',
          version: '1.0.0',
          scripts: { postinstall: 'node download.js' }
        },
        files: [{ path: 'download.js' }]
      }
    );

    expect(final.verdict).toBe('REVIEW');
    expect(final.rationale).toContain('B5_GAMMA: LIFECYCLE_NETWORK (C4)');
  });

  it('B5-Gamma Negative 1: Network capability WITHOUT lifecycle script stays PASS', () => {
    const alerts = [
      { type: 'SEMANTIC_NETWORK_CAPABILITY', riskLevel: 2, severity: 'LOW', description: 'Network egress capability' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'client.js', content: 'const http = require("http");' },
      [], 'balanced',
      {
        packageJson: {
          name: 'clean-client',
          version: '1.0.0',
          scripts: { test: 'jest' }
        },
        files: [{ path: 'client.js' }]
      }
    );

    expect(final.rationale).not.toContain('B5_GAMMA');
  });

  it('B5-Gamma Negative 2: Lifecycle script WITHOUT network capability stays untouched', () => {
    const alerts = [
      { type: 'building-block-file-read', riskLevel: 1, severity: 'LOW', description: 'Reads local file' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'setup.js', content: 'fs.readFileSync("dist/bundle.js")' },
      [], 'balanced',
      {
        packageJson: {
          name: 'clean-setup',
          version: '1.0.0',
          scripts: { postinstall: 'node setup.js' }
        },
        files: [{ path: 'setup.js' }]
      }
    );

    expect(final.rationale).not.toContain('B5_GAMMA');
  });

  // --- B5-PRECISION (SAFE_METADATA_DE_ESCALATION) TESTS ---
  it('B5-Precision: Isolated metadata git URL / typosquat dependency without lifecycle/threat de-escalates to PASS', () => {
    const alerts = [
      { type: 'dependency-typosquatting-anomaly', riskLevel: 5, severity: 'MEDIUM', description: 'Typosquatting detected' },
      { type: 'DEPENDENCY_TYPOSQUATTING', riskLevel: 5, severity: 'MEDIUM', description: 'Typosquatting' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{"dependencies": {"foo": "git://github.com/foo/bar"}}' },
      [], 'balanced',
      {
        packageJson: {
          name: 'benign-lib',
          version: '1.0.0',
          dependencies: { foo: 'git://github.com/foo/bar' }
        },
        files: [{ path: 'package.json' }]
      }
    );

    expect(final.verdict).toBe('PASS');
    expect(final.rationale).toContain('B5_PRECISION: SAFE_METADATA_DE_ESCALATION');
  });

  it('B5-Precision Negative 1: Metadata alert WITH lifecycle hook stays REVIEW (Guard 1)', () => {
    const alerts = [
      { type: 'DIRECT_URL_DEPENDENCY', riskLevel: 5, severity: 'MEDIUM', description: 'Dependency references direct git URL' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{"dependencies": {"foo": "git://github.com/foo/bar"}}' },
      [], 'balanced',
      {
        packageJson: {
          name: 'suspicious-lifecycle-lib',
          version: '1.0.0',
          scripts: { postinstall: 'node setup.js' },
          dependencies: { foo: 'git://github.com/foo/bar' }
        },
        files: [{ path: 'package.json' }, { path: 'setup.js' }]
      }
    );

    expect(final.rationale).not.toContain('B5_PRECISION');
  });

  it('B5-Precision Negative 2: Metadata alert WITH network capability stays REVIEW (Guard 2)', () => {
    const alerts = [
      { type: 'DIRECT_URL_DEPENDENCY', riskLevel: 5, severity: 'MEDIUM', description: 'Dependency references direct git URL' },
      { type: 'SEMANTIC_NETWORK_CAPABILITY', riskLevel: 5, severity: 'MEDIUM', description: 'Network egress' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{}' },
      [], 'balanced',
      {
        packageJson: {
          name: 'network-lib',
          version: '1.0.0'
        },
        files: [{ path: 'package.json' }]
      }
    );

    expect(final.rationale).not.toContain('B5_PRECISION');
  });

  it('B5-Precision Negative 3: Metadata alert WITH dynamic execution stays REVIEW (Guard 3)', () => {
    const alerts = [
      { type: 'DIRECT_URL_DEPENDENCY', riskLevel: 5, severity: 'MEDIUM', description: 'Dependency references direct git URL' },
      { type: 'SEMANTIC_DYNAMIC_EXECUTION', riskLevel: 5, severity: 'MEDIUM', description: 'Dynamic execution' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{}' },
      [], 'balanced',
      {
        packageJson: {
          name: 'eval-lib',
          version: '1.0.0'
        },
        files: [{ path: 'package.json' }]
      }
    );

    expect(final.rationale).not.toContain('B5_PRECISION');
  });

  it('B5-Precision Negative 4: Metadata alert WITH Known C2 domain stays REVIEW (Guard 4)', () => {
    const alerts = [
      { type: 'DIRECT_URL_DEPENDENCY', riskLevel: 5, severity: 'MEDIUM', description: 'Dependency references direct git URL' },
      { type: 'KNOWN_C2_DOMAIN', riskLevel: 8, severity: 'CRITICAL', description: 'References known threat infra' }
    ];
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{}' },
      [], 'balanced',
      {
        packageJson: {
          name: 'c2-threat-pkg',
          version: '1.0.0'
        },
        files: [{ path: 'package.json' }]
      }
    );

    expect(final.rationale).not.toContain('B5_PRECISION');
  });

  it('Monotonicity: Existing BLOCK verdict is never downgraded by B5-Precision', () => {
    const alerts = [
      { type: 'DIRECT_URL_DEPENDENCY', riskLevel: 2, severity: 'LOW', description: 'Direct git url' },
      { type: 'OBFUSCATED_EXEC', riskLevel: 9, severity: 'CRITICAL', description: 'Decoded dangerous eval payload' }
    ];
    // Force a BLOCK scenario via Obfuscation Engine
    const final = scanner.finalizeVerdict(
      { alerts, filename: 'package.json', content: '{}' },
      [], 'balanced',
      {
        packageJson: { name: 'block-pkg', version: '1.0.0' },
        files: [{ path: 'package.json' }]
      }
    );

    expect(final.verdict).toBe('BLOCK');
  });

});
