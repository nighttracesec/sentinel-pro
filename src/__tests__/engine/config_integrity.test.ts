import { describe, it, expect } from 'vitest';
import { analyzeNpmrc, analyzeYarnrcYml } from '@/lib/scanner/config_integrity';

describe('analyzeNpmrc', () => {
  it('returns empty for empty content', () => {
    expect(analyzeNpmrc('')).toHaveLength(0);
  });

  it('ignores comments and empty lines', () => {
    const content = '# registry=https://evil.com\n; proxy=http://proxy.com\n\n';
    expect(analyzeNpmrc(content)).toHaveLength(0);
  });

  it('detects registry override to unofficial server', () => {
    const alerts = analyzeNpmrc('registry=https://evil-registry.com');
    expect(alerts).toHaveLength(1);
    expect(alerts[0].type).toBe('REGISTRY_OVERRIDE');
    expect(alerts[0].severity).toBe('CRITICAL');
    expect(alerts[0].riskLevel).toBe(10);
  });

  it('does not flag trusted npm registry', () => {
    const alerts = analyzeNpmrc('registry=https://registry.npmjs.org');
    expect(alerts.filter(a => a.type === 'REGISTRY_OVERRIDE')).toHaveLength(0);
  });

  it('detects proxy injection', () => {
    const alerts = analyzeNpmrc('proxy=http://attacker-proxy.com');
    expect(alerts.some(a => a.type === 'PROXY_INJECTION')).toBe(true);
    expect(alerts[0].severity).toBe('HIGH');
  });

  it('detects always-auth set to false', () => {
    const alerts = analyzeNpmrc('always-auth=false');
    expect(alerts.some(a => a.type === 'AUTH_BYPASS')).toBe(true);
  });

  it('detects hardcoded auth tokens', () => {
    const alerts = analyzeNpmrc('//registry.npmjs.org/:_authToken=npm_abc123');
    expect(alerts.some(a => a.type === 'HARDCODED_AUTH_TOKEN')).toBe(true);
    expect(alerts[0].severity).toBe('CRITICAL');
  });

  it('redacts token values in evidence', () => {
    const alerts = analyzeNpmrc('//registry.npmjs.org/:_authToken=npm_secret');
    expect(alerts[0].evidence).toContain('***REDACTED***');
    expect(alerts[0].evidence).not.toContain('npm_secret');
  });

  it('detects npmrc script hooks', () => {
    const alerts = analyzeNpmrc('postinstall=node install.js');
    expect(alerts.some(a => a.type === 'NPMRC_SCRIPT_HOOK')).toBe(true);
  });

  it('detects scoped registry override', () => {
    const alerts = analyzeNpmrc('@evil:registry=https://evil-registry.com');
    expect(alerts.some(a => a.type === 'SCOPED_REGISTRY_OVERRIDE')).toBe(true);
  });

  it('does not flag scoped registry with GitHub Packages', () => {
    const alerts = analyzeNpmrc('@myorg:registry=https://npm.pkg.github.com');
    expect(alerts.filter(a => a.type === 'SCOPED_REGISTRY_OVERRIDE')).toHaveLength(0);
  });
});

describe('analyzeYarnrcYml', () => {
  it('returns empty for empty content', () => {
    expect(analyzeYarnrcYml('')).toHaveLength(0);
  });

  it('detects npmRegistryServer override', () => {
    const alerts = analyzeYarnrcYml('npmRegistryServer: "https://evil-registry.com"');
    expect(alerts.some(a => a.type === 'YARN_REGISTRY_OVERRIDE')).toBe(true);
    expect(alerts[0].severity).toBe('CRITICAL');
  });

  it('detects proxy injection in Yarn Berry', () => {
    const alerts = analyzeYarnrcYml('httpProxy: "http://evil-proxy.com"');
    expect(alerts.some(a => a.type === 'YARN_PROXY_INJECTION')).toBe(true);
  });

  it('detects enableScripts explicitly set to true', () => {
    const alerts = analyzeYarnrcYml('enableScripts: true');
    expect(alerts.some(a => a.type === 'YARN_SCRIPTS_ENABLED')).toBe(true);
    expect(alerts[0].severity).toBe('MEDIUM');
  });
});
