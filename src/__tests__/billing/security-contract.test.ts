/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { validateContract, getActiveContract, buildContractSummary } from '@/lib/security-contract-validator';
import type { SecurityContract, ForensicFinding } from '@/types';

function makeFinding(overrides: Partial<ForensicFinding>): ForensicFinding {
  return {
    type: 'UNSAFE_EVAL',
    severity: 'HIGH',
    riskLevel: 7,
    message: 'Unsafe eval detected',
    _file: 'src/index.js',
    source_engine: 'AST',
    context: 'PRODUCTION',
    ...overrides,
  };
}

function makeContract(overrides: Partial<SecurityContract>): SecurityContract {
  return {
    id: 'test-1',
    user_id: 'user1',
    repo_full_name: null,
    rules: {
      no_eval: false,
      no_child_process: false,
      no_sockets: false,
      no_external_domains: false,
      no_hardcoded_secrets: false,
      no_chmod: false,
      no_prototype_pollution: false,
      no_dynamic_require: false,
      no_innerHTML: false,
      no_process_env_secrets: false,
      no_sql_injection: false,
      no_unsafe_imports: false,
      no_pull_request_target: false,
      no_write_all_permissions: false,
      no_binary_files: false,
      no_large_files: false,
    },
    created_at: '2026-01-01',
    updated_at: '2026-01-01',
    ...overrides,
  };
}

describe('Security Contract Validator', () => {
  it('returns empty violations when no rules are enabled', () => {
    const contract = makeContract({ rules: { ...makeContract({}).rules } });
    const findings = [makeFinding({ type: 'UNSAFE_EVAL' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(0);
  });

  it('detects eval violation when no_eval is enabled', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_eval: true },
    });
    const findings = [makeFinding({ type: 'UNSAFE_EVAL', _file: 'src/app.js' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(1);
    expect(violations[0].ruleId).toBe('no_eval');
    expect(violations[0].severity).toBe('CRITICAL');
    expect(violations[0].matchedFindings).toBe(1);
    expect(violations[0].files).toContain('src/app.js');
  });

  it('detects child_process violation', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_child_process: true },
    });
    const findings = [
      makeFinding({ type: 'OS_CAPABILITY_IMPORT', _file: 'src/server.js' }),
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/deploy.js' }),
    ];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(1);
    expect(violations[0].ruleId).toBe('no_child_process');
    expect(violations[0].matchedFindings).toBe(2);
  });

  it('detects hardcoded secrets violation', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_hardcoded_secrets: true },
    });
    const findings = [makeFinding({ type: 'HARDCODED_SECRET' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(1);
    expect(violations[0].ruleId).toBe('no_hardcoded_secrets');
    expect(violations[0].severity).toBe('CRITICAL');
  });

  it('detects multiple violations from different rules', () => {
    const contract = makeContract({
      rules: {
        ...makeContract({}).rules,
        no_eval: true,
        no_child_process: true,
        no_prototype_pollution: true,
      },
    });
    const findings = [
      makeFinding({ type: 'UNSAFE_EVAL', _file: 'a.js' }),
      makeFinding({ type: 'OS_CAPABILITY_IMPORT', _file: 'b.js' }),
      makeFinding({ type: 'PROTOTYPE_POLLUTION', _file: 'c.js' }),
    ];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(3);
  });

  it('skips rules not in the RULE_MAP gracefully', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules },
    });
    (contract.rules as any) = { ...contract.rules, no_unknown_rule: true };
    const findings: ForensicFinding[] = [];
    expect(() => validateContract(contract, findings)).not.toThrow();
  });

  it('deduplicates files in violation output', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_eval: true },
    });
    const findings = [
      makeFinding({ type: 'UNSAFE_EVAL', _file: 'src/app.js' }),
      makeFinding({ type: 'UNSAFE_EVAL', _file: 'src/app.js' }),
    ];
    const violations = validateContract(contract, findings);
    expect(violations[0].files).toHaveLength(1);
  });

  it('matches finding types', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_child_process: true },
    });
    const findings = [makeFinding({ type: 'OS_COMMAND_INJECTION', _file: 'x.js' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(1);
  });

  it('does not match unknown finding types', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_child_process: true },
    });
    const findings = [makeFinding({ type: 'CUSTOM_UNKNOWN_TYPE', _file: 'x.js' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(0);
  });

  it('requires exact match for finding types', () => {
    const contract = makeContract({
      rules: { ...makeContract({}).rules, no_child_process: true },
    });
    const findings = [makeFinding({ type: 'OS_COMMAND_INJECTION_VIA_VAR', _file: 'x.js' })];
    const violations = validateContract(contract, findings);
    expect(violations).toHaveLength(0);
  });
});

describe('getActiveContract', () => {
  const globalContract = makeContract({ repo_full_name: null });
  const repoContract = makeContract({ id: 'repo-1', repo_full_name: 'owner/repo-a' });

  it('returns repo-specific contract when it exists', () => {
    const result = getActiveContract([globalContract, repoContract], 'owner/repo-a');
    expect(result?.id).toBe('repo-1');
  });

  it('falls back to global contract when no repo contract exists', () => {
    const result = getActiveContract([globalContract], 'owner/repo-b');
    expect(result?.id).toBe('test-1');
  });

  it('returns null when no contracts exist', () => {
    const result = getActiveContract([], 'owner/repo-a');
    expect(result).toBeNull();
  });

  it('prefers repo over global', () => {
    const result = getActiveContract([globalContract, repoContract], 'owner/repo-a');
    expect(result?.repo_full_name).toBe('owner/repo-a');
  });
});

describe('buildContractSummary', () => {
  it('reports zero violations for empty array', () => {
    const summary = buildContractSummary([]);
    expect(summary.total).toBe(0);
    expect(summary.blocked).toBe(false);
  });

  it('blocks when critical violations exist', () => {
    const violations = [
      { ruleId: 'no_eval' as any, label: 'Eval', severity: 'CRITICAL' as any, findingTypes: [], matchedFindings: 1, files: [] },
    ];
    const summary = buildContractSummary(violations);
    expect(summary.total).toBe(1);
    expect(summary.critical).toBe(1);
    expect(summary.blocked).toBe(true);
  });

  it('does not block when only high severity violations exist', () => {
    const violations = [
      { ruleId: 'no_sockets' as any, label: 'Sockets', severity: 'HIGH' as any, findingTypes: [], matchedFindings: 1, files: [] },
    ];
    const summary = buildContractSummary(violations);
    expect(summary.blocked).toBe(false);
  });
});
