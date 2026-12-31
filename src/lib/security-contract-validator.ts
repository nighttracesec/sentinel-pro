import type { SecurityRuleId, SecurityContract, ContractViolation } from '@/types';
import type { ForensicFinding } from '@/types';

type FindingInput = Pick<ForensicFinding, 'type' | '_file' | 'riskLevel'> & { severity?: ForensicFinding['severity'] };

const RULE_MAP: Record<SecurityRuleId, {
  findingTypes: string[];
  severity: ContractViolation['severity'] | 'LOW';
}> = {
  no_eval: {
    findingTypes: ['UNSAFE_EVAL', 'DYNAMIC_REQUIRE', 'CODE_INJECTION'],
    severity: 'CRITICAL',
  },
  no_child_process: {
    findingTypes: ['OS_CAPABILITY_IMPORT', 'OS_COMMAND_EXECUTION', 'OS_COMMAND_INJECTION', 'SHELL_PIVOT'],
    severity: 'CRITICAL',
  },
  no_sockets: {
    findingTypes: ['OUTBOUND_NETWORK', 'NETWORK_SOCKET', 'BEACONING'],
    severity: 'HIGH',
  },
  no_external_domains: {
    findingTypes: ['OUTBOUND_NETWORK', 'EXTERNAL_DOMAIN_CALL', 'C2_BEACON'],
    severity: 'HIGH',
  },
  no_hardcoded_secrets: {
    findingTypes: ['HARDCODED_SECRET', 'ENV_FILE_LEAK', 'CREDENTIAL_EXFILTRATION', 'POTENTIAL_HARDCODED_SECRET'],
    severity: 'CRITICAL',
  },
  no_chmod: {
    findingTypes: ['DESTRUCTIVE_COMMAND'],
    severity: 'HIGH',
  },
  no_prototype_pollution: {
    findingTypes: ['PROTOTYPE_POLLUTION'],
    severity: 'CRITICAL',
  },
  no_dynamic_require: {
    findingTypes: ['DYNAMIC_REQUIRE'],
    severity: 'HIGH',
  },
  no_innerHTML: {
    findingTypes: ['DOM_XSS', 'DOM_XSS_INJECTION'],
    severity: 'HIGH',
  },
  no_process_env_secrets: {
    findingTypes: ['ENV_SECRET_ACCESS', 'SENSITIVE_PATH_ACCESS'],
    severity: 'MEDIUM',
  },
  no_sql_injection: {
    findingTypes: ['SQL_INJECTION_RISK'],
    severity: 'CRITICAL',
  },
  no_unsafe_imports: {
    findingTypes: ['SUSPICIOUS_IMPORT', 'UNSAFE_IMPORT'],
    severity: 'HIGH',
  },
  no_pull_request_target: {
    findingTypes: ['PULL_REQUEST_TARGET'],
    severity: 'CRITICAL',
  },
  no_write_all_permissions: {
    findingTypes: ['WRITE_ALL_PERMISSIONS'],
    severity: 'HIGH',
  },
  no_binary_files: {
    findingTypes: ['BINARY_FILE'],
    severity: 'MEDIUM',
  },
  no_large_files: {
    findingTypes: ['LARGE_FILE'],
    severity: 'LOW',
  },
};

export function validateContract(
  contract: SecurityContract,
  findings: FindingInput[],
): ContractViolation[] {
  const violations: ContractViolation[] = [];
  const enabledRules = Object.entries(contract.rules).filter(([, enabled]) => enabled) as [SecurityRuleId, boolean][];

  for (const [ruleId] of enabledRules) {
    const ruleDef = RULE_MAP[ruleId];
    if (!ruleDef) continue;

    const matched = findings.filter(f =>
      ruleDef.findingTypes.some(ft => f.type === ft),
    );

    if (matched.length > 0) {
      const uniqueFiles = [...new Set(matched.map(f => f._file).filter(Boolean))];
      violations.push({
        ruleId,
        label: ruleId.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
        severity: ruleDef.severity as ContractViolation['severity'],
        findingTypes: ruleDef.findingTypes,
        matchedFindings: matched.length,
        files: uniqueFiles as string[],
      });
    }
  }

  return violations;
}

export function getActiveContract(
  contracts: SecurityContract[],
  repoFullName: string,
): SecurityContract | null {
  const repoContract = contracts.find(c => c.repo_full_name === repoFullName);
  if (repoContract) return repoContract;

  const globalContract = contracts.find(c => c.repo_full_name === null);
  return globalContract || null;
}

export function hasCriticalViolations(violations: ContractViolation[]): boolean {
  return violations.some(v => v.severity === 'CRITICAL');
}

export function buildContractSummary(violations: ContractViolation[]): {
  total: number;
  critical: number;
  high: number;
  medium: number;
  blocked: boolean;
} {
  const critical = violations.filter(v => v.severity === 'CRITICAL').length;
  const high = violations.filter(v => v.severity === 'HIGH').length;
  const medium = violations.filter(v => v.severity === 'MEDIUM').length;
  return {
    total: violations.length,
    critical,
    high,
    medium,
    blocked: critical > 0,
  };
}
