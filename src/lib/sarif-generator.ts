/**
 * Sentinel Security Intelligence: OASIS SARIF v2.1.0 Generator
 * Static Analysis Results Interchange Format (ISO/IEC 14504 / OASIS Standard)
 * Compatible with GitHub Code Scanning, SonarQube, and Enterprise SIEMs.
 */

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: {
      uri: string;
      uriBaseId?: string;
    };
    region?: {
      startLine: number;
      startColumn?: number;
      endLine?: number;
      endColumn?: number;
      snippet?: {
        text: string;
      };
    };
  };
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  defaultConfiguration: {
    level: 'error' | 'warning' | 'note' | 'none';
  };
  properties?: {
    tags: string[];
    precision: string;
    securitySeverity: string;
    problemSeverity?: string;
    cwe?: string[];
  };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string; markdown?: string };
  locations: SarifLocation[];
  properties?: Record<string, unknown>;
}

export interface SarifLog {
  $schema: string;
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        organization: string;
        rules: SarifRule[];
      };
    };
    invocations?: Array<{
      executionSuccessful: boolean;
      endTimeUtc: string;
    }>;
    results: SarifResult[];
  }>;
}

const CWE_MAP: Record<string, string[]> = {
  OS_COMMAND_INJECTION: ['CWE-78'],
  OS_COMMAND_EXECUTION: ['CWE-78'],
  UNSAFE_EVAL: ['CWE-95'],
  DYNAMIC_REQUIRE: ['CWE-95', 'CWE-829'],
  ENV_SECRET_ACCESS: ['CWE-522', 'CWE-200'],
  POTENTIAL_HARDCODED_SECRET: ['CWE-798'],
  HARDCODED_SECRET: ['CWE-798'],
  PROTOTYPE_POLLUTION: ['CWE-1321'],
  DOM_XSS: ['CWE-79'],
  DOM_XSS_INJECTION: ['CWE-79'],
  SQL_INJECTION_RISK: ['CWE-89'],
  OUTBOUND_NETWORK: ['CWE-200', 'CWE-319'],
  COORDINATED_NETWORK_EXFIL: ['CWE-200'],
  MALICIOUS_DEPENDENCY: ['CWE-1357'],
  MALICIOUS_LIFECYCLE_SCRIPT: ['CWE-506'],
  TYPOSQUATTING: ['CWE-1357'],
  ENTROPY_CRITICAL: ['CWE-506'],
};

export function generateSarifReport(event: {
  repo_hash?: string;
  event_hash?: string;
  risk_score?: number;
  metadata?: {
    pr_number?: number;
    github_repo_url?: string;
    topAlerts?: Array<{
      type?: string;
      rule?: string;
      _file?: string;
      file?: string;
      line_number?: number;
      riskLevel?: number;
      severity?: string;
      description?: string;
      snippet?: string;
    }>;
    findings?: Array<{
      type?: string;
      rule?: string;
      _file?: string;
      file?: string;
      line_number?: number;
      riskLevel?: number;
      severity?: string;
      description?: string;
      snippet?: string;
    }>;
  };
}): SarifLog {
  const alerts = event.metadata?.topAlerts || event.metadata?.findings || [];
  const rulesMap = new Map<string, { rule: SarifRule; index: number }>();
  const rules: SarifRule[] = [];
  const results: SarifResult[] = [];

  alerts.forEach((alert) => {
    const rawType = alert.type || alert.rule || 'GENERIC_MALICIOUS_SIGNAL';
    const filePath = (alert._file || alert.file || 'unknown').replace(/^[\\/]+/, '');
    const line = alert.line_number && alert.line_number > 0 ? alert.line_number : 1;
    const severityStr = String(alert.severity || '').toUpperCase();
    const riskLevel = alert.riskLevel || 0;

    let sarifLevel: 'error' | 'warning' | 'note' = 'note';
    let securitySeverityScore = '3.0';

    if (severityStr === 'CRITICAL' || riskLevel >= 80) {
      sarifLevel = 'error';
      securitySeverityScore = '9.5';
    } else if (severityStr === 'HIGH' || riskLevel >= 50) {
      sarifLevel = 'error';
      securitySeverityScore = '7.5';
    } else if (severityStr === 'MEDIUM' || severityStr === 'WARNING' || riskLevel >= 30) {
      sarifLevel = 'warning';
      securitySeverityScore = '5.0';
    }

    if (!rulesMap.has(rawType)) {
      const cwes = CWE_MAP[rawType] || ['CWE-699'];
      const newRule: SarifRule = {
        id: `SENTINEL-${rawType}`,
        name: rawType.replace(/_/g, ' '),
        shortDescription: { text: `Sentinel Heuristics: ${rawType.replace(/_/g, ' ')}` },
        fullDescription: {
          text: `Detected by Sentinel Security Intelligence AST and heuristic behavioral engine: ${rawType}. Potential software supply chain or operational security risk.`,
        },
        defaultConfiguration: { level: sarifLevel },
        properties: {
          tags: ['security', 'supply-chain', 'ast-analysis', ...cwes],
          precision: 'high',
          securitySeverity: securitySeverityScore,
          problemSeverity: sarifLevel === 'error' ? 'critical' : 'warning',
          cwe: cwes,
        },
      };
      const index = rules.length;
      rules.push(newRule);
      rulesMap.set(rawType, { rule: newRule, index });
    }

    const { index } = rulesMap.get(rawType)!;
    const descText = alert.description || `Security pattern identified: ${rawType}`;

    results.push({
      ruleId: `SENTINEL-${rawType}`,
      ruleIndex: index,
      level: sarifLevel,
      message: {
        text: descText,
        markdown: `**Sentinel Security Intelligence Alert**\n\n**Type**: \`${rawType}\`\n**Severity**: \`${severityStr || 'HIGH'}\`\n**Description**: ${descText}\n\n*Scanned by Sentinel Cloud v2 (AST Behavioral Engine)*`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: filePath,
            },
            region: {
              startLine: line,
              snippet: alert.snippet ? { text: alert.snippet.trim() } : undefined,
            },
          },
        },
      ],
      properties: {
        riskScore: riskLevel,
        prNumber: event.metadata?.pr_number,
      },
    });
  });

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentinel Security Intelligence',
            version: '2.0.0',
            informationUri: 'https://sentinel.dev',
            organization: 'Sentinel Core Security Lab',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: new Date().toISOString(),
          },
        ],
        results,
      },
    ],
  };
}
