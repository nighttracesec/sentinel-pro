import type { ForensicFinding } from '@/types';

interface SuspiciousModule {
  regex: RegExp;
  label: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  riskLevel: number;
  description: string;
  impact: string;
  remediation: string;
}

const MODULES: SuspiciousModule[] = [
  {
    regex: /require\s*\(\s*['"]vm['"]\s*\)/,
    label: 'vm module',
    severity: 'HIGH',
    riskLevel: 8,
    description: 'Imports the vm module, which can be used for sandbox escape or arbitrary code execution.',
    impact: 'vm.runInContext() and vm.runInNewContext() can execute arbitrary code, bypassing security boundaries.',
    remediation: 'Avoid using vm module for untrusted code execution. Use isolated workers or sandboxed environments.',
  },
  {
    regex: /require\s*\(\s*['"]worker_threads['"]\s*\)/,
    label: 'worker_threads module',
    severity: 'MEDIUM',
    riskLevel: 5,
    description: 'Imports the worker_threads module, enabling multi-threaded code execution.',
    impact: 'Workers can be used to bypass resource limits, perform side-channel attacks, or hide malicious activity in separate threads.',
    remediation: 'Review worker code carefully. Workers should not have access to sensitive system resources.',
  },
  {
    regex: /require\s*\(\s*['"]cluster['"]\s*\)/,
    label: 'cluster module',
    severity: 'LOW',
    riskLevel: 3,
    description: 'Imports the cluster module, enabling child process forking.',
    impact: 'Can be used to fork additional processes, potentially for resource exhaustion or hiding malicious children.',
    remediation: 'Ensure cluster is used for legitimate load balancing purposes only.',
  },
  {
    regex: /require\s*\(\s*['"]dgram['"]\s*\)/,
    label: 'dgram (raw UDP) module',
    severity: 'MEDIUM',
    riskLevel: 6,
    description: 'Imports the dgram module for raw UDP socket communication.',
    impact: 'Raw UDP access enables DNS tunneling, data exfiltration over non-standard protocols, and communication with C2 servers.',
    remediation: 'Avoid raw UDP sockets unless required for legitimate network services. Audit all UDP communication.',
  },
  {
    regex: /require\s*\(\s*['"]net['"]\s*\)/,
    label: 'net (raw TCP) module',
    severity: 'MEDIUM',
    riskLevel: 6,
    description: 'Imports the net module for raw TCP socket communication.',
    impact: 'Raw TCP access enables establishing arbitrary network connections, creating backdoor servers, or tunneling traffic.',
    remediation: 'Use higher-level HTTP libraries instead of raw net sockets. Audit all TCP connections.',
  },
  {
    regex: /require\s*\(\s*['"]child_process['"]\s*\)/,
    label: 'child_process module',
    severity: 'MEDIUM',
    riskLevel: 4,
    description: 'Imports the child_process module for system command execution.',
    impact: 'Can execute arbitrary system commands. Combined with user input, enables full RCE.',
    remediation: 'Avoid child_process. If required, sanitize all inputs and use execFile() instead of exec().',
  },
];

export function detect(filename: string, patch: string): ForensicFinding[] {
  const findings: ForensicFinding[] = [];
  const lines = patch.split('\n');
  let currentLine = 0;

  for (const line of lines) {
    if (line.startsWith('@@')) {
      const match = line.match(/\+(\d+)/);
      if (match) currentLine = parseInt(match[1]) - 1;
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++')) {
      currentLine++;
      const code = line.substring(1).trim();
      if (!code) continue;

      for (const mod of MODULES) {
        if (mod.regex.test(code)) {
          findings.push({
            type: 'ENHANCED_SUSPICIOUS_IMPORT',
            severity: mod.severity,
            riskLevel: mod.riskLevel,
            message: 'Suspicious module import: ' + mod.label,
            description: mod.description,
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            impact: mod.impact,
            remediation: mod.remediation,
            evidence: mod.label,
            source_engine: 'REGEX',
            context: 'PRODUCTION',
          });
        }
      }
    } else if (!line.startsWith('-')) {
      currentLine++;
    }
  }

  return findings;
}
