import type { ForensicFinding } from '@/types';

interface FSPattern {
  regex: RegExp;
  label: string;
  riskLevel: number;
  description: string;
  impact: string;
  remediation: string;
}

const PATTERNS: FSPattern[] = [
  {
    regex: /\.readFileSync\s*\(/,
    label: 'Synchronous file read',
    riskLevel: 5,
    description: 'Synchronous file read operation detected.',
    impact: 'Can read arbitrary files from the server filesystem, potentially exposing secrets, configuration, or source code.',
    remediation: 'Validate file paths and use access controls. Avoid reading sensitive files like /etc/passwd.',
  },
  {
    regex: /\.writeFileSync\s*\(/,
    label: 'Synchronous file write',
    riskLevel: 6,
    description: 'Synchronous file write operation detected.',
    impact: 'Can overwrite critical files, plant backdoors, or modify application behavior.',
    remediation: 'Restrict write permissions. Validate file paths and content before writing.',
  },
  {
    regex: /\.unlinkSync\s*\(/,
    label: 'Synchronous file deletion',
    riskLevel: 6,
    description: 'Synchronous file deletion operation detected.',
    impact: 'Can delete critical system files, logs, or evidence of malicious activity.',
    remediation: 'Restrict deletion operations. Maintain audit logs of all file deletions.',
  },
  {
    regex: /\.readdirSync\s*\(/,
    label: 'Synchronous directory listing',
    riskLevel: 4,
    description: 'Synchronous directory listing operation detected.',
    impact: 'Enumerating directories can reveal application structure and sensitive files.',
    remediation: 'Restrict directory listing to necessary paths only.',
  },
  {
    regex: /\.appendFileSync\s*\(/,
    label: 'Synchronous file append',
    riskLevel: 5,
    description: 'Synchronous file append operation detected.',
    impact: 'Can append malicious content to existing files, including logs, configuration, or scripts.',
    remediation: 'Validate appended content and restrict write access to secure directories.',
  },
  {
    regex: /require\(['"]fs['"]\)/,
    label: 'Filesystem module import',
    riskLevel: 3,
    description: 'Filesystem (fs) module imported — capability signal.',
    impact: 'Grants ability to read, write, and manipulate the filesystem. Monitor usage patterns.',
    remediation: 'Ensure filesystem access is necessary and properly scoped.',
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

      for (const pattern of PATTERNS) {
        if (pattern.regex.test(code)) {
          findings.push({
            type: 'ENHANCED_FILESYSTEM_ACCESS',
            severity: pattern.riskLevel >= 6 ? 'HIGH' : pattern.riskLevel >= 4 ? 'MEDIUM' : 'LOW',
            riskLevel: pattern.riskLevel,
            message: 'Filesystem operation detected: ' + pattern.label,
            description: pattern.description,
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            impact: pattern.impact,
            remediation: pattern.remediation,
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
