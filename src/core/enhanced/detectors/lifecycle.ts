import type { ForensicFinding } from '@/types';

const LIFECYCLE_HOOKS = ['preinstall', 'install', 'postinstall', 'prebuild', 'build', 'postbuild', 'prestart', 'start', 'poststart', 'prepublish', 'prepare'];

interface LifecycleMatch {
  hook: string;
  command: string;
  line: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  riskLevel: number;
  reason: string;
}

function classifyLifecycleCommand(hook: string, command: string): { severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'; riskLevel: number; reason: string; impact: string; remediation: string } {
  const lower = command.toLowerCase();

  if (lower.includes('curl') && (lower.includes('| bash') || lower.includes('| sh') || lower.includes('| zsh') || lower.includes('| fish'))) {
    return {
      severity: 'CRITICAL',
      riskLevel: 10,
      reason: 'Remote download-and-execute via shell pipe in lifecycle hook — classic supply chain attack vector.',
      impact: 'Executes arbitrary code from the internet during package install. The remote server controls what runs.',
      remediation: 'Remove remote execution from lifecycle scripts. Fetch and verify packages through official channels.',
    };
  }

  if (lower.includes('wget') && (lower.includes('| bash') || lower.includes('| sh') || lower.includes('-O-') || lower.includes('-qO-'))) {
    return {
      severity: 'CRITICAL',
      riskLevel: 10,
      reason: 'Remote download-and-execute via wget pipe in lifecycle hook.',
      impact: 'Executes arbitrary code from the internet during package install.',
      remediation: 'Remove remote execution from lifecycle scripts. Pin and verify all dependencies.',
    };
  }

  if (lower.includes('curl') || lower.includes('wget') || lower.includes('fetch')) {
    return {
      severity: 'HIGH',
      riskLevel: 7,
      reason: 'Remote network request in lifecycle hook — potential download or exfiltration.',
      impact: 'Can exfiltrate environment data or download additional payloads during build/install.',
      remediation: 'Avoid network calls in lifecycle scripts. Pin all dependencies.',
    };
  }

  if (lower.includes('node ') || lower.startsWith('node ')) {
    return {
      severity: 'MEDIUM',
      riskLevel: 5,
      reason: 'Custom Node.js script execution in lifecycle hook.',
      impact: 'Can execute arbitrary logic during install or build. Verify the script is benign.',
      remediation: 'Review the script referenced in the lifecycle hook. Ensure it performs only necessary operations.',
    };
  }

  if (lower.includes('child_process') || lower.includes('execSync') || lower.includes('.exec(') || lower.includes('.spawn(')) {
    return {
      severity: 'MEDIUM',
      riskLevel: 6,
      reason: 'Inline shell execution in lifecycle script.',
      impact: 'Executes system commands directly from the hook definition, bypassing script file review.',
      remediation: 'Move logic to a dedicated script file and reference it by name for easier review.',
    };
  }

  return {
    severity: 'MEDIUM',
    riskLevel: 2,
    reason: 'Custom command in lifecycle hook.',
    impact: 'May execute unintended operations during install or build.',
    remediation: 'Review lifecycle hook commands.',
  };
}

export function detect(filename: string, patch: string): ForensicFinding[] {
  if (!filename.endsWith('package.json') && !filename.endsWith('package-lock.json')) {
    return [];
  }

  const findings: ForensicFinding[] = [];
  const lines = patch.split('\n');
  let currentLine = 0;
  let currentHook: string | null = null;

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

      const hookMatch = code.match(/["']\s*(preinstall|install|postinstall|prebuild|build|postbuild|prestart|start|poststart|prepublish|prepare)\s*["']\s*:/);
      if (hookMatch) {
        currentHook = hookMatch[1];
        const cmdMatch = code.match(/:\s*["'](.+)["']\s*,?\s*$/);
        if (cmdMatch) {
          const command = cmdMatch[1];
          const classified = classifyLifecycleCommand(currentHook!, command);

          findings.push({
            type: 'ENHANCED_LIFECYCLE_HOOK',
            severity: classified.severity,
            riskLevel: classified.riskLevel,
            message: currentHook! + ' lifecycle hook detected — ' + classified.reason,
            description: classified.reason + ' Command: ' + command.substring(0, 100),
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            impact: classified.impact,
            remediation: classified.remediation,
            source_engine: 'REGEX',
            context: 'PRODUCTION',
          });
        }
      }

      if (currentHook && code.includes('"')) {
        currentHook = null;
      }
    } else if (!line.startsWith('-')) {
      currentLine++;
    }
  }

  return findings;
}
