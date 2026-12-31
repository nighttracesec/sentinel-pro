import type { ForensicFinding } from '@/types';

export function detect(filename: string, patch: string): ForensicFinding[] {
  if (!filename.startsWith('.github/workflows/')) {
    return [];
  }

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

      // pull_request_target trigger
      if (code.includes('pull_request_target')) {
        findings.push({
          type: 'ENHANCED_PR_TARGET_TRIGGER',
          severity: 'CRITICAL',
          riskLevel: 10,
          message: 'pull_request_target workflow trigger detected — critical supply chain risk.',
          description: 'The pull_request_target trigger runs with full CI/CD privileges from the target repository. It is the number one vector for supply chain attacks (used in tj-actions, Ultralytics, and other high-profile compromises).',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          impact: 'An attacker can exfiltrate CI/CD secrets, modify build artifacts, or poison the software supply chain.',
          remediation: 'Use pull_request instead. If pull_request_target is absolutely required, checkout the PR head SHA explicitly and avoid using actions that process PR-controlled code.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // write-all permissions
      if (code.includes('write-all') || (code.includes('contents:') && code.includes('write'))) {
        findings.push({
          type: 'ENHANCED_EXCESSIVE_PERMISSIONS',
          severity: 'HIGH',
          riskLevel: 8,
          message: 'Excessive CI/CD permissions — workflow has write access.',
          description: 'write-all or contents:write permissions give the workflow unnecessary write access. This can be abused by compromised actions to modify repository contents.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          impact: 'A compromised action with write permissions can push malicious code, modify releases, or tamper with CI/CD configuration.',
          remediation: 'Use read-only permissions where possible. Explicitly list only required permissions instead of using write-all.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // Mutable action tags (not pinned to commit SHA)
      const actionRefRegex = /uses:\s+([a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+)@(v?\d+(?:\.\d+)?(?:\.\d+)?|[a-zA-Z]+)$/gm;
      let m;
      while ((m = actionRefRegex.exec(code)) !== null) {
        const action = m[1];
        const ref = m[2];
        if (/^v?\d+$/.test(ref) || /^[a-zA-Z]+$/.test(ref)) {
          findings.push({
            type: 'ENHANCED_MUTABLE_ACTION_REF',
            severity: 'MEDIUM',
            riskLevel: 4,
            message: 'GitHub Action pinned to mutable tag (' + ref + ') — supply chain risk.',
            description: action + '@' + ref + ' uses a mutable tag. Tags can be force-pushed to point to different code, enabling supply chain attacks.',
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            impact: 'A compromised action version can execute arbitrary code in the CI/CD pipeline with the workflow permissions.',
            remediation: 'Pin to a specific commit SHA: uses: ' + action + '@<full-commit-sha>',
            source_engine: 'REGEX',
            context: 'PRODUCTION',
          });
        }
      }

      // Secrets in environment
      if (code.includes('${{ secrets.') && code.includes('env:') || code.includes('env:')) {
        const secretMatch = code.match(/\${{ secrets\.([^ ]+) }}/);
        if (secretMatch) {
          findings.push({
            type: 'ENHANCED_SECRET_IN_ENV',
            severity: 'HIGH',
            riskLevel: 8,
            message: 'Secret exposed in CI environment — ' + secretMatch[1],
            description: 'A GitHub secret is passed to the CI environment. Malicious actions or steps in the workflow can exfiltrate it.',
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            evidence: '${{ secrets.' + secretMatch[1] + ' }}',
            impact: 'CI/CD secrets exposed to all actions in the workflow. A compromised action can steal them.',
            remediation: 'Limit secret exposure to only the steps that need them. Avoid passing secrets to the general environment.',
            source_engine: 'REGEX',
            context: 'PRODUCTION',
          });
        }
      }

      // Script injection in run: with dynamic content
      if (/run:\s*(?:.*require\(['"]fs['"]\)|.*exec|.*child_process|.*curl|.*wget)/.test(code)) {
        findings.push({
          type: 'ENHANCED_WORKFLOW_SCRIPT_INJECTION',
          severity: 'HIGH',
          riskLevel: 8,
          message: 'Script injection risk in CI workflow step.',
          description: 'CI workflow step executes dynamic code from external sources, creating an RCE vector in the build pipeline.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          impact: 'An attacker can execute arbitrary commands in the CI/CD runner by controlling the external content source.',
          remediation: 'Avoid dynamic code execution in CI steps. Pin scripts to specific versions and validate inputs.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }
    } else if (!line.startsWith('-')) {
      currentLine++;
    }
  }

  return findings;
}
