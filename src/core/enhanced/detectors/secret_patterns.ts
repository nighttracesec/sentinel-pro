import type { ForensicFinding } from '@/types';

interface PatternRule {
  regex: RegExp;
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  description: string;
  impact: string;
  remediation: string;
}

const PATTERNS: PatternRule[] = [
  {
    regex: /gh[opsu]_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z]{22,}/,
    type: 'ENHANCED_GITHUB_TOKEN',
    severity: 'CRITICAL',
    description: 'GitHub personal access token exposed in code.',
    impact: 'Full access to GitHub repositories. Can push code, modify CI/CD, access secrets.',
    remediation: 'Revoke token at github.com/settings/tokens. Use GitHub Secrets instead.',
  },
  {
    regex: /AKIA[0-9A-Z]{16}/,
    type: 'ENHANCED_AWS_ACCESS_KEY_ID',
    severity: 'CRITICAL',
    description: 'AWS Access Key ID exposed in plain text.',
    impact: 'An attacker can use this key to access AWS resources, potentially leading to data breach or resource hijacking.',
    remediation: 'Rotate the key in AWS IAM console. Use IAM roles or AWS Secrets Manager.',
  },
  {
    regex: /(?:AWS|aws)_SECRET_ACCESS_KEY\s*[=:]\s*['\"]?[A-Za-z0-9\/+=]{40}['\"]?/,
    type: 'ENHANCED_AWS_SECRET_KEY',
    severity: 'CRITICAL',
    description: 'AWS Secret Access Key exposed in plain text.',
    impact: 'Combined with Access Key ID, provides full API access to AWS services.',
    remediation: 'Rotate immediately in AWS IAM. Never hardcode secret keys in source code.',
  },
  {
    regex: /sk_live_[0-9a-zA-Z]{24,}|pk_live_[0-9a-zA-Z]{24,}/,
    type: 'ENHANCED_STRIPE_KEY',
    severity: 'CRITICAL',
    description: 'Stripe live API key exposed in source code.',
    impact: 'Live Stripe keys can process real payments, access customer data, and modify subscription data.',
    remediation: 'Rotate key in Stripe dashboard. Use Stripe CLI or environment variables for key management.',
  },
  {
    regex: /SG\.[A-Za-z0-9_-]{40,}/,
    type: 'ENHANCED_SENDGRID_KEY',
    severity: 'CRITICAL',
    description: 'SendGrid API key exposed in source code.',
    impact: 'Can send emails on your behalf, access email analytics, and manage templates.',
    remediation: 'Rotate key in SendGrid dashboard. Store in environment variables or secrets manager.',
  },
  {
    regex: /-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY-----/,
    type: 'ENHANCED_SSH_PRIVATE_KEY',
    severity: 'CRITICAL',
    description: 'Private cryptographic key exposed in plain text.',
    impact: 'Full access to any systems or services protected by this key. Complete compromise of identity.',
    remediation: 'Revoke and reissue the key immediately. Never store private keys in version control.',
  },
  {
    regex: /xox[abp]\-[0-9a-zA-Z]{10,}/,
    type: 'ENHANCED_SLACK_TOKEN',
    severity: 'CRITICAL',
    description: 'Slack API token exposed in source code.',
    impact: 'Access to Slack workspace messages, channels, user data, and administrative functions.',
    remediation: 'Revoke token in Slack API dashboard. Use Slack manifest with OAuth for apps.',
  },
  {
    regex: /(?:JWT|jwt)[\s_]*?(?:SECRET|KEY|TOKEN|secret|key|token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-\.]{16,}['\"]?/,
    type: 'ENHANCED_JWT_SECRET',
    severity: 'HIGH',
    description: 'JWT secret or signing key exposed in source code.',
    impact: 'Can forge authentication tokens, impersonate users, and bypass authorization.',
    remediation: 'Rotate the JWT secret. Use environment variables or a secrets vault.',
  },
  {
    regex: /(?:DB_|db_)?(?:PASSWORD|PASS|PWD)\s*[=:]\s*['\"]?[A-Za-z0-9!@#$%^&*()_+\-]{8,}['\"]?/,
    type: 'ENHANCED_DB_PASSWORD',
    severity: 'HIGH',
    description: 'Database password exposed in configuration.',
    impact: 'Direct access to database. Can read, modify, or delete all data.',
    remediation: 'Rotate database credentials. Use environment variables or a secrets manager.',
  },
  {
    regex: /(?:ENCRYPTION|encryption)_?(?:KEY|key|SECRET|secret)\s*[=:]\s*['\"]?[A-Za-z0-9\/+=\-:]{8,}['\"]?/,
    type: 'ENHANCED_ENCRYPTION_KEY',
    severity: 'HIGH',
    description: 'Encryption key exposed in plain text.',
    impact: 'Can decrypt sensitive data protected by this key.',
    remediation: 'Rotate encryption key. Store in a hardware security module or key management service.',
  },
  {
    regex: /(?:api|API|apikey|API_KEY|api_key)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?/,
    type: 'ENHANCED_API_KEY',
    severity: 'HIGH',
    description: 'Generic API key or token exposed in source code.',
    impact: 'Access to the associated service with the permissions granted to that key.',
    remediation: 'Revoke and rotate the API key. Use environment variables or secrets service.',
  },
  {
    regex: /(?:https?:\/\/)?[a-zA-Z0-9_-]+\.(?:onion|tor)\b/,
    type: 'ENHANCED_DARKNET_ADDRESS',
    severity: 'HIGH',
    description: 'Darknet (.onion) address referenced in code.',
    impact: 'Indicates communication with anonymous darknet services, potentially for exfiltration or C2.',
    remediation: 'Verify the necessity of darknet references. Remove if not explicitly required.',
  },
  {
    regex: /(?:password|passwd|pwd|contraseña)\s*[=:]\s*['\"]?[A-Za-z0-9!@#$%^&*()_+\-]{6,}['\"]?/i,
    type: 'ENHANCED_HARDCODED_PASSWORD',
    severity: 'HIGH',
    description: 'Hardcoded password detected in source code.',
    impact: 'Anyone with repository access can extract credentials for external systems.',
    remediation: 'Remove hardcoded password. Use environment variables or a secrets vault.',
  },
  {
    regex: /(?:token|Token|TOKEN)\s*[=:]\s*['\"]?[A-Za-z0-9_\-\.]{16,}['\"]?/,
    type: 'ENHANCED_HARDCODED_TOKEN',
    severity: 'HIGH',
    description: 'Hardcoded authentication token detected.',
    impact: 'Token can be used to authenticate against external services without authorization.',
    remediation: 'Replace with environment variable or short-lived credential via identity provider.',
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
        const matches = code.match(pattern.regex);
        if (matches) {
          findings.push({
            type: pattern.type,
            severity: pattern.severity,
            riskLevel: pattern.severity === 'CRITICAL' ? 9 : 7,
            message: pattern.description,
            description: pattern.description,
            _file: filename,
            line_number: currentLine,
            snippet: code.substring(0, 150),
            impact: pattern.impact,
            remediation: pattern.remediation,
            evidence: matches[0].substring(0, 80),
            source_engine: 'REGEX',
            context: 'PRODUCTION',
          });
          break;
        }
      }
    } else if (!line.startsWith('-')) {
      currentLine++;
    }
  }

  return findings;
}
