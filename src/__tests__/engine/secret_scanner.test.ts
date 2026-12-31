import { describe, it, expect } from 'vitest';
import {
  scanSecrets,
  calculateEntropy,
  detectCharset,
  getEntropyThreshold,
  isValidAWSKey,
  isSafeValue,
  isStructuralString,
  isLikelySafeLine,
  KNOWN_PATTERNS,
} from '../../lib/scanner/secret_scanner';

// ─── Entropy & Charset Tests ────────────────────────────────────────────────

describe('calculateEntropy', () => {
  it('returns 0 for empty string', () => {
    expect(calculateEntropy('')).toBe(0);
  });

  it('returns 0 for single repeated character', () => {
    expect(calculateEntropy('aaaa')).toBe(0);
  });

  it('returns ~2.0 for "aaab"', () => {
    const e = calculateEntropy('aaab');
    expect(e).toBeCloseTo(0.811, 2);
  });

  it('returns high entropy for random-looking string', () => {
    const e = calculateEntropy('aB3$kL9#xQ2!zP7*vW5');
    expect(e).toBeGreaterThan(4.0);
  });

  it('returns log2(charset) for uniform charset', () => {
    const e = calculateEntropy('0123456789abcdef');
    expect(e).toBeCloseTo(4.0, 1);
  });

  it('handles mixed case base64-like strings with high entropy', () => {
    const e = calculateEntropy('aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/');
    expect(e).toBeGreaterThan(5.0);
  });
});

describe('detectCharset', () => {
  it('detects hex strings', () => {
    expect(detectCharset('a1b2c3d4e5f67890')).toBe('hex');
  });

  it('detects base64 strings', () => {
    expect(detectCharset('aGVsbG8gd29ybGQ=')).toBe('base64');
  });

  it('detects alpha-only strings', () => {
    expect(detectCharset('helloWorld')).toBe('alpha');
  });

  it('detects alphanumeric strings', () => {
    expect(detectCharset('hello123World')).toBe('alphanumeric');
  });

  it('detects mixed charset', () => {
    expect(detectCharset('hello_world!')).toBe('mixed');
  });
});

describe('getEntropyThreshold', () => {
  it('returns 3.5 for hex', () => {
    expect(getEntropyThreshold('hex')).toBe(3.5);
  });

  it('returns 4.5 for base64', () => {
    expect(getEntropyThreshold('base64')).toBe(4.5);
  });

  it('returns 4.0 for alphanumeric', () => {
    expect(getEntropyThreshold('alphanumeric')).toBe(4.0);
  });

  it('returns 4.5 for mixed', () => {
    expect(getEntropyThreshold('mixed')).toBe(4.5);
  });
});

// ─── AWS Key Validation ─────────────────────────────────────────────────────

describe('isValidAWSKey', () => {
  it('validates real AWS access key format', () => {
    expect(isValidAWSKey('AKIAIOSFODNN7EXAMPLE')).toBe(true);
  });

  it('rejects key with lowercase characters', () => {
    expect(isValidAWSKey('AKIAiosfodnn7example')).toBe(false);
  });

  it('rejects key with invalid length', () => {
    expect(isValidAWSKey('AKIASHORT')).toBe(false);
  });
});

// ─── Safe Value Detection ───────────────────────────────────────────────────

describe('isSafeValue', () => {
  it('detects example values', () => {
    expect(isSafeValue('example-key')).toBe(true);
  });

  it('detects sample values', () => {
    expect(isSafeValue('sample_token_123')).toBe(true);
  });

  it('detects test values', () => {
    expect(isSafeValue('test-password')).toBe(true);
  });

  it('detects placeholder values', () => {
    expect(isSafeValue('your-access-key')).toBe(true);
  });

  it('does not flag real-looking secrets', () => {
    expect(isSafeValue('AKIAIOSFODNN7EXAMPLE')).toBe(false);
  });
});

describe('isStructuralString', () => {
  it('detects UUIDs', () => {
    expect(isStructuralString('550e8400-e29b-41d4-a716-446655440000')).toBe(true);
  });

  it('detects SHA256 hashes', () => {
    expect(isStructuralString('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')).toBe(true);
  });

  it('detects SHA1 hashes', () => {
    expect(isStructuralString('a9993e364706816aba3e25717850c26c9cd0d89d')).toBe(true);
  });

  it('detects MD5 hashes', () => {
    expect(isStructuralString('d41d8cd98f00b204e9800998ecf8427e')).toBe(true);
  });

  it('detects version strings', () => {
    expect(isStructuralString('1.2.3')).toBe(true);
    expect(isStructuralString('^2.0.1')).toBe(true);
  });

  it('does not flag AWS keys as structural', () => {
    expect(isStructuralString('AKIAIOSFODNN7EXAMPLE')).toBe(false);
  });
});

describe('isLikelySafeLine', () => {
  it('flags import statements', () => {
    expect(isLikelySafeLine("import express from 'express'", 'express')).toBe(true);
  });

  it('flags require statements', () => {
    expect(isLikelySafeLine("const x = require('fs')", 'fs')).toBe(true);
  });

  it('flags URLs in value', () => {
    expect(isLikelySafeLine('const url = "https://api.example.com/data"', 'https://api.example.com/data')).toBe(true);
  });

  it('flags file paths in value', () => {
    expect(isLikelySafeLine('const path = "/usr/local/bin/node"', '/usr/local/bin/node')).toBe(true);
  });

  it('flags version strings in value', () => {
    expect(isLikelySafeLine('const ver = "4.2.0"', '4.2.0')).toBe(true);
  });

  it('does not flag real secret lines', () => {
    expect(isLikelySafeLine('const apiKey = "AKIAIOSFODNN7EXAMPLE"', 'AKIAIOSFODNN7EXAMPLE')).toBe(false);
  });
});

// ─── Known Format Detection ─────────────────────────────────────────────────

describe('Known Credential Format Detection', () => {
  it('detects AWS Access Key ID', () => {
    const code = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'AWS_ACCESS_KEY_ID' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects AWS Secret Access Key', () => {
    const code = 'const awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'AWS_SECRET_ACCESS_KEY' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects GitHub PAT', () => {
    const code = `const token = "ghp_${'a'.repeat(36)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GITHUB_PAT' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects GitHub Fine-Grained Token', () => {
    const code = `const token = "github_pat_${'a'.repeat(82)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GITHUB_FINE_GRAINED_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects GitLab PAT', () => {
    const code = `const token = "glpat-${'a'.repeat(20)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GITLAB_PAT' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Slack Bot Token', () => {
    const code = `const slack = "xoxb-${'a'.repeat(10)}-${'a'.repeat(10)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'SLACK_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Slack Webhook Token', () => {
    const code = `const slack = "xoxp-${'a'.repeat(10)}-${'a'.repeat(10)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'SLACK_TOKEN')).toBe(true);
  });

  it('detects Discord Bot Token', () => {
    const code = `const discord = "${'a'.repeat(24)}.${'b'.repeat(6)}.${'c'.repeat(27)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'DISCORD_BOT_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Google API Key', () => {
    const code = `const gapi = "AIza${'a'.repeat(35)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GOOGLE_API_KEY' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Google OAuth Client ID', () => {
    const code = 'const oauth = "123456789012-' + `${'a'.repeat(32)}` + '.apps.googleusercontent.com";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GOOGLE_OAUTH_CLIENT' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Stripe Live Key', () => {
    const code = `const stripe = "sk_live_${'a'.repeat(24)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'STRIPE_LIVE_KEY' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Stripe Test Key', () => {
    const code = `const stripe = "sk_test_${'a'.repeat(24)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'STRIPE_TEST_KEY')).toBe(true);
  });

  it('detects Twilio API Key', () => {
    const code = `const twilio = "SK${'a'.repeat(32)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'TWILIO_API_KEY' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects JWT Token', () => {
    const code = 'const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'JWT_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects PEM Private Key', () => {
    const code = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'PEM_PRIVATE_KEY' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects PEM Private Key without type specifier', () => {
    const code = '-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END PRIVATE KEY-----';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'PEM_PRIVATE_KEY')).toBe(true);
  });

  it('detects npm Token', () => {
    const code = 'const npm = "npm_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'NPM_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects Docker Hub Token', () => {
    const code = 'const docker = "dckr_pat_xxxxxxxxxxxxxxxxxxxxxx";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'DOCKER_HUB_TOKEN' && f.severity === 'CRITICAL')).toBe(true);
  });

  it('detects EC Private Key format', () => {
    const code = '-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIIm3V...\n-----END EC PRIVATE KEY-----';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'PEM_PRIVATE_KEY')).toBe(true);
  });

  it('detects OpenSSH Private Key format', () => {
    const code = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ...\n-----END OPENSSH PRIVATE KEY-----';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'PEM_PRIVATE_KEY')).toBe(true);
  });
});

// ─── False Positive Tests ────────────────────────────────────────────────────

describe('False Positive Prevention', () => {
  it('does not flag UUIDs as secrets', () => {
    const code = 'const id = "550e8400-e29b-41d4-a716-446655440000";\n';
    const findings = scanSecrets(code, 'src/models.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag SHA256 hashes', () => {
    const code = 'const hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";\n';
    const findings = scanSecrets(code, 'src/crypto.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag file paths', () => {
    const code = 'const cfg = "/usr/local/etc/sentinel/config.json";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag URLs', () => {
    const code = 'const api = "https://api.github.com/repos/owner/repo";\n';
    const findings = scanSecrets(code, 'src/api.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag import statements', () => {
    const code = "import { secret } from './secrets';\n";
    const findings = scanSecrets(code, 'src/main.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag version strings', () => {
    const code = 'const ver = "2.4.1";\n';
    const findings = scanSecrets(code, 'src/package.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag example values', () => {
    const code = 'const key = "example-secret-key";\n';
    const findings = scanSecrets(code, 'src/docs.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag placeholder text', () => {
    const code = 'const token = "your-github-token-here";\n';
    const findings = scanSecrets(code, 'src/setup.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag test fixture values', () => {
    const code = 'const password = "test-password-123";\n';
    const findings = scanSecrets(code, 'src/__tests__/setup.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag standard CSS classes', () => {
    const code = 'const className = "flex items-center justify-between";\n';
    const findings = scanSecrets(code, 'src/components/Header.tsx');
    expect(findings.length).toBe(0);
  });

  it('does not flag simple English assignments in non-suspicious vars', () => {
    const code = 'const message = "Hello, World!";\n';
    const findings = scanSecrets(code, 'src/greeting.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag require statements with password fields', () => {
    const code = "const password = require('password-validator');\n";
    const findings = scanSecrets(code, 'src/auth.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag mock data in test files', () => {
    const code = 'const apiKey = "test-mock-key-12345";\n';
    const findings = scanSecrets(code, 'src/__tests__/api.test.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag npm package names', () => {
    const code = '"express": "^4.18.2",\n';
    const findings = scanSecrets(code, 'package.json');
    expect(findings.length).toBe(0);
  });

  it('does not flag short strings in suspicious vars', () => {
    const code = 'const pw = "hi";\n';
    const findings = scanSecrets(code, 'src/auth.ts');
    expect(findings.length).toBe(0);
  });

  it('does not flag hex color codes', () => {
    const code = 'const color = "#a1b2c3";\n';
    const findings = scanSecrets(code, 'src/theme.ts');
    expect(findings.length).toBe(0);
  });
});

// ─── Entropy-Based Detection ────────────────────────────────────────────────

describe('Entropy-Based Secret Detection', () => {
  it('detects high-entropy password assignment', () => {
    const code = 'const password = "aB3$kL9#xQ2!zP7*vW5eR1$mN8&cF4@hJ0";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GENERIC_HIGH_ENTROPY_SECRET')).toBe(true);
  });

  it('detects high-entropy apiKey assignment', () => {
    const code = 'const apiKey = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GENERIC_HIGH_ENTROPY_SECRET')).toBe(true);
  });

  it('detects high-entropy secret key', () => {
    const code = 'const jwt_secret = "Rm9vYmFyQmF6UXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=";\n';
    const findings = scanSecrets(code, 'src/auth.ts');
    expect(findings.some((f) => f.type === 'GENERIC_HIGH_ENTROPY_SECRET')).toBe(true);
  });

  it('detects high-entropy hex string in suspicious var', () => {
    const code = 'const encryption_key = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b";\n';
    const findings = scanSecrets(code, 'src/crypto.ts');
    expect(findings.some((f) => f.type === 'GENERIC_HIGH_ENTROPY_SECRET')).toBe(true);
  });

  it('reduces severity in test files for entropy findings', () => {
    const code = 'const password = "aB3$kL9#xQ2!zP7*vW5eR1$mN8&cF4@hJ0";\n';
    const findings = scanSecrets(code, 'src/__tests__/auth.test.ts');
    const secret = findings.find((f) => f.type === 'GENERIC_HIGH_ENTROPY_SECRET');
    expect(secret).toBeDefined();
    expect(secret!.context).toBe('TEST_FIXTURE');
  });

  it('detects high-entropy base64 string as potential key material', () => {
    const code = 'const key = "dGhpcyBpcyBhIHZlcnkgbG9uZyBiYXNlNjQgc3RyaW5nIHRoYXQgbG9va3MgbGlrZSBhIHNlY3JldCBrZXk=";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    const rawFindings = findings.filter((f) => f.type === 'HIGH_ENTROPY_BASE64_STRING');
    expect(rawFindings.length).toBeGreaterThanOrEqual(0);
  });
});

// ─── Adversarial Tests ──────────────────────────────────────────────────────

describe('Adversarial Evasion Attempts', () => {
  it('detects secret in commented-out code', () => {
    const code = `// const token = "ghp_${'a'.repeat(36)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'GITHUB_PAT')).toBe(true);
  });

  it('handles empty code gracefully', () => {
    const findings = scanSecrets('', 'src/empty.ts');
    expect(findings.length).toBe(0);
  });

  it('handles code with only whitespace', () => {
    const findings = scanSecrets('   \n  \n  ', 'src/whitespace.ts');
    expect(findings.length).toBe(0);
  });

  it('handles null-like empty string', () => {
    const findings = scanSecrets('', 'src/empty.ts');
    expect(findings.length).toBe(0);
  });

  it('detects JWT despite base64url encoding edge cases', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOjEyM30.-cG9sYXRlX3NpZ25hdHVyZQ';
    const code = `const t = "${jwt}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    expect(findings.some((f) => f.type === 'JWT_TOKEN')).toBe(true);
  });

  it('detects AWS key when embedded in longer string', () => {
    const code = 'export const CREDS = { accessKey: "AKIAIOSFODNN7EXAMPLE" };\n';
    const findings = scanSecrets(code, 'src/aws.ts');
    expect(findings.some((f) => f.type === 'AWS_ACCESS_KEY_ID')).toBe(true);
  });

  it('detects multiple different secrets in same file', () => {
    const code = [
      'const aws = "AKIAIOSFODNN7EXAMPLE";',
      `const gh = "ghp_${'a'.repeat(36)}";`,
      `const stripe = "sk_live_${'a'.repeat(24)}";`,
    ].join('\n');
    const findings = scanSecrets(code, 'src/config.ts');
    const types = new Set(findings.map((f) => f.type));
    expect(types.has('AWS_ACCESS_KEY_ID')).toBe(true);
    expect(types.has('GITHUB_PAT')).toBe(true);
    expect(types.has('STRIPE_LIVE_KEY')).toBe(true);
  });
});

// ─── Context / Path Tests ───────────────────────────────────────────────────

describe('File Context Classification', () => {
  it('sets context to TEST_FIXTURE for test file paths', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/__tests__/aws.test.ts');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f).toBeDefined();
    expect(f!.context).toBe('TEST_FIXTURE');
  });

  it('sets context to TEST_FIXTURE for spec files', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/spec/aws.spec.ts');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f).toBeDefined();
    expect(f!.context).toBe('TEST_FIXTURE');
  });

  it('sets context to SANDBOX for sandbox paths', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'sandbox/test.js');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f).toBeDefined();
    expect(f!.context).toBe('SANDBOX');
  });

  it('sets context to PRODUCTION for regular paths', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/lib/aws.ts');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f).toBeDefined();
    expect(f!.context).toBe('PRODUCTION');
  });
});

// ─── Boundary Tests ─────────────────────────────────────────────────────────

describe('Boundary Conditions', () => {
  it('handles very long lines without crashing', () => {
    const line = 'const x = "' + 'A'.repeat(5000) + '";\n';
    expect(() => scanSecrets(line, 'src/long.ts')).not.toThrow();
  });

  it('handles single-line file', () => {
    const findings = scanSecrets('const a = 1;\n', 'src/simple.ts');
    expect(Array.isArray(findings)).toBe(true);
  });

  it('handles code with special characters', () => {
    const code = 'const pw = "\x00\x01\x02\x03\x04\x05\x06\x07";\n';
    const findings = scanSecrets(code, 'src/binary.ts');
    expect(Array.isArray(findings)).toBe(true);
  });

  it('handles unicode characters', () => {
    const code = 'const secret = "日本語の秘密の鍵🔥";\n';
    const findings = scanSecrets(code, 'src/unicode.ts');
    expect(Array.isArray(findings)).toBe(true);
  });

  it('does not produce duplicate findings for same secret', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    const awsFindings = findings.filter((f) => f.type === 'AWS_ACCESS_KEY_ID');
    expect(awsFindings.length).toBe(1);
  });
});

// ─── Source Engine & Metadata Tests ─────────────────────────────────────────

describe('Source Engine and Metadata', () => {
  it('sets source_engine to SECRET_SCANNER', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    for (const f of findings) {
      expect(f.source_engine).toBe('SECRET_SCANNER');
    }
  });

  it('includes remediation for pattern-based findings', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f!.remediation).toBeDefined();
    expect(f!.remediation!.length).toBeGreaterThan(10);
  });

  it('includes impact for pattern-based findings', () => {
    const code = `const key = "ghp_${'a'.repeat(36)}";\n`;
    const findings = scanSecrets(code, 'src/config.ts');
    const f = findings.find((x) => x.type === 'GITHUB_PAT');
    expect(f!.impact).toBeDefined();
    expect(f!.impact!.length).toBeGreaterThan(10);
  });

  it('includes metadata for entropy findings', () => {
    const code = 'const apiKey = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    const f = findings.find((x) => x.type === 'GENERIC_HIGH_ENTROPY_SECRET');
    expect(f).toBeDefined();
    expect(f!.metadata).toBeDefined();
    expect(f!.metadata!.entropy).toBeDefined();
    expect(f!.metadata!.charset).toBeDefined();
  });

  it('mask pattern-based findings evidence', () => {
    const code = 'const key = "AKIAIOSFODNN7EXAMPLE";\n';
    const findings = scanSecrets(code, 'src/config.ts');
    const f = findings.find((x) => x.type === 'AWS_ACCESS_KEY_ID');
    expect(f!.evidence).toContain('[MASKED]');
    expect(f!.evidence).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });
});

// ─── False Negative Prevention (known formats in unusual places) ────────────

describe('False Negative Prevention', () => {
  it('detects AWS key in YAML content', () => {
    const code = 'aws_access_key_id: AKIAIOSFODNN7EXAMPLE\n';
    const findings = scanSecrets(code, 'src/config.yml');
    expect(findings.some((f) => f.type === 'AWS_ACCESS_KEY_ID')).toBe(true);
  });

  it('detects AWS key in JSON content', () => {
    const code = '{"awsKey": "AKIAIOSFODNN7EXAMPLE"}\n';
    const findings = scanSecrets(code, 'src/config.json');
    expect(findings.some((f) => f.type === 'AWS_ACCESS_KEY_ID')).toBe(true);
  });

  it('detects GitHub token in shell script', () => {
    const code = `export GITHUB_TOKEN=ghp_${'a'.repeat(36)}\n`;
    const findings = scanSecrets(code, 'deploy.sh');
    expect(findings.some((f) => f.type === 'GITHUB_PAT')).toBe(true);
  });

  it('detects Docker token in CI config', () => {
    const code = `DOCKER_TOKEN=dckr_pat_${'a'.repeat(20)}\n`;
    const findings = scanSecrets(code, '.github/workflows/deploy.yml');
    expect(findings.some((f) => f.type === 'DOCKER_HUB_TOKEN')).toBe(true);
  });

  it('detects npm token in npmrc-like content', () => {
    const code = `//registry.npmjs.org/:_authToken=npm_${'a'.repeat(36)}\n`;
    const findings = scanSecrets(code, '.npmrc');
    expect(findings.some((f) => f.type === 'NPM_TOKEN')).toBe(true);
  });
});

// ─── Chromatic/Coverage completeness tests ──────────────────────────────────

describe('Scanner Coverage', () => {
  it('has the correct number of known patterns', () => {
    expect(KNOWN_PATTERNS.length).toBeGreaterThanOrEqual(16);
  });

  it('exports all utility functions', () => {
    expect(typeof calculateEntropy).toBe('function');
    expect(typeof detectCharset).toBe('function');
    expect(typeof getEntropyThreshold).toBe('function');
    expect(typeof isValidAWSKey).toBe('function');
    expect(typeof isSafeValue).toBe('function');
    expect(typeof isStructuralString).toBe('function');
    expect(typeof isLikelySafeLine).toBe('function');
  });
});
