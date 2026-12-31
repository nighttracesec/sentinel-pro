/**
 * Test secret patterns with explicit examples
 */
import { detect } from '@/core/enhanced/detectors/secret_patterns';

const TEST_PATCHES: Array<{ label: string; patch: string; expected: string[] }> = [
  {
    label: 'GitHub PAT (ghp_)',
    patch: '+ const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";',
    expected: ['ENHANCED_GITHUB_TOKEN'],
  },
  {
    label: 'GitHub fine-grained PAT',
    patch: '+ const token = "github_pat_abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmno";',
    expected: ['ENHANCED_GITHUB_TOKEN'],
  },
  {
    label: 'AWS Access Key',
    patch: '+ AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
    expected: ['ENHANCED_AWS_ACCESS_KEY_ID'],
  },
  {
    label: 'AWS Secret Key',
    patch: '+ AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
    expected: ['ENHANCED_AWS_SECRET_KEY'],
  },
  {
    label: 'Stripe live key',
    patch: '+ const stripeKey = "' + 'sk_' + 'live_' + 'abcdefghijklmnopqrstuvwxyz0123456789"',
    expected: ['ENHANCED_STRIPE_KEY'],
  },
  {
    label: 'SendGrid key',
    patch: '+ const sg = "SG.abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01"',
    expected: ['ENHANCED_SENDGRID_KEY'],
  },
  {
    label: 'Slack token',
    patch: '+ const slack = "' + 'xox' + 'b-123456789012-1234567890123-abcdefghijklmnopqrstuvwxyz"',
    expected: ['ENHANCED_SLACK_TOKEN'],
  },
  {
    label: 'JWT secret',
    patch: '+ const jwt = { secret: "mySuperSecretJWTKeyForSigning512" }',
    expected: ['ENHANCED_JWT_SECRET'],
  },
  {
    label: 'SSH private key',
    patch: '+ const key = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA..."',
    expected: ['ENHANCED_SSH_PRIVATE_KEY'],
  },
  {
    label: 'API key assignment',
    patch: '+ const API_KEY = "sk-abcdefghijklmnopqrstuvwxyz0123456789"',
    expected: ['ENHANCED_API_KEY'],
  },
  {
    label: 'Hardcoded password',
    patch: '+ const password = "P@ssw0rd!2024Secure"',
    expected: ['ENHANCED_HARDCODED_PASSWORD'],
  },
  {
    label: 'Hardcoded token',
    patch: '+ const token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"',
    expected: ['ENHANCED_HARDCODED_TOKEN'],
  },
  {
    label: 'Darknet address',
    patch: '+ const url = "http://darknetmarket.onion/abc123"',
    expected: ['ENHANCED_DARKNET_ADDRESS'],
  },
];

let passed = 0;
let failed = 0;

for (const test of TEST_PATCHES) {
  const results = detect('test.js', test.patch);
  const types = results.map(r => r.type);
  const missing = test.expected.filter(e => !types.includes(e));
  const unexpected = types.filter(t => !test.expected.includes(t));
  
  if (missing.length === 0 && unexpected.length === 0) {
    passed++;
  } else {
    failed++;
    console.log(`FAIL: ${test.label}`);
    if (missing.length > 0) console.log(`  Missing: ${missing.join(', ')}`);
    if (unexpected.length > 0) console.log(`  Unexpected: ${unexpected.join(', ')}`);
    console.log(`  Got: ${types.join(', ')}`);
  }
}

console.log(`\n${passed}/${TEST_PATCHES.length} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
