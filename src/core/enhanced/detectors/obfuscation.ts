import type { ForensicFinding } from '@/types';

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

      // Buffer.from base64 decode
      const base64Match = code.match(/Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]\s*,\s*['"]base64['"]\s*\)/);
      if (base64Match) {
        findings.push({
          type: 'ENHANCED_BASE64_DECODE',
          severity: 'HIGH',
          riskLevel: 7,
          message: 'Base64-decoded payload in code — common obfuscation technique.',
          description: 'Base64-decoding obfuscated strings is a common technique for hiding payloads, credentials, or configuration from static analysis.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          evidence: base64Match[0].substring(0, 80),
          impact: 'Obfuscated payloads can execute arbitrary code, exfiltrate data, or establish persistence without triggering simple pattern detection.',
          remediation: 'Decode and inspect the payload. Remove obfuscated code unless explicitly required for legitimate encoding purposes.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // atob decode with suspicious payload
      const atobMatch = code.match(/atob\s*\(\s*['"][A-Za-z0-9+/=]{8,}['"]\s*\)/);
      if (atobMatch) {
        findings.push({
          type: 'ENHANCED_ATOB_DECODE',
          severity: 'HIGH',
          riskLevel: 7,
          message: 'atob() decode with suspicious base64 payload.',
          description: 'Browser-based base64 decode calls with suspicious payloads can hide malicious code from static analysis.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          evidence: atobMatch[0].substring(0, 80),
          impact: 'Can decode and execute hidden JavaScript payloads at runtime.',
          remediation: 'Inspect the decoded content. Avoid dynamic decoding of opaque strings.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // Hex-escaped strings
      const hexEscaped = code.match(/['"](?:\\x[0-9a-fA-F]{2}){3,}['"]/);
      if (hexEscaped) {
        findings.push({
          type: 'ENHANCED_HEX_ENCODED',
          severity: 'HIGH',
          riskLevel: 7,
          message: 'Hex-encoded string detected — possible obfuscated payload.',
          description: 'Multiple hex-encoded escape sequences suggest obfuscated content, often used to bypass static analysis.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          evidence: hexEscaped[0].substring(0, 80),
          impact: 'Hex-encoded strings can hide malicious commands, URLs, or code from pattern-based detection.',
          remediation: 'Decode and inspect the hex content. Remove if not part of legitimate encoding.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // Unicode-escaped strings
      const unicodeEscaped = code.match(/(?:\\u[0-9a-fA-F]{4}){3,}/);
      if (unicodeEscaped) {
        findings.push({
          type: 'ENHANCED_UNICODE_ENCODED',
          severity: 'MEDIUM',
          riskLevel: 5,
          message: 'Unicode-escaped string detected — potential obfuscation.',
          description: 'Multiple Unicode escape sequences used to represent strings, potentially hiding content from reviewers.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          evidence: unicodeEscaped[0].substring(0, 80),
          impact: 'Unicode obfuscation can hide filenames, URLs, or instructions from code review.',
          remediation: 'Inspect the decoded Unicode content. Consider whether encoding is necessary.',
          source_engine: 'REGEX',
          context: 'PRODUCTION',
        });
      }

      // Array-based string obfuscation
      if (/\[['"][a-zA-Z]/.test(code) && code.includes('\\x') && /\[[^\]]*\]\s*\[/.test(code)) {
        findings.push({
          type: 'ENHANCED_ARRAY_OBFUSCATION',
          severity: 'HIGH',
          riskLevel: 7,
          message: 'Array-based string obfuscation detected.',
          description: 'Array-based string lookup combined with hex encoding is characteristic of obfuscated or packed JavaScript payloads.',
          _file: filename,
          line_number: currentLine,
          snippet: code.substring(0, 150),
          evidence: code.substring(0, 80),
          impact: 'Obfuscated JavaScript can hide malicious logic from static analysis and code review.',
          remediation: 'Deobfuscate and inspect the actual logic. Remove obfuscation layers if not part of a legitimate build process.',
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
