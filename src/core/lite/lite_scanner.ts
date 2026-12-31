/**
 * Sentinel Lite Engine (v2.0)
 * 
 * "Intentionally Degraded" version of the Oracle Engine for CLI distribution.
 * Provides high-utility local scanning while protecting proprietary Reasoning IP.
 * 
 * v2.0 adds SECRET_DETECTION rules for credential exfiltration.
 */

import { SignalVault, ScanSignal } from '../../cli/intelligence/signal_vault';
import * as crypto from 'crypto';

export interface LiteFinding {
    type: string;
    intent: string;
    file: string;
    line: number;
    severity: string;
    description: string;
    snippet: string;
}

export interface LiteVerdict {
    band: 'SAFE' | 'SUSPICIOUS' | 'CRITICAL';
    decision: 'PASS' | 'REVIEW' | 'BLOCK';
    score: number;
    correlationCount: number;
    scoringModel: 'lite_weighted';
}

export class LiteScanner {
    private vault: SignalVault;

    constructor(vaultPath?: string) {
        this.vault = new SignalVault(vaultPath);
    }

    /**
     * Performs a local scan of a file patch.
     * Uses the same deterministic SAST rules as the Pro version.
     */
    public scanPatch(filename: string, patch: string): LiteFinding[] {
        const findings: LiteFinding[] = [];
        const lines = patch.split('\n');
        let currentLine = 0;

        // --- Filename-based detection ---
        const baseName = filename.split(/[/\\]/).pop() || filename;
        const lowerName = baseName.toLowerCase();
        if (lowerName === '.env' || lowerName.startsWith('.env.') || lowerName === '.env.example') {
            findings.push({
                file: filename, line: 0, type: 'SECRET_ENV_FILE',
                intent: 'EXFILTRATION', severity: 'HIGH',
                description: '.env configuration file detected — may contain secrets or credentials.',
                snippet: `File: ${baseName}`
            });
        }
        if (lowerName === 'credentials.json' || lowerName === 'credentials.yml' || lowerName === 'secrets.yml' || lowerName === 'secrets.json' || lowerName === 'key.json' || lowerName === 'service-account.json') {
            findings.push({
                file: filename, line: 0, type: 'SECRET_CREDENTIALS_FILE',
                intent: 'EXFILTRATION', severity: 'CRITICAL',
                description: 'Credential or service-account file detected — high risk of secret exposure.',
                snippet: `File: ${baseName}`
            });
        }
        if (lowerName.includes('id_rsa') || lowerName.includes('id_dsa') || lowerName.includes('id_ecdsa') || lowerName.includes('id_ed25519')) {
            findings.push({
                file: filename, line: 0, type: 'SECRET_SSH_KEY_FILE',
                intent: 'EXFILTRATION', severity: 'CRITICAL',
                description: 'SSH private key file detected.',
                snippet: `File: ${baseName}`
            });
        }

        const RULES = [
            { regex: /\beval\s*\(|\bnew\s+Function\s*\(|globalThis\[\s*['"]ev['"]\s*\+\s*['"]al['"]\s*\]/, type: 'UNSAFE_EVAL',          intent: 'MALICIOUS', severity: 'CRITICAL', description: 'Obfuscated or dynamic code execution detected.' },
            { regex: /require\s*\(['"]child_process['"]\)|(?<!\.)\bspawn\b|(?<!\.)\bexec\b|(?<!\.)\bexecSync\b/, type: 'OS_CAPABILITY', intent: 'SUSPICIOUS', severity: 'MEDIUM', description: 'OS process spawning capability introduced.' },
            { regex: /\bfetch\s*\(|https?\.request|axios\.|got\.|curl|wget/,                  type: 'NETWORK_ACTIVITY',     intent: 'NEUTRAL',    severity: 'LOW',    description: 'Outbound network communication detected.' },
            { regex: /process\.env\.[A-Z_]{4,}|secrets\.|private_key/,                      type: 'ENV_ACCESS',           intent: 'SUSPICIOUS', severity: 'MEDIUM', description: 'Access to system environment variables or secrets.' },
            { regex: /Buffer\.from\s*\(.*['"]base64['"]\)/,                                 type: 'POTENTIAL_SECRET',     intent: 'MALICIOUS',  severity: 'HIGH',   description: 'Base64 decoding detected (potential obfuscation).' },
            { regex: /innerHTML\s*=|outerHTML\s*=/,                                         type: 'DOM_INJECTION',        intent: 'VULNERABILITY', severity: 'HIGH',   description: 'Unsafe DOM manipulation detected (XSS risk).' },
            { regex: /vm\.runInContext|vm\.runInNewContext/,                                type: 'SANDBOX_ESCAPE',       intent: 'SUSPICIOUS', severity: 'HIGH',   description: 'Code execution in VM context detected.' },
            // --- SECRET DETECTION RULES (v2.0) ---
            // AWS / cloud provider keys
            { regex: /(?:AWS|aws)_ACCESS_KEY_ID\s*[=:]\s*['\"]?AKIA[0-9A-Z]{16}['\"]?/,                type: 'SECRET_AWS_KEY_ID',    intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'AWS Access Key ID exposed in plain text.' },
            { regex: /(?:AWS|aws)_SECRET_ACCESS_KEY\s*[=:]\s*['\"]?[A-Za-z0-9\/+=]{40}['\"]?/,         type: 'SECRET_AWS_SECRET',    intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'AWS Secret Access Key exposed in plain text.' },
            // GitHub tokens
            { regex: /gh[opsu]_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z]{22,}/, type: 'SECRET_GITHUB_TOKEN', intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'GitHub personal access token exposed.' },
            // Payment processor keys
            { regex: /sk_live_[0-9a-zA-Z]{24,}|pk_live_[0-9a-zA-Z]{24,}/,                  type: 'SECRET_STRIPE_KEY',    intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'Stripe live API key exposed.' },
            // Email service keys
            { regex: /SG\.[A-Za-z0-9_-]{40,}/,                                                type: 'SECRET_SENDGRID_KEY',  intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'SendGrid API key exposed.' },
            // Private keys
            { regex: /-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY-----/,        type: 'SECRET_SSH_KEY',       intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'Private cryptographic key exposed in plain text.' },
            // Slack tokens
            { regex: /xox[abp]\-[0-9a-zA-Z]{10,}/,                                          type: 'SECRET_SLACK_TOKEN',   intent: 'EXFILTRATION', severity: 'CRITICAL', description: 'Slack API token exposed.' },
            // JWT secrets (quoted or unquoted)
            { regex: /(?:JWT|jwt)_?(?:SECRET|KEY|TOKEN)\s*[=:]\s*['\"]?[A-Za-z0-9_\-\.]{16,}['\"]?/, type: 'SECRET_JWT', intent: 'EXFILTRATION', severity: 'HIGH', description: 'JWT secret or signing key exposed.' },
            // Database passwords (quoted or unquoted)
            { regex: /(?:DB_|db_)?(?:PASSWORD|PASS|PWD)\s*[=:]\s*['\"]?[A-Za-z0-9!@#$%^&*()_+\-]{8,}['\"]?/, type: 'SECRET_DB_PASSWORD', intent: 'EXFILTRATION', severity: 'HIGH', description: 'Database password exposed in configuration.' },
            // Encryption keys (quoted or unquoted)
            { regex: /(?:ENCRYPTION|encryption)_?(?:KEY|key|SECRET|secret)\s*[=:]\s*['\"]?[A-Za-z0-9\/+=\-:]{8,}['\"]?/, type: 'SECRET_ENCRYPTION_KEY', intent: 'EXFILTRATION', severity: 'HIGH', description: 'Encryption key exposed in plain text.' },
            // Generic API keys (quoted or unquoted)
            { regex: /(?:api|API|apikey|API_KEY|api_key)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?/, type: 'SECRET_API_KEY', intent: 'EXFILTRATION', severity: 'HIGH', description: 'Generic API key or token exposed.' },
            // Darknet addresses
            { regex: /(?:https?:\/\/)?[a-zA-Z0-9_-]+\.(?:onion|tor)\b/,                      type: 'DARKNET_ADDRESS',     intent: 'SUSPICIOUS', severity: 'HIGH', description: '.onion darknet address referenced in code.' },
            // Hardcoded passwords (any assignment with value containing password-like patterns)
            { regex: /(?:password|passwd|pwd|contraseña)\s*[=:]\s*['\"]?[A-Za-z0-9!@#$%^&*()_+\-]{6,}['\"]?/i, type: 'SECRET_HARDCODED_PASSWORD', intent: 'EXFILTRATION', severity: 'HIGH', description: 'Hardcoded password detected in source.' },
            // Hardcoded tokens (quoted or unquoted keyword token)
            { regex: /(?:token|Token|TOKEN)\s*[=:]\s*['\"]?[A-Za-z0-9_\-\.]{16,}['\"]?/,       type: 'SECRET_HARDCODED_TOKEN', intent: 'EXFILTRATION', severity: 'HIGH', description: 'Hardcoded authentication token detected.' },
        ];

        lines.forEach(line => {
            if (line.startsWith('@@')) {
                // Parse chunk header: @@ -line,count +line,count @@
                const match = line.match(/\+(\d+)/);
                if (match) currentLine = parseInt(match[1]) - 1;
                return;
            }

            if (line.startsWith('+') && !line.startsWith('+++')) {
                currentLine++;
                const code = line.substring(1).trim();
                if (!code) return;

                RULES.forEach(r => {
                    if (r.regex.test(code)) {
                        findings.push({
                            file: filename,
                            line: currentLine,
                            type: r.type,
                            intent: r.intent,
                            severity: r.severity,
                            description: r.description,
                            snippet: code.substring(0, 150)
                        });
                    }
                });
            } else if (!line.startsWith('-')) {
                // Context lines or unchanged lines increase the line count
                currentLine++;
            }
        });

        return findings;
    }

    /**
     * Lightweight local scoring for the free CLI.
     * It is intentionally simpler than Cloud ScoringEngine, but better than raw severity thresholds.
     */
    public calculateLiteScore(findings: LiteFinding[], correlationCount: number = 0): number {
        if (findings.length === 0 && correlationCount === 0) return 5;

        const severityWeights: Record<string, number> = {
            CRITICAL: 90,
            HIGH: 65,
            MEDIUM: 35,
            LOW: 15,
            INFO: 5,
        };

        const maxSeverity = findings.reduce((max, finding) => {
            return Math.max(max, severityWeights[finding.severity] || 10);
        }, 0);

        const intentDiversity = new Set(findings.map(f => f.intent)).size;
        const typeDiversity = new Set(findings.map(f => f.type)).size;
        const hasExfilPath = findings.some(f => f.intent === 'EXFILTRATION') &&
            findings.some(f => f.type === 'NETWORK_ACTIVITY');
        const hasExecPath = findings.some(f => f.type === 'UNSAFE_EVAL' || f.type === 'OS_CAPABILITY') &&
            findings.some(f => f.type === 'POTENTIAL_SECRET' || f.type === 'SANDBOX_ESCAPE');

        let score = maxSeverity;
        score += Math.min(15, Math.max(0, typeDiversity - 1) * 3);
        score += Math.min(10, Math.max(0, intentDiversity - 1) * 4);
        score += Math.min(12, correlationCount * 4);
        if (hasExfilPath) score += 10;
        if (hasExecPath) score += 8;

        return Math.min(100, Math.round(score));
    }

    public buildLiteVerdict(findings: LiteFinding[], correlationCount: number = 0): LiteVerdict {
        const score = this.calculateLiteScore(findings, correlationCount);

        if (score >= 85) {
            return { band: 'CRITICAL', decision: 'BLOCK', score, correlationCount, scoringModel: 'lite_weighted' };
        }
        if (score >= 50) {
            return { band: 'SUSPICIOUS', decision: 'REVIEW', score, correlationCount, scoringModel: 'lite_weighted' };
        }
        return { band: 'SAFE', decision: 'PASS', score, correlationCount, scoringModel: 'lite_weighted' };
    }

    /**
     * Orchestrates the local scan, persists signals to the Vault,
     * and performs basic temporal correlation.
     */
    public async auditPR(repo: string, pr: number, author: string, files: { filename: string, patch: string }[]) {
        const scanId = crypto.randomBytes(8).toString('hex');
        const allFindings: LiteFinding[] = [];

        for (const file of files) {
            const findings = this.scanPatch(file.filename, file.patch);
            allFindings.push(...findings);
        }

        // 1. Persist scan record first (FK target for signals); replace after weighted scoring.
        this.vault.recordScan({
            id: scanId,
            repo,
            pr,
            author,
            score: 5,
            band: 'SAFE'
        });

        // 2. Persist signals to local Vault
        for (const f of allFindings) {
            const signal: ScanSignal = {
                repo,
                author,
                signal_type: f.type,
                weight: f.severity === 'CRITICAL' ? 1.0 : (f.severity === 'HIGH' ? 0.7 : 0.3),
                file_path: f.file,
                source_scan: scanId
            };
            this.vault.recordSignal(signal);
        }

        // 3. Perform Temporal Correlation (Local Drift)
        const currentTypes = Array.from(new Set(allFindings.map(f => f.type)));
        const historicalCorrelations = this.vault.getCorrelations(author, currentTypes);

        // 4. Local Verdict Logic (intentionally lighter than Cloud)
        const verdict = this.buildLiteVerdict(allFindings, historicalCorrelations.length);

        // 5. Replace scan record after scoring so local history reflects the verdict shown to the user.
        this.vault.recordScan({
            id: scanId,
            repo,
            pr,
            author,
            score: verdict.score,
            band: verdict.band
        });

        return {
            scanId,
            findings: allFindings,
            correlations: historicalCorrelations,
            verdict,
            cta: verdict.decision !== 'PASS' ? "View advanced causal audit on Sentinel Cloud" : null
        };
    }
}
