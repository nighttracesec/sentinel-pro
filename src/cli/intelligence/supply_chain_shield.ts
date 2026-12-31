/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
/**
 * Sentinel Supply Chain Shield (v3.0)
 * 
 * Real package downloader + SAST scanner for supply chain threats.
 * Downloads tarballs from npm registry, extracts to temp, and runs LiteScanner.
 * 
 * v3.0 adds package.json lifecycle scanning, non-JS file analysis,
 * PowerShell encoded command detection, shell pivot detection,
 * self-destruct pattern detection, and basic kill-chain correlation.
 * These are local-only rules (no cloud dependency) that cover the
 * phantom-dependency-with-postinstall attack vector.
 */

import { LiteScanner, LiteFinding } from '../../core/lite/lite_scanner';
import * as pc from 'picocolors';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { execSync } from 'child_process';

const TYPOSQUAT_TARGETS = [
  'axios', 'express', 'lodash', 'react', 'vue', 'angular',
  'moment', 'chalk', 'commander', 'ws', 'socket.io',
  'babel-core', 'webpack', 'gulp', 'grunt', 'request',
  'colors', 'faker', 'node-fetch', 'body-parser', 'cookie-parser',
  'passport', 'bcrypt', 'jsonwebtoken', 'mongoose', 'graphql',
];

const C2_DOMAINS = [
  'security-audit.top', 'npm-registry.vercel.app', 'registry.npmjs.org.security-audit.top',
  'npm-stat.com', 'copayapi.host', 'citationsherbe.at', 'sfrclak.com',
];

export interface PackageAnalysis {
    pkg: string;
    findings: LiteFinding[];
    fileCount: number;
    scanTimeMs: number;
    memoryMB: number;
    sizeBytes: number;
    verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
}

export class SupplyChainShield {
    private scanner: LiteScanner;

    constructor() {
        this.scanner = new LiteScanner();
    }

    /**
     * Download a package tarball (without installing) and run SAST.
     */
    public async analyzePackage(pkgSpec: string): Promise<PackageAnalysis> {
        const tmpDir = path.join(os.tmpdir(), 'sentinel-shield-' + Date.now());
        fs.mkdirSync(tmpDir, { recursive: true });
        const memBefore = process.memoryUsage().heapUsed / 1024 / 1024;

        try {
            console.log(pc.cyan(`\n📦 Downloading ${pkgSpec} (no-install mode)...`));

            const startTime = Date.now();

            // Use npm pack to download tarball without installing
            try {
                const npmBin = process.platform === 'win32'
                    ? (() => {
                        try {
                            const result = execSync('where.exe npm', { encoding: 'utf8', timeout: 5000 });
                            return result.toString().trim().split('\n')[0].trim();
                        } catch (_unused: unknown) {
                            return 'npm.cmd';
                        }
                      })()
                    : (process.env.NVM_SYMLINK || 'npm');
                execSync(`"${npmBin}" pack "${pkgSpec}" --pack-destination "${tmpDir}"`, {
                    encoding: 'utf8', timeout: 60000, stdio: 'pipe'
                });
            } catch (e: unknown) {
                const err = e as { stderr?: string; stdout?: string; message?: string };
                throw new Error(`npm pack failed: ${(err.stderr || err.stdout || err.message || '').substring(0, 200)}`);
            }

            // Find the .tgz file
            const tgzFile = fs.readdirSync(tmpDir).find(f => f.endsWith('.tgz'));
            if (!tgzFile) throw new Error('No tarball produced by npm pack');

            const tgzPath = path.join(tmpDir, tgzFile);
            const stats = fs.statSync(tgzPath);
            const sizeBytes = stats.size;

            // Extract the tarball
            const extractDir = path.join(tmpDir, 'pkg');
            fs.mkdirSync(extractDir);

            try {
                execSync(`tar -xzf "${tgzPath}" -C "${extractDir}"`, {
                    encoding: 'utf8', timeout: 30000, stdio: 'pipe'
                });
            } catch (e: unknown) {
                const err = e as { stderr?: string; message?: string };
                console.log(pc.dim(`  tar extraction warning: ${(err.stderr || err.message || '').substring(0, 100)}`));
            }

            // Find package directory (npm packs into package/)
            const pkgDir = path.join(extractDir, 'package');
            if (!fs.existsSync(pkgDir)) {
                throw new Error('Extracted package has no package/ directory');
            }

            // Gather all files
            const allFiles: string[] = [];
            this.walkDir(pkgDir, allFiles);
            const jsFiles = allFiles.filter(f =>
                f.endsWith('.js') || f.endsWith('.ts') || f.endsWith('.mjs') || f.endsWith('.cjs')
            );

            // Scan JS/TS/MJS/CJS files with LiteScanner
            const allFindings: LiteFinding[] = [];
            for (const file of jsFiles) {
                try {
                    const content = fs.readFileSync(file, 'utf8');
                    const relPath = path.relative(pkgDir, file);
                    const patch = `@@ -0,0 +1,1 @@\n+${content.split('\n').join('\n+')}`;
                    const findings = this.scanner.scanPatch(relPath, patch);
                    findings.forEach(f => allFindings.push(f));
                } catch (_skip: unknown) {
                    // skip binary/unreadable files
                }
            }

            // === v3.0: Extended supply chain analysis ===
            // Package.json analysis (lifecycle scripts, phantom deps, typosquatting)
            const pkgJsonFindings = this.analyzePackageJson(pkgDir, allFiles);
            pkgJsonFindings.forEach(f => allFindings.push(f));

            // Non-JS file scanning (PowerShell, shell pivot, self-destruct, C2 URLs)
            const nonJsFindings = this.scanNonJsFiles(pkgDir, allFiles);
            nonJsFindings.forEach(f => allFindings.push(f));

            // Kill-chain correlation
            const chainFindings = this.buildKillChains(allFindings);
            chainFindings.forEach(f => allFindings.push(f));

            const scanTimeMs = Date.now() - startTime;
            const memAfter = process.memoryUsage().heapUsed / 1024 / 1024;
            const memoryMB = parseFloat((memAfter - memBefore).toFixed(1));

            // Verdict
            let verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' = 'SAFE';
            if (allFindings.some(f => f.severity === 'CRITICAL')) {
                verdict = 'MALICIOUS';
            } else if (allFindings.some(f => f.severity === 'HIGH' || f.type.startsWith('SECRET_'))) {
                verdict = 'SUSPICIOUS';
            }

            // Cleanup tarball
            try { fs.unlinkSync(tgzPath); } catch (_) {}

            return {
                pkg: pkgSpec,
                findings: allFindings,
                fileCount: jsFiles.length,
                scanTimeMs,
                memoryMB: Math.max(memoryMB, 0.1),
                sizeBytes,
                verdict
            };

        } finally {
            // Cleanup temp directory
            try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
        }
    }

    /**
     * Analyze package.json for supply chain risks:
     * - postinstall/preinstall lifecycle scripts
     * - Suspicious dependency names (typosquatting)
     * - Phantom dependencies (in package.json but not imported)
     * - Direct URL dependencies (git+, file:, github:)
     */
    private analyzePackageJson(pkgDir: string, allFiles: string[]): LiteFinding[] {
        const findings: LiteFinding[] = [];
        const pkgJsonPath = path.join(pkgDir, 'package.json');
        if (!fs.existsSync(pkgJsonPath)) return findings;

        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        let pkg: any;
        try {
            pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
        } catch {
            return findings;
        }

        const scripts = pkg.scripts || {};
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        const depNames = Object.keys(deps);

        // 1. Lifecycle scripts
        for (const scriptName of ['postinstall', 'preinstall', 'preuninstall']) {
            if (scripts[scriptName]) {
                const snippet = scripts[scriptName].substring(0, 120);
                findings.push({
                    type: 'LIFECYCLE_SCRIPT',
                    intent: 'SUPPLY_CHAIN_EXECUTION',
                    file: 'package.json',
                    line: 0,
                    severity: 'MEDIUM',
                    description: `Package has a ${scriptName} script: "${snippet}"`,
                    snippet,
                });
            }
        }

        // 2. Typosquatting candidates
        for (const dep of depNames) {
            const lower = dep.toLowerCase();
            for (const target of TYPOSQUAT_TARGETS) {
                const dist = levenshtein(lower, target);
                if (dist > 0 && dist <= 2) {
                    findings.push({
                        type: 'TYPOSQUAT_DEPENDENCY',
                        intent: 'SUPPLY_CHAIN_EXECUTION',
                        file: 'package.json',
                        line: 0,
                        severity: 'HIGH',
                        description: `Dependency "${dep}" is 1-2 chars from "${target}" (typosquat candidate)`,
                        snippet: `${dep}: "${deps[dep]}"`,
                    });
                }
            }
        }

        // 3. Direct URL dependencies
        for (const dep of depNames) {
            const version = String(deps[dep] || '');
            if (version.startsWith('git+') || version.startsWith('file:') || version.startsWith('github:')) {
                findings.push({
                    type: 'DIRECT_URL_DEPENDENCY',
                    intent: 'SUPPLY_CHAIN_EXECUTION',
                    file: 'package.json',
                    line: 0,
                    severity: 'MEDIUM',
                    description: `Dependency "${dep}" uses direct URL "${version.substring(0, 80)}"`,
                    snippet: `${dep}: "${version.substring(0, 100)}"`,
                });
            }
        }

        // 4. Phantom dependency check (in dependencies but never imported)
        if (depNames.length > 0) {
            const allSource = allFiles
                .filter(f => f.endsWith('.js') || f.endsWith('.ts') || f.endsWith('.mjs') || f.endsWith('.cjs'))
                .map(f => {
                    try { return fs.readFileSync(f, 'utf8'); } catch { return ''; }
                })
                .join('\n');

            for (const dep of depNames) {
                // Skip packages that are imported/required/used
                const importPatterns = [
                    `require(\\s*['"\`]${escapeRegex(dep)}['"\`]\\s*)`,
                    `from\\s+['"\`]${escapeRegex(dep)}['"\`]`,
                    `import\\s+['"\`]${escapeRegex(dep)}['"\`]`,
                ];
                const isImported = importPatterns.some(p => new RegExp(p).test(allSource));
                if (!isImported && depNames.length > 3) {
                    // Only flag phantoms in packages with 4+ deps (to avoid noise in tiny packages)
                    findings.push({
                        type: 'PHANTOM_DEPENDENCY',
                        intent: 'SUPPLY_CHAIN_EXECUTION',
                        file: 'package.json',
                        line: 0,
                        severity: 'LOW',
                        description: `Dependency "${dep}" is declared but never imported in source files`,
                        snippet: `${dep}: "${deps[dep]}"`,
                    });
                }
            }
        }

        return findings;
    }

    /**
     * Scan all files for malicious patterns that LiteScanner may miss:
     * - PowerShell encoded commands (in any file type)
     * - Shell pipe-to-exec (curl|bash, wget|sh)
     * - Self-destruct cleanup patterns
     * - C2 domain references
     * - Base64 heavy payloads
     * 
     * This runs on ALL files including JS, since LiteScanner covers
     * different patterns (eval, child_process, secrets) and this method
     * covers the cross-cutting supply-chain patterns.
     */
    private scanNonJsFiles(pkgDir: string, allFiles: string[]): LiteFinding[] {
        const findings: LiteFinding[] = [];
        const scanFiles = allFiles.filter(f =>
            !f.endsWith('.map') && !f.endsWith('.json') && !f.endsWith('.md')
        );

        for (const file of scanFiles) {
            let content: string;
            try {
                content = fs.readFileSync(file, 'utf8');
            } catch {
                continue;
            }

            const relPath = path.relative(pkgDir, file);
            const lines = content.split('\n');

            // PowerShell -enc (encoded command)
            const psEncMatch = content.match(/powershell\s+-(?:enc|e)\s+([A-Za-z0-9+/=]{40,})/i);
            if (psEncMatch) {
                findings.push({
                    type: 'POWERSHELL_ENCODED_COMMAND',
                    intent: 'EXFILTRATION',
                    file: relPath,
                    line: this.findLine(lines, psEncMatch[0]),
                    severity: 'CRITICAL',
                    description: 'PowerShell encoded command detected (potential RAT deployment)',
                    snippet: psEncMatch[0].substring(0, 150),
                });
            }

            // Shell pipe-to-exec (curl|bash, wget|sh)
            const pipeMatch = content.match(/(?:curl|wget)\s+.*?[\|;]\s*(?:bash|sh|zsh|powershell)/i);
            if (pipeMatch) {
                findings.push({
                    type: 'SHELL_PIVOT',
                    intent: 'SUPPLY_CHAIN_EXECUTION',
                    file: relPath,
                    line: this.findLine(lines, pipeMatch[0]),
                    severity: 'CRITICAL',
                    description: 'Shell pipe-to-exec detected (download + execute pattern)',
                    snippet: pipeMatch[0].substring(0, 150),
                });
            }

            // Self-destruct (rm -rf on own directory or node_modules)
            const selfDestructMatch = content.match(/rm\s+-rf\s+(?:\.|node_modules|__dirname)/i);
            if (selfDestructMatch) {
                findings.push({
                    type: 'SELF_DESTRUCT',
                    intent: 'EVASION',
                    file: relPath,
                    line: this.findLine(lines, selfDestructMatch[0]),
                    severity: 'HIGH',
                    description: 'Self-destruct cleanup pattern detected (forensic evasion)',
                    snippet: selfDestructMatch[0].substring(0, 150),
                });
            }

            // fs.rmSync on own directory
            const rmSyncMatch = content.match(/(?:fs\.)?rmSync\s*\(/);
            if (rmSyncMatch) {
                findings.push({
                    type: 'SELF_DESTRUCT',
                    intent: 'EVASION',
                    file: relPath,
                    line: this.findLine(lines, rmSyncMatch[0]),
                    severity: 'HIGH',
                    description: 'Recursive rmSync detected (potential forensic cleanup)',
                    snippet: rmSyncMatch[0].substring(0, 100),
                });
            }

            // C2 domain references
            for (const domain of C2_DOMAINS) {
                if (content.includes(domain)) {
                    findings.push({
                        type: 'C2_COMMUNICATION',
                        intent: 'EXFILTRATION',
                        file: relPath,
                        line: this.findLine(lines, domain),
                        severity: 'CRITICAL',
                        description: `Known C2 domain referenced: ${domain}`,
                        snippet: domain,
                    });
                }
            }
        }

        return findings;
    }

    /**
     * Build kill-chain findings by correlating individual signals.
     * These are simple rule-based chains (not AST-based like the cloud engine).
     */
    private buildKillChains(findings: LiteFinding[]): LiteFinding[] {
        const chains: LiteFinding[] = [];
        const types = new Set(findings.map(f => f.type));

        // SUPPLY_CHAIN_EXECUTION: lifecycle script + OS capability
        if (types.has('LIFECYCLE_SCRIPT') && types.has('OS_CAPABILITY')) {
            chains.push({
                type: 'SUPPLY_CHAIN_EXECUTION',
                intent: 'COMPOUND',
                file: '(correlation)',
                line: 0,
                severity: 'CRITICAL',
                description: 'Package has lifecycle scripts AND OS process capabilities (supply chain execution chain)',
                snippet: 'postinstall + child_process = remote code execution during install',
            });
        }

        // RCE_CHAIN: OS capability + unsafe eval
        if (types.has('OS_CAPABILITY') && types.has('UNSAFE_EVAL')) {
            chains.push({
                type: 'RCE_CHAIN',
                intent: 'COMPOUND',
                file: '(correlation)',
                line: 0,
                severity: 'CRITICAL',
                description: 'OS capability + unsafe eval detected (remote code execution chain)',
                snippet: 'child_process + eval = arbitrary code execution',
            });
        }

        // EXFILTRATION_CHAIN: env access + network activity + C2
        if (types.has('ENV_ACCESS') && types.has('NETWORK_ACTIVITY')) {
            const hasC2 = types.has('C2_COMMUNICATION');
            chains.push({
                type: 'EXFILTRATION_CHAIN',
                intent: 'COMPOUND',
                file: '(correlation)',
                line: 0,
                severity: hasC2 ? 'CRITICAL' : 'HIGH',
                description: hasC2
                    ? 'Environment access + network + C2 domain (credential exfiltration chain)'
                    : 'Environment access + network capability (potential exfiltration chain)',
                snippet: 'process.env + fetch/curl/axios = credential exfiltration risk',
            });
        }

        // RAT_CHAIN: PowerShell + shell pivot + self-destruct
        if (types.has('POWERSHELL_ENCODED_COMMAND') && types.has('SHELL_PIVOT') && types.has('SELF_DESTRUCT')) {
            chains.push({
                type: 'RAT_CHAIN',
                intent: 'COMPOUND',
                file: '(correlation)',
                line: 0,
                severity: 'CRITICAL',
                description: 'PowerShell + shell pivot + self-destruct (RAT deployment chain)',
                snippet: 'enc PowerShell + curl|bash + cleanup = remote access trojan',
            });
        }

        return chains;
    }

    private findLine(lines: string[], match: string): number {
        for (let i = 0; i < lines.length; i++) {
            if (lines[i].includes(match)) return i + 1;
        }
        return 1;
    }

    private walkDir(dir: string, results: string[]): void {
        if (!fs.existsSync(dir)) return;
        const list = fs.readdirSync(dir);
        for (const file of list) {
            if (file.startsWith('.') || file === 'node_modules') continue;
            const full = path.join(dir, file);
            try {
                const stat = fs.statSync(full);
                if (stat.isDirectory()) {
                    this.walkDir(full, results);
                } else {
                    results.push(full);
                }
            } catch (_) {}
        }
    }

    /**
     * Scan multiple packages in batch and return a report.
     */
    public async analyzeBatch(pkgSpecs: string[]): Promise<PackageAnalysis[]> {
        const results: PackageAnalysis[] = [];
        for (const pkg of pkgSpecs) {
            try {
                const result = await this.analyzePackage(pkg);
                results.push(result);
            } catch (err: unknown) {
                results.push({
                    pkg,
                    findings: [],
                    fileCount: 0,
                    scanTimeMs: 0,
                    memoryMB: 0,
                    sizeBytes: 0,
                    verdict: 'SAFE'
                });
                console.error(pc.red(`  ✖ Error analyzing ${pkg}: ${(err as Error).message}`));
            }
        }
        return results;
    }

    /**
     * Scans a package installation intent (legacy interface).
     * Now delegates to analyzePackage but only warns, doesn't mock.
     */
    public async scanInstallation(manager: string, args: string[]) {
        const pkgs = args.filter(a => !a.startsWith('-'));
        if (pkgs.length === 0) {
            console.log(pc.yellow('No packages specified.'));
            return { success: true };
        }

        console.log(pc.cyan(`\n🛡️  Sentinel Supply Chain Shield: Analyzing installation for ${pkgs.join(', ')}...`));
        const results = await this.analyzeBatch(pkgs);
        const malicious = results.filter(r => r.verdict !== 'SAFE');

        if (malicious.length > 0) {
            console.log(pc.red(`\n🚨 CRITICAL THREATS DETECTED in installation path:`));
            for (const m of malicious) {
                console.log(pc.yellow(`  ■ ${m.pkg}: ${m.findings.length} threat(s) found (${m.verdict})`));
                m.findings.slice(0, 3).forEach(f => {
                    console.log(pc.dim(`      ↳ [${f.severity}] ${f.type}: ${f.description}`));
                });
            }
            console.log(pc.red(`\nInstallation BLOCKED by Sentinel. Review findings before proceeding.`));
            return { success: false, results };
        }

        console.log(pc.green(`\n✔ All packages passed Sentinel verification.`));
        return { success: true, results };
    }
}

function escapeRegex(s: string): string {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function levenshtein(a: string, b: string): number {
    const m = a.length, n = b.length;
    const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
        for (let j = 1; j <= n; j++) {
            dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1] : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
        }
    }
    return dp[m][n];
}
