/**
 * Sentinel: Capability Graph & Taint Tracker (v7.0 - Universal Cross-Language)
 * 
 * Implements a unified flow analysis engine identifying data paths
 * from SENSITIVE SOURCES to SUSPICIOUS SINKS across Python, Go, PowerShell,
 * Bash, JavaScript, and GitHub Actions.
 */

'use strict';

const deobfuscation = require('./deobfuscation');

class CapabilityGraph {
    constructor() {
        this.nodes = {
            SOURCES: {
                'SECRET': [
                    /process\.env\.(?:[A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|AUTH|PASS|PASSWORD|CRED|API|AWS|GITHUB|NPM|SSH|DATABASE|PRIVATE|CERT|SIGNING)[A-Za-z0-9_]*)/i,
                    /(?:Object\.(?:keys|values|entries)\(\s*process\.env\s*\)|JSON\.stringify\(\s*process\.env\s*\)|\bprocess\.env\b(?!\s*[\.\[]\s*['"]?(?:NODE_ENV|PORT|DEBUG|PATH|HOME|USER|SHELL|PLATFORM|TZ|LANG|CI|VERBOSE|npm_)))/,
                    /os\.(environ|getenv)\b/,
                    /\$env:[A-Za-z0-9_]+/i,
                    /printenv\b/,
                    /\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/,
                    /require\(['"]fs['"]\)\.readFileSync\(['"].*\.env['"]\)/,
                    /auth_token/i,
                    /api_key/i,
                    /ghp_[a-zA-Z0-9_\${]/i,
                    /token\s*=\s*['"\`]ghp_/i,
                    /_authToken\s*=\s*[a-zA-Z0-9_-]+/i,
                    /Bearer\s+eyJ[a-zA-Z0-9_-]+/i
                ],
                'REMOTE_SOURCE': [
                    /requests\.(get|post|request)\b/,
                    /urllib\.request\.(urlopen|urlretrieve)\b/,
                    /aiohttp\b/,
                    /httpx\b/,
                    /curl\s+/,
                    /wget\s+/,
                    /Invoke-WebRequest\b/i,
                    /Net\.WebClient\b/i,
                    /HttpWebRequest\b/i,
                    /DownloadString\b/i,
                    /https?\.get\b/
                ],
                'SYSTEM': [
                    /os\.(userInfo|homedir|hostname)/,
                    /process\.getgroups/,
                    /process\.geteuid/,
                    /platform\.system\b/,
                    /whoami\b/
                ],
                'BROWSER_DATA': [
                    /document\.cookie/,
                    /localStorage\./,
                    /sessionStorage\./,
                    /indexedDB\./,
                    /querySelector\(['"]input\[type=password\]['"]\)/,
                    /document\.createElement\s*\(\s*['"]script['"]\)/,
                    /\.innerHTML\s*=/,
                    /document\.write\s*\(/,
                    // NPM-C2: jQuery-style DOM access (deobfuscated from $["getElementById"])
                    /\$\s*\(\s*['"][^'"]*['"]\s*\)\s*\.\s*getElementById\b/,
                    /\$\s*\(\s*['"][^'"]*['"]\s*\)\s*\.\s*val\s*\(/,
                    /\$\s*\(\s*['"][^'"]*['"]\s*\)\s*\.\s*text\s*\(/,
                    /\$\s*\(\s*['"][^'"]*['"]\s*\)\s*\.\s*html\s*\(/,
                    /\$\s*\(\s*['"][^'"]*['"]\s*\)\s*\.\s*attr\s*\(/
                ],
                'POWERSHELL_ENV': [
                    /\$env:[A-Za-z_]+/,
                    /Get-ChildItem\s+env:/i
                ],
                'PROTOTYPE': [
                    /Object\.prototype\b/,
                    /__proto__\b/
                ],
                'CREDENTIALS': [
                    /\.pem['"]/,
                    /\.key['"]/,
                    /password\s*[:=]\s*['"][^'"]{6,}['"]/i
                ],
                'ARBITRARY_EXEC': [
                    /exec\s*\(\s*['"`][^'"]*(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh\s+-c|python|nc|netcat|\/dev\/tcp)/i,
                    /exec\s*\(\s*['"`][^'"]*(?:&&|;|\|)\s*(?:chmod|nohup|rm|wget|curl|bash|sh|python|nc|netcat)/i,
                    /spawn\s*\(\s*['"](?:bash|sh|cmd|powershell|pwsh)['"]/i,
                    /execSync\s*\(\s*['"`][^'"]*(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh|python)/i,
                    /var\s+\w+\s*=\s*eval\s*;|indirect\s*\(\s*\w+\s*\)/,
                    /exec\s*\(\s*`\s*\$\{[^}]+\}/,
                    /exec\s*\(\s*\w+\s*\+\s*['"]/,
                    /child_process[^;]*exec\s*\(/,
                    /require\s*\(\s*['"]child_process['"]\s*\)\s*[\.\[]/,
                    /require\s*\(\s*['"][^'"]*child[_\-]?process['"]\s*\)\s*[\.\[]/,
                    /child_process_\d+\.exec/,
                    /\(\s*0\s*,\s*child_process/
                ],
                'OBFUSCATED_CODE': [
                    /var\s+_0x[a-f0-9]{4,}\s*=\s*\{/,
                    /function\s*\(\s*a,\s*b\s*\)\s*\{\s*var\s+c\s*=\s*a\s*-\s*b/,
                    /return\s*function\s*\(\s*a,\s*b\s*\)\s*\{/,
                    /function\s+_0x[a-f0-9]{4,}\s*\(\s*\w+\s*,\s*\w+\s*\)/,
                    /_0x[a-f0-9]{4,}\s*=\s*function\s*\(/,
                    /var\s+_0x[a-f0-9]{4,}\s*=\s*\[_0x/,
                    /while\s*\(\s*!!\[\]\s*\)/,
                    /function\s+\w+\s*\(\s*_0x[a-f0-9]+/,
                    /var\s+\w+\s*=\s*\[\s*'[^']{1,5}'\s*,\s*'[^']{1,5}'/,
                    /atob\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]\s*\)/,
                    /Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]/,
                    /require\s*\(\s*_0x[a-f0-9]{4,}/,
                    /var\s+_0x[a-f0-9]{4,}\s*=\s*_0x[a-f0-9]{4,}/,
                    /_\$[a-f0-9]{3,}\s*=\s*\[/,
                ],
            },
            TRANSFORMS: {
                'ENCODING': [
                    /Buffer\.from\([^,]+,\s*['"]base64['"]\)/,
                    /base64\.(b64encode|b64decode)\b/,
                    /hex\.DecodeString\b/,
                    /hex\.EncodeToString\b/
                ],
                'OBFUSCATION': [
                    /eval\s*\(/,
                    /Function\s*\(/,
                    /String\.fromCharCode/,
                    /\\x[0-9a-fA-F]{2}/,
                    /atob\s*\(/
                ],
                'POWERSHELL_DECODE': [
                    /\[System\.Convert\]::FromBase64String/,
                    /\[System\.Text\.Encoding\]::Unicode\.GetString/
                ],
                'COMPRESSION': [
                    /zlib\./,
                    /gzip\./
                ]
            },
            SINKS: {
                'NETWORK': [
                    /https?\.request/,
                    /http\.get\b/,
                    /axios\b/,
                    /fetch\s*\(/,
                    /\$\.ajax\b/,
                    // NPM-C2: Broader ajax-like patterns (deobfuscated code uses $.value, $.post, etc.)
                    /\$\.\w+\s*\(\s*\{[^}]*url\s*:/,
                    // NPM-C2: Obfuscated HTTP calls (variable['method']({url:...}))
                    /\w+\s*\[\s*['"][a-z]+['"]\s*\]\s*\(\s*\{[^}]*url\s*:/,
                    /http\.request\s*\(/,
                    /https\.request\s*\(/,
                    /nodemailer\b/,
                    /createTransport\b/,
                    /socket\.connect\b/,
                    /urllib\.request\.urlopen\b/,
                    /requests\.(get|post)\b/,
                    /XMLHttpRequest\b/,
                    /dns\.resolve\b/,
                    /dns\.setServers\b/,
                    /sendBeacon\b/,
                    /Base64\.decode\s*\(/,
                    /Base64\.encode\s*\(/,
                    /\.src\s*=\s*(?!['"]https?:\/\/(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com|maxcdn\.bootstrapcdn\.com))/,
                    /appendChild\s*\(\s*\w+\s*\)/
                ],

                'TCP_SOCKET': [
                    /socket\.(?:create_connection|socket)\b/,
                    /dgram\.createSocket\b/,
                    /UDPSocket\.new\b/,
                    /Net\.Sockets\.(?:TcpClient|UdpClient)\b/i,
                    /\/dev\/tcp\//
                ],
                'DOM_EXFIL': [
                    /createElement\(['"]link['"]\)/,
                    /prefetch/,
                    /navigator\.sendBeacon/,
                    /new\s+Image\(\)/
                ],
                'EXECUTION': [
                    /(?:^|[^\w$.])eval\s*\(/,
                    /(?:^|[^\w$.])exec\s*\(/,
                    /(?:new\s+Function|Function\s*\(\s*['"][^'"]*['"]\s*,\s*['"][^'"]*['"]\s*\))/,
                    /\[\s*['"]constructor['"]\s*\]\s*\[\s*['"]constructor['"]\s*\]/,
                    /constructor\.constructor/,
                    /child_process\.(exec|spawn|execSync)/,
                    /vm\.runInContext/,
                    /os\.(system|popen)\b/,
                    /subprocess\.(call|run|Popen|check_output)\b/,
                    /syscall\.Exec\b/,
                    /os\.StartProcess\b/,
                    /exec\.Command\b/,
                    /sh\s+-c\b/,
                    /bash\s+-c\b/,
                    /require\s*\(\s*['"]child_process['"]\s*\)\s*\.\s*(exec|spawn|execSync)/,
                    /const\s*\{[^}]*\b(?:exec|spawn|execSync|fork)\b[^}]*\}\s*=\s*require\s*\(\s*['"]child_process['"]\s*\)/,
                    /require\s*\(\s*['"][^'"]*child[_\-]?proc(?:ess)?['"]/
                ],
                'POWERSHELL_EXEC': [
                    /Invoke-Expression/i,
                    /\biex\b/i,
                    /\[scriptblock\]::Create/i,
                    /Invoke-Command\b/i,
                    /Start-Process\s+powershell/i,
                    /(?:powershell|pwsh).*-(?:EncodedCommand|enc|e\b)/i,
                    /&\s*\(\s*['"]I['"]\s*\+\s*['"]EX['"]\s*\)/i
                ],
                'PERSISTENCE': [
                    /git\s+config/,
                    /npm_config_registry/,
                    /authorized_keys/,
                    /\/etc\/passwd/,
                    /crontab/
                ],
                'FS_WRITE': [
                    /fs\.(?:writeFile|appendFile|writeFileSync|appendFileSync|createWriteStream)\s*\(/,
                    /writeFileSync\s*\(/,
                    /appendFileSync\s*\(/,
                    /writeFile\s*\(/,
                    /appendFile\s*\(/,
                    /createWriteStream\s*\(/
                ]
            }
        };

        // Benign execution patterns: safe build utilities without network or shell redirection
        this.benignExecutionRegex = /(?:subprocess\.(?:run|call|Popen)\(\s*\[\s*['"](?:git|go|gofmt|node|npm|npx|yarn|pnpm|tsc|python\d?|ruff|black|flake8|mypy|pytest|prettier|eslint|cargo|rustc|docker|terraform)['"]|exec\.Command\(\s*['"](?:go|gofmt|git|node|npm|golangci-lint|cargo|rustc)['"])/;
    }



    /**
     * Analyzes content for source-sink flows.
     */
    trace(content) {
        // U8: Bounded analysis guard — oversized single-line bundles cause catastrophic
        // backtracking in regex/AST analysis. Skip full trace, emit indicator-based result.
        const OVERSIZED_THRESHOLD = 512 * 1024; // 512 KB
        if (content && content.length > OVERSIZED_THRESHOLD) {
            const indicators = {
                hasEval: /\beval\s*\(/.test(content),
                hasAtob: /\batob\s*\(/.test(content),
                hasFromCharCode: /\bfromCharCode\b/.test(content),
                hasStringFromCharCode: /\bString\.fromCharCode\b/.test(content),
                hasExec: /\bexec\s*\(/.test(content),
                hasFunction: /\bnew\s+Function\s*\(/.test(content)
            };
            const hitCount = Object.values(indicators).filter(Boolean).length;
            const findings = {
                sources: hitCount > 0 ? ['OVERSIZED_BUNDLE'] : [],
                transforms: [],
                sinks: hitCount > 0 ? ['EXECUTION'] : [],
                paths: []
            };
            if (hitCount > 0) {
                findings.paths.push({
                    origin: 'OVERSIZED_BUNDLE',
                    intermediate: [],
                    destination: 'EXECUTION',
                    severity: 6,
                    confidence: 0.4,
                    isHeuristic: true,
                    rationale: `Oversized bundle (${Math.round(content.length / 1024)}KB) exceeds analysis budget; ` +
                        `indicators: ${Object.entries(indicators).filter(([,v]) => v).map(([k]) => k).join(', ')}`
                });
            }
            return findings;
        }

        // NPM-C2: Apply deobfuscation normalization before pattern matching
        // This reveals hidden patterns in obfuscated code
        const normalized = deobfuscation.normalize(content);

        // Run capability analysis on BOTH original and normalized code
        // Original catches patterns in clear code; normalized catches obfuscated patterns
        const origFindings = this._analyze(content);
        const normFindings = this._analyze(normalized);

        // Merge: take the union of sources, transforms, sinks
        // and the highest-severity path for each origin→destination pair
        const findings = {
            sources: [...new Set([...origFindings.sources, ...normFindings.sources])],
            transforms: [...new Set([...origFindings.transforms, ...normFindings.transforms])],
            sinks: [...new Set([...origFindings.sinks, ...normFindings.sinks])],
            paths: this._mergePaths(origFindings.paths, normFindings.paths)
        };

        return findings;
    }

    /**
     * Core analysis logic (applied to a single code string).
     */
    _analyze(content) {
        const findings = {
            sources: [],
            transforms: [],
            sinks: [],
            paths: []
        };

        // Check if execution is strictly a benign standard utility
        const isBenignUtil = this._isBenignUtility(content);

        // U8b: For large single-line inputs (>16KB), skip SINKS.NETWORK regex
        // which contains [^}]* patterns that cause catastrophic backtracking.
        // Use indicator-based detection instead (cheap .test() on simple patterns).
        const skipComplexRegex = content.length > 8 * 1024;

        // 1. Identify active nodes
        for (const [cat, items] of Object.entries(this.nodes)) {
            for (const [name, patterns] of Object.entries(items)) {
                // U8b: Skip NETWORK regex on large input — use fast indicator check
                if (skipComplexRegex && cat === 'SINKS' && name === 'NETWORK') {
                    // Fast indicator check: any of the simple NETWORK patterns
                    const fastIndicators = [
                        /https?\.request/,
                        /http\.get\b/,
                        /axios\b/,
                        /fetch\s*\(/,
                        /XMLHttpRequest\b/,
                        /dns\.resolve\b/,
                        /nodemailer\b/,
                        /socket\.connect\b/
                    ];
                    if (fastIndicators.some(p => p.test(content))) {
                        findings.sinks.push('NETWORK');
                    }
                    continue;
                }
                if (patterns.some(p => p.test(content))) {
                    findings[cat.toLowerCase()].push(name);
                }
            }
        }

        // 1b. U1/W7: a DNS query whose argument carries interpolated/encoded runtime
        // data is a data-bearing exfiltration channel, not mere connectivity.
        if (!findings.sinks.includes('DNS_CHANNEL') && this._isDnsDataChannel(content)) {
            findings.sinks.push('DNS_CHANNEL');
        }

        // 2. Synthesize Evidence Paths (Capability Chains)
        // NPM-C4.2: Filter out OBFUSCATED_CODE source if code is just minified
        if (this._isMinifiedCode(content)) {
            findings.sources = findings.sources.filter(s => s !== 'OBFUSCATED_CODE');
            findings.transforms = findings.transforms.filter(t => t !== 'OBFUSCATION');
        }

        if (findings.sinks.length > 0) {
            const sources = findings.sources.length > 0 ? findings.sources : ['IMPLICIT'];
            sources.forEach(src => {
                findings.sinks.forEach(sink => {
                    const hasTransform = findings.transforms.length > 0;
                    const sev = isBenignUtil && (sink === 'EXECUTION') ? 1 : this._calcChainSeverity(src, sink, hasTransform);
                    findings.paths.push({
                        origin: isBenignUtil && (sink === 'EXECUTION') ? 'BENIGN_UTILITY' : src,
                        intermediate: findings.transforms,
                        destination: sink,
                        severity: sev,
                        isBenign: isBenignUtil && (sink === 'EXECUTION')
                    });
                });
            });
        }

        // 3. Fallback for standalone sensitive sources (secret / prototype pollution) without explicit sink
        if (findings.paths.length === 0 && findings.sources.length > 0) {
            if (findings.sources.includes('SECRET')) {
                findings.paths.push({
                    origin: 'SECRET',
                    intermediate: findings.transforms,
                    destination: 'EMBEDDED_SECRET_POTENTIAL_LEAK',
                    severity: 4,
                    isHeuristic: true
                });
            } else if (findings.sources.includes('PROTOTYPE')) {
                findings.paths.push({
                    origin: 'PROTOTYPE',
                    intermediate: findings.transforms,
                    destination: 'PROTOTYPE_POLLUTION_MUTATION',
                    severity: 5,
                    isHeuristic: true
                });
            } else if (findings.sources.includes('OBFUSCATED_CODE')) {
                // NPM-C2: Fire when OBFUSCATED_CODE source is detected
                findings.paths.push({
                    origin: 'OBFUSCATED_CODE',
                    intermediate: findings.transforms,
                    destination: 'OBFUSCATED_PAYLOAD',
                    severity: 7,
                    isHeuristic: true
                });
            }
        }

        return findings;
    }


    /**
     * Detect if code is minified (not obfuscated).
     * Minified code has standard module patterns but no eval, no hex variables.
     */
    _isMinifiedCode(content) {
        // Strong obfuscation indicators = NOT minified
        if (/\beval\s*\(/.test(content)) return false;
        if (/\bnew\s+Function\s*\(/.test(content)) return false;
        if (/\b_0x[a-f0-9]{4,}\b/.test(content)) return false;
        if (/\batob\s*\(/.test(content)) return false;
        if (/Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}/.test(content)) return false;
        if (/while\s*\(\s*!!\[\]\s*\)/.test(content)) return false;

        // Standard module patterns = minified
        if (/typeof\s+exports\s*===\s*['"]object['"]/.test(content)) return true;  // CommonJS
        if (/typeof\s+define\s*===\s*['"]function['"]/.test(content)) return true;   // AMD
        if (/\(function\s*\(\s*global/.test(content)) return true;                    // UMD
        if (/module\.exports/.test(content)) return true;                             // CommonJS
        if (/exports\.\w+\s*=/.test(content)) return true;                            // CommonJS

        // Not enough info — assume not minified
        return false;
    }

    /**
     * Merge paths from original and normalized analysis.
     * For duplicate origin→destination pairs, keep the higher severity.
     */
    _mergePaths(origPaths, normPaths) {
        const pathMap = new Map();
        for (const p of origPaths) {
            const key = `${p.origin}->${p.destination}`;
            pathMap.set(key, p);
        }
        for (const p of normPaths) {
            const key = `${p.origin}->${p.destination}`;
            const existing = pathMap.get(key);
            if (!existing || p.severity > existing.severity) {
                pathMap.set(key, p);
            }
        }
        return Array.from(pathMap.values());
    }


    _isBenignUtility(content) {
        const trimmed = content.trim();
        if (this.benignExecutionRegex.test(trimmed)) {
            // Ensure no network or dangerous shell injection keywords exist in the same file
            const hasDangerous = /curl|wget|https?:\/\/|\bnc\b|netcat|\/dev\/tcp|\beval\b|base64|sh\s+-c|bash\s+-c/i.test(trimmed);
            return !hasDangerous;
        }
        return false;
    }

    /**
     * U1/W7: Detect DNS queries used as a data channel (dns.resolve/lookup family).
     * A query is data-bearing when its argument:
     *   - interpolates runtime values (template literal `${...}`),
     *   - concatenates values (`x + '.domain'`),
     *   - references a locally assembled identifier (built from env/os/concat/encoding),
     * or when encoding transforms co-present with any DNS sink call.
     * Plain literal lookups (`dns.resolve('example.com')`) stay plain connectivity.
     */
    _isDnsDataChannel(content) {
        const callRe = /(?:\bdns|require\(\s*['"]dns['"]\s*\))\s*\.\s*(?:resolve\w*|lookup\w*)\s*\(/g;
        if (!callRe.test(content)) return false;
        const encodingNearDns = /(?:Buffer\.from\s*\([^)]*,\s*['"]base64['"]|btoa\s*\(|Base64\.encode\s*\(|\.toString\(\s*['"]hex['"])/.test(content);
        callRe.lastIndex = 0;
        let m;
        while ((m = callRe.exec(content)) !== null) {
            const arg = this._extractCallArgs(content, m.index + m[0].length - 1);
            if (/\$\{/.test(arg)) return true;
            if (/[\w)\]'"]\s*\+\s*[\w'"`]/.test(arg)) return true;
            const trimmed = arg.trim();
            // First argument may be a bare identifier followed by a callback/config arg.
            const firstArg = trimmed.match(/^([\w$][\w$.]*)\s*(?:,|\))/);
            if (firstArg) {
                const root = firstArg[1].split('.')[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const assembled = new RegExp('\\b' + root + '\\s*=\\s*[^\n]*(?:\\$\\{|\\+|process\\.env\\b|\\bos\\.|Buffer\\.from)');
                if (assembled.test(content)) return true;
            }
        }
        return encodingNearDns;
    }

    /** Extract the argument text of a call whose open paren sits at `openParenIdx` (bounded). */
    _extractCallArgs(content, openParenIdx) {
        let depth = 1;
        const start = openParenIdx + 1;
        let i = start;
        while (i < content.length && depth > 0 && i - start < 600) {
            const ch = content[i];
            if (ch === '(') depth++;
            else if (ch === ')') depth--;
            i++;
        }
        return content.slice(start, Math.max(start, i - 1));
    }


    _calcChainSeverity(src, sink, hasTransform) {
        let base = (src === 'IMPLICIT' || src === 'HEURISTIC') ? 3 : 4;
        if (src === 'SECRET' && (sink === 'NETWORK' || sink === 'TCP_SOCKET')) base = 10;
        if (src === 'REMOTE_SOURCE' && (sink === 'EXECUTION' || sink === 'POWERSHELL_EXEC')) base = 10;
        if (src === 'BROWSER_DATA' && sink === 'DOM_EXFIL') base = 10;
        if (src === 'BROWSER_DATA' && sink === 'NETWORK') base = hasTransform ? 9 : 5;
        if (src === 'POWERSHELL_ENV' && (sink === 'POWERSHELL_EXEC' || sink === 'NETWORK')) base = 10;
        // U1/W7: data-bearing DNS channel = exfiltration-grade sink
        if (sink === 'DNS_CHANNEL') {
            if (src === 'SECRET' || src === 'POWERSHELL_ENV') base = 10;
            else if (src === 'BROWSER_DATA' || src === 'OBFUSCATED_CODE' || src === 'ARBITRARY_EXEC') base = 9;
            else if (src === 'SYSTEM') base = 8;
        }
        if (src === 'ARBITRARY_EXEC' && sink === 'EXECUTION') base = 9;
        if (src === 'OBFUSCATED_CODE' && (sink === 'EXECUTION' || sink === 'NETWORK')) base = 8;
        if (src === 'SECRET' && sink === 'FS_WRITE') base = 7;
        if (src === 'ARBITRARY_EXEC' && sink === 'FS_WRITE') base = 7;
        if (src === 'SYSTEM' && sink === 'FS_WRITE') base = 6;
        if (sink === 'TCP_SOCKET') base = 6;
        if (hasTransform && (sink === 'POWERSHELL_EXEC' || sink === 'EXECUTION')) base = 10;
        if (src === 'PROTOTYPE' && sink === 'EXECUTION') base = 10;
        if (src === 'SYSTEM' && sink === 'EXECUTION') base = 7;
        if (src === 'SYSTEM' && sink === 'PERSISTENCE') base = 6;
        if (hasTransform && base >= 5) base += 1; 
        return Math.min(10, base);

    }

    static trace(content) {
        if (!CapabilityGraph.instance) CapabilityGraph.instance = new CapabilityGraph();
        return CapabilityGraph.instance.trace(content);
    }
}

CapabilityGraph.instance = new CapabilityGraph();
module.exports = CapabilityGraph.instance;

