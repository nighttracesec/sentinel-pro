/**
 * Sentinel: Main Scanner Orchestrator (v6.5 - Hero Mode)
 */

'use strict';

const fs = require('fs');
const fsPromises = require('fs').promises;
const path = require('path');
const os = require('os');
const yaml = require('js-yaml');
const vm = require('vm');
const crypto = require('crypto');

const { detectInvisibleChars } = require('./detectors/unicode');
const { detectHighEntropy } = require('./detectors/entropy');
const { analyzeLifecycleScripts, analyzeTransitiveDeps, LEGITIMATE_LIFECYCLE_PACKAGES } = require('./lifecycle_filter');
const { analyzeLockfile } = require('./lockfile_filter');
const ScoringEngine = require('./scoring_engine');
const RiskOrchestrator = require('./risk_orchestrator');
const SemanticNormalizer = require('./semantic_normalizer');

// B4.12: Wire B4 channels into EvidenceDecision
const {ThreatIntel} = require('./threat_intel_v2');
const {NativeArtifact} = require('./native_artifact');
const { analyzeEmbeddedBinaries, hasIndependentMaliciousSignal, hasReviewableBinary, hasDangerousInternalBinary } = require('./embedded_binary');
const {SupplyChainIdentity} = require('./supply_chain_identity');
const {PrototypePollution} = require('./prototype_pollution');
const LifecycleGraph = require('./lifecycle_graph');
const Reachability = require('./reachability');
const PackageExecutionGraph = require('./package_execution_graph');
const vulnintel = require('./vulnerability_intel');
// B4.17: Dependency scanner for transitive analysis
const DependencyScanner = require('./dependency_scanner');
// B4.18: Dependency reachability analysis
const DependencyReachability = require('./dependency_reachability');
// B4.19: Obfuscation engine — decode and re-analyze
const { decodeObfuscated, analyzeDecoded } = require('./obfuscation_engine');
// M0: P0 gated policy — HIGH_CONFIDENCE_EXFIL_HOOK_TARGET → REVIEW only
const { applyP0GatedSignal } = require('./p0_gated_policy');

let compiledRules = [];

function mapIntent(type) {
    if (!type) return 'POLICY_VIOLATION';
    const upType = type.toUpperCase();
    if (upType.includes('EXFIL') || upType.includes('LEAK') || upType.includes('THEFT')) return 'EXFILTRATION';
    if (upType.includes('EXEC') || upType.includes('PROCESS') || upType.includes('SHELL') || upType.includes('SPAWN')) return 'EXECUTION';
    if (upType.includes('SECRET') || upType.includes('KEY') || upType.includes('ENV') || upType.includes('TOKEN')) return 'SECRET_ACCESS';
    if (upType.includes('OBFUSCATION') || upType.includes('ENTROPY') || upType.includes('BASE64') || upType.includes('EVASION') || upType.includes('RECONSTRUCTION')) return 'OBFUSCATION';
    if (upType.includes('LIFECYCLE') || upType.includes('INSTALL') || upType.includes('DEPENDENCY') || upType.includes('TYPOSQUATTING') || upType.includes('LOCKFILE')) return 'SUPPLY_CHAIN_TAMPERING';
    if (upType.includes('NETWORK') || upType.includes('FETCH') || upType.includes('HTTP') || upType.includes('HTTPS')) return 'NETWORK';
    if (upType.includes('C2') || upType.includes('SOCKET')) return 'C2';
    if (upType.includes('CI') || upType.includes('WORKFLOW')) return 'CI_CD_ABUSE';
    return 'POLICY_VIOLATION';
}


// The worker RiskOrchestrator scores signals from NUMERIC severity
// (Math.max(...severity) * 10). Findings that carry string severities
// ('HIGH'/'MEDIUM'...) produced NaN → riskScore 0 → a false green on a PR with
// real findings. Normalize to the numeric riskLevel convention (0-10) up front.
function normalizeSeverity(alert) {
    if (typeof alert.riskLevel === 'number' && isFinite(alert.riskLevel) && alert.riskLevel > 0) return alert.riskLevel;
    const map = { CRITICAL: 10, HIGH: 8, WARNING: 5, MEDIUM: 4, LOW: 2, INFO: 1 };
    return map[String(alert.severity || '').toUpperCase()] || 5;
}

// ── QW-0.5: Finding Enrichment (behind feature flag) ──────────────────────
// These functions enrich alert objects with fields the ScoringEngine needs.
// Activated by options.enrichFindings = true (default: false for backwards compat).

function deriveConfidence(alert) {
    const sev = alert.riskLevel || alert.severity || 5;
    if (sev >= 9) return 0.95;
    if (sev >= 7) return 0.85;
    if (sev >= 5) return 0.70;
    if (sev >= 3) return 0.55;
    return 0.40;
}

function deriveChainTags(alert) {
    const tags = [];
    const type = (alert.type || '').toUpperCase();
    if (type.includes('EXEC') || type.includes('PROCESS') || type.includes('SPAWN') || type.includes('SHELL')) tags.push('EXECUTION');
    if (type.includes('NETWORK') || type.includes('FETCH') || type.includes('HTTP') || type.includes('EXFIL')) tags.push('EXFILTRATION');
    if (type.includes('SECRET') || type.includes('KEY') || type.includes('ENV') || type.includes('TOKEN')) tags.push('SECRET');
    if (type.includes('OBFUSC') || type.includes('ENTROPY') || type.includes('BASE64') || type.includes('EVASION')) tags.push('OBFUSCATION');
    if (type.includes('LIFECYCLE') || type.includes('INSTALL') || type.includes('DEPENDENCY')) tags.push('SUPPLY_CHAIN');
    if (type.includes('PERSIST') || type.includes('FS') || type.includes('WRITE')) tags.push('PERSISTENCE');
    if (type.includes('COORDINATED') || type.includes('EXFIL')) tags.push('EXFILTRATION');
    if (type.includes('C2') || type.includes('KNOWN_C2')) tags.push('EXECUTION', 'EXFILTRATION');
    return tags;
}

function deriveSignals(alert) {
    if (alert.type === 'CAPABILITY_CHAIN' && Array.isArray(alert.evidence)) {
        return alert.evidence.filter(e => typeof e === 'string' && !e.startsWith('['));
    }
    // `line` is not always text: entropy/unicode/forensics detectors set it to a
    // numeric line number. Guard on the type or `.substring` throws and takes
    // down the whole scan (hosted repo scans are FAILED with no result).
    if (typeof alert.line === 'string' && alert.line) {
        return [alert.line.substring(0, 100)];
    }
    if (alert.script) {
        return [alert.script];
    }
    if (alert.evidence && typeof alert.evidence === 'string') {
        return alert.evidence.split('\n').filter(Boolean).slice(0, 3);
    }
    return [];
}

function deriveExploitability(alert) {
    const sev = alert.riskLevel || alert.severity || 5;
    const type = (alert.type || '').toUpperCase();
    // High exploitability for direct execution/exfil patterns
    if (type.includes('COORDINATED') || type.includes('C2') || type.includes('KNOWN_C2')) return 0.95;
    if (type.includes('EXEC') && type.includes('SECRET')) return 0.90;
    if (sev >= 9) return 0.85;
    if (sev >= 7) return 0.70;
    if (sev >= 5) return 0.55;
    return 0.40;
}

function enrichAlert(alert, filename, options = {}) {
    const enriched = {
        ...alert,
        _file: filename,
        _fullPath: options.fullPath || filename,
        intent: alert.intent || mapIntent(alert.type),
        confidence: deriveConfidence(alert),
        chainTags: deriveChainTags(alert),
        signals: deriveSignals(alert),
        severity: normalizeSeverity(alert),
    };
    
    // Optional fields (only set if context available)
    if (options.provenance) enriched.provenance = options.provenance;
    if (typeof options.isNewInDiff === 'boolean') enriched.isNewInDiff = options.isNewInDiff;
    enriched.exploitability = deriveExploitability(alert);
    
    return enriched;
}

// NPM-C1 G0: Check if file is documentation (README, docs, examples)
function isDocumentationFile(filename) {
    const fn = (filename || '').toLowerCase().replace(/\\/g, '/');
    const base = fn.split('/').pop();
    return base.startsWith('readme') || base.startsWith('changelog') || base.startsWith('contributing') ||
           base.startsWith('license') || base.endsWith('.md') || base.endsWith('.mdx') ||
           fn.includes('/docs/') || fn.includes('/doc/') || fn.includes('/example/') || fn.includes('/examples/');
}

function shouldRunRule(rule, filename) {
    if (!rule.fileType) return true;
    const fn = (filename || '').toLowerCase().replace(/\\/g, '/');
    const base = fn.split('/').pop();
    
    // NPM-C1 G0: Skip documentation files for secrets rules (README examples are not real secrets)
    if (rule.fileType === 'secrets' && isDocumentationFile(filename)) {
        return false;
    }
    
    // NPM-C1 G0: Skip minified files for string-reconstruction-obfuscation (common in bundled packages)
    if (rule.id === 'string-reconstruction-obfuscation' && base.endsWith('.min.js')) {
        return false;
    }
    
    // NPM-C1 G0: Skip documentation files for execution rules (README examples are not code)
    if ((rule.id === 'generic-shell-execution' || rule.id === 'string-reconstruction-obfuscation') && isDocumentationFile(filename)) {
        return false;
    }
    
    switch (rule.fileType) {
        case 'jenkins':
            return base === 'jenkinsfile' || base.startsWith('jenkinsfile.') || fn.endsWith('.groovy') || fn.endsWith('.gdsl');
        case 'github-actions':
            return fn.includes('.github/workflows/') && (fn.endsWith('.yml') || fn.endsWith('.yaml'));
        case 'gitlab-ci':
            return base === '.gitlab-ci.yml' || base === '.gitlab-ci.yaml';
        case 'circleci':
        case 'circlei':
            return fn.includes('.circleci/config.yml') || fn.includes('.circleci/config.yaml');
        case 'python':
            return fn.endsWith('.py') || base === 'requirements.txt' || base.startsWith('requirements-') || base === 'setup.py' || base === 'pyproject.toml' || base === 'pip.conf';
        case 'go':
            return fn.endsWith('.go') || base === 'go.mod' || base === 'go.sum';
        case 'rust':
            return fn.endsWith('.rs') || base === 'cargo.toml' || base === 'cargo.lock';
        case 'supply-chain':
            return base.endsWith('.json') || base.endsWith('.yaml') || base.endsWith('.yml') || base.endsWith('.lock') || base.endsWith('.toml') || base === '.npmrc' || base === 'go.mod' || base === 'requirements.txt' || base.startsWith('requirements-');
        default:
            return true;
    }
}

function loadRules() {
    compiledRules = [];
    const dir = path.join(__dirname, 'rules');
    if (fs.existsSync(dir)) {
        fs.readdirSync(dir).filter(f => f.endsWith('.yaml')).forEach(file => {
            try {
                const fileType = file.replace(/\.ya?ml$/, '');
                const rules = yaml.load(fs.readFileSync(path.join(dir, file), 'utf8')) || [];
                rules.forEach(rule => {
                    if (rule.pattern) {
                        rule.regex = new RegExp(rule.pattern, 'g');
                        rule.fileType = fileType;
                        compiledRules.push(rule);
                    }
                });
            } catch (err) {}
        });
    }
}
try { loadRules(); } catch (e) {}

const CapabilityGraph = require('./capability_graph');
const BehavioralIntent = require('./behavioral_intent');

// NPM-C1 G0: Filter CAPABILITY_CHAIN false positives — behavioral heuristics only
const LEGITIMATE_SOURCES = new Set(['PROTOTYPE']);

// Dangerous payload patterns — if ANY of these appear with EXECUTION, it's not benign
const DANGEROUS_EXEC_PAYLOADS = /(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh\s+-c|python|\bnc\b|\bnetcat\b|\/dev\/tcp|base64|atob|fromCharCode|eval\s*\(|new\s+Function)/;

// B4.16: Expanded obfuscation detection — covers Buffer.from, atob, unicode escapes
const OBFUSCATION_PATTERNS = /_0x[a-f0-9]{4,}|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|fromCharCode|atob\s*\(|Buffer\.from\s*\(|unescape\s*\(|new\s+Function|eval\s*\(/;

/**
 * U5: Co-occurring danger indicators for IMPLICIT→EXECUTION chains.
 * Returns the list of factors present (empty = benign pure-IMPLICIT chain):
 *   - SEMANTIC_DYNAMIC_EXECUTION: eval/Function/constructor-chain with a
 *     non-literal argument (dynamic payload, not `eval("literal")`).
 *   - REMOTE_SOURCE: network-read capability in the file. A true CapabilityGraph
 *     REMOTE_SOURCE would have become the chain origin — its co-occurrence with an
 *     IMPLICIT origin means attribution failed (fetch()/XHR style reads).
 *   - ENCODING: base64/hex decode transform or call present (decode-before-exec).
 *   - OBFUSCATION: obfuscation markers (_0x, fromCharCode, jsfuck control flow)
 *     or the graph's OBFUSCATION transform on the chain.
 */
function implicitExecDangerFactors(evidence, code) {
    const factors = [];
    if (/(?:eval\s*\(\s*(?!['"`])|new\s+(?:Async)?Function\s*\(\s*(?!['"`])|\[\s*['"]constructor['"]\s*\]\s*\[\s*['"]constructor['"]\s*\]|constructor\.constructor\s*\(|Reflect\.construct\s*\(\s*Function|globalThis\s*\[[^\]]*['"]eval['"]|require\s*\(\s*['"]vm['"]\s*\)\s*\.\s*runIn(?:Context|This)\s*\(\s*(?!['"`]))/.test(code)) {
        factors.push('SEMANTIC_DYNAMIC_EXECUTION');
    }
    if (/(?:fetch\s*\(|XMLHttpRequest|axios|\bhttps?\.(?:get|request)\b|require\s*\(\s*['"](?:node-fetch|got|undici|superagent)['"]\s*\))/.test(code)) {
        factors.push('REMOTE_SOURCE');
    }
    if ((evidence || []).some(e => e === 'ENCODING') || /(?:atob\s*\(|Buffer\.from\s*\([^)]*['"](?:base64|hex)['"]|toString\s*\(\s*['"](?:base64|hex)['"]\s*\)|unescape\s*\()/.test(code)) {
        factors.push('ENCODING');
    }
    if ((evidence || []).some(e => e === 'OBFUSCATION') || /(?:_0x[a-f0-9]{4,}|fromCharCode|while\s*\(\s*!!\[\])/.test(code)) {
        factors.push('OBFUSCATION');
    }
    return factors;
}

function isCapabilityChainFP(alert, filename, content) {
    if (alert.type !== 'CAPABILITY_CHAIN') return false;
    const evidence = alert.evidence || [];
    const origin = evidence[0] || '';
    const destination = evidence[evidence.length - 1] || '';
    const fn = (filename || '').toLowerCase().replace(/\\/g, '/');
    const code = content || '';

    // NOTE: Removed blanket IMPLICIT→NETWORK filter (was causing 22-package recall regression).
    // Legitimate library NETWORK chains (axios, express, etc.) produce severity ≤5 —
    // never reaching HIGH+ threshold, so FPR(High+) is unaffected.
    // Malicious form-exfil packages (cssyx, my-gh, etc.) use IMPLICIT→NETWORK chains
    // that MUST be kept for detection.

    // Filter 1b: SECRET→NETWORK without obfuscation/encoding — legitimate HTTP client pattern
    // Packages like axios, request read process.env and make HTTP calls.
    // This is normal library behavior, not data exfiltration.
    // Only filter when code lacks actual obfuscation indicators.
    if (origin === 'SECRET' && destination === 'NETWORK') {
        const hasObfuscation = /(?:_0x[a-f0-9]{4,}|\\x[0-9a-fA-F]{2}|fromCharCode|atob\s*\(|Base64\.(?:decode|encode)\s*\(|document\.cookie)/.test(code);
        if (!hasObfuscation) return true;
    }

    // Filter 1c: BROWSER_DATA→NETWORK without DOM exfiltration — legitimate browser library pattern
    // Libraries like axios use document.createElement('script') for JSONP transport.
    // Only flag when actual DOM exfil patterns (sendBeacon, prefetch, script injection) are present.
    // NPM-C2: Skip this filter when code has ACTUAL obfuscation (not just minified hex escapes)
    if (origin === 'BROWSER_DATA' && destination === 'NETWORK') {
        // Suspicious obfuscation: _0x variables, eval, fromCharCode, atob — NOT just \x escapes (common in minified code)
        const hasSuspiciousObfuscation = /(?:_0x[a-f0-9]{4,}|eval\s*\(|fromCharCode|atob\s*\()/.test(code);
        if (!hasSuspiciousObfuscation) {
            const hasDomExfil = /(?:sendBeacon|new\s+Image\(\)|createElement\s*\(\s*['"]link['"]\s*\)|\.href\s*=|\.appendChild\s*\(\s*\w+\s*\))/.test(code);
            if (!hasDomExfil) return true;
        }
    }

    // Source maps are build artifacts, never executed — always safe to filter
    const isSourceMap = content && content.startsWith('{"version":') && content.includes('"sources":[');
    if (isSourceMap) return true;

    // Filter 2: EXECUTION sink in long, well-structured file — legitimate CLI tool pattern
    // child_process.exec/spawn is benign in long files (>500 lines) without:
    //   - obfuscation
    //   - dangerous payload strings (wget, curl, base64, etc.)
    //   - network exfiltration
    // B4.16: Use DANGEROUS_EXEC_PAYLOADS + expanded OBFUSCATION_PATTERNS
    if (destination === 'EXECUTION') {
        const lineCount = content ? content.split('\n').length : 0;
        if (lineCount > 500) {
            const hasObfuscation = OBFUSCATION_PATTERNS.test(code);
            const hasDangerousPayload = DANGEROUS_EXEC_PAYLOADS.test(code);
            const hasNetworkExfil = /(?:fetch\s*\(|XMLHttpRequest|https?\.(?:get|request)|axios|nodemailer|dns\.resolve)/.test(code);
            if (!hasObfuscation && !hasDangerousPayload && !hasNetworkExfil) {
                return true;
            }
        }
    }

    // Filter 3: FS_WRITE in LONG, well-structured files without encryption or exfil —
    // legitimate file operations (e.g. mkdirp, rimraf write patterns in large libs).
    // Do NOT filter short files or files with crypto/encoding — those are suspicious.
    // B4.16: Use expanded OBFUSCATION_PATTERNS
    if (destination === 'FS_WRITE') {
        const lineCount = content ? content.split('\n').length : 0;
        if (lineCount > 500) {
            const hasNetworkExfil = /(?:fetch\s*\(|XMLHttpRequest|https?\.(?:get|request)|axios|nodemailer|dns\.resolve)/.test(code);
            const hasObfuscation = OBFUSCATION_PATTERNS.test(code);
            const hasCrypto = /(?:createCipher|createDecipher|scryptSync|randomBytes|crypto\.subtle)/.test(code);
            if (!hasNetworkExfil && !hasObfuscation && !hasCrypto) {
                return true;
            }
        }
    }

    // Filter 4: Standard library patterns (SYSTEM, PROTOTYPE) without obfuscation
    if (LEGITIMATE_SOURCES.has(origin) && !evidence.some(e => e.includes('OBFUSCATION') || e.includes('ENCODING'))) {
        return true;
    }

    // Filter 5 (U5): IMPLICIT source with EXECUTION destination (polyfills, standard JS patterns).
    // NOT applied when dangerous context co-occurs (see implicitExecDangerFactors):
    // dynamic eval/Function with non-literal args, remote fetch feeding the file, or
    // base64/hex decoding before execution (2fa-exe class: fetch() -> Buffer.from(base64)
    // -> eval(code)). fetch()-style reads evade CapabilityGraph source attribution (they
    // match no SOURCES entry), which is why the chain reads IMPLICIT — so the co-occurrence
    // check runs on raw code + transforms, not on the origin label alone.
    if (origin === 'IMPLICIT' && destination === 'EXECUTION') {
        const dangerFactors = implicitExecDangerFactors(evidence, code);
        if (dangerFactors.length === 0) {
            return true;
        }
        // Danger indicators co-occur — keep the chain flowing to EvidenceGraph and
        // stamp it so finalizeVerdict can enforce the fail-closed REVIEW floor.
        alert.u5DangerFactors = dangerFactors;
    }

    // Filter 6: Documentation files (README, docs) — not actual code
    if (fn.includes('readme') || fn.includes('changelog') || fn.includes('/docs/') || fn.includes('/doc/')) {
        return true;
    }

    return false;
}

// W3: install-phase hook names that justify INSTALL activation
const INSTALL_ACTIVATION_HOOKS = ['preinstall', 'install', 'postinstall'];
// U2: hooks whose file targets define the entry-point contract
const ENTRY_CONTRACT_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare'];
// U2: bound for inline lifecycle-target scans (mirrors K7 pipeline guard)
const MAX_LIFECYCLE_TARGET_BYTES = 512 * 1024;

function extractScriptFileTargets(cmd) {
    const out = [];
    const re = /(?:^|[\s&|;(])(?:node|npx|bun|deno)\s+(?:--[\w-]+(?:\s+|$))*['"]?([^\s'"&|;()`]+?\.(?:js|mjs|cjs))['"]?/gi;
    let m;
    while ((m = re.exec(cmd)) !== null) {
        const target = m[1];
        if (/^(?:https?:)?\/\//i.test(target)) continue;
        if (/node_modules[\\/]\.bin[\\/]/i.test(target)) continue;
        out.push(target);
    }
    return out;
}

function basenameOf(p) {
    return String(p || '').replace(/\\/g, '/').split('/').pop().toLowerCase();
}

// U2: an entry artifact is "hollow" when it is absent, empty, comment-only,
// or a bare console.log stub (decoy entry — 511fola pattern).
function isHollowEntry(content) {
    if (content == null || content === '') return true;
    if (typeof content !== 'string') return false;
    let s = content.replace(/\/\*[\s\S]*?\*\//g, ' ');
    s = s.replace(/(^|[^:"'])\/\/[^\n]*/g, '$1');
    s = s.replace(/\s+/g, '');
    if (s.length === 0) return true;
    return /^console\.(?:log|info|warn|error|debug)\((?:["'][^"']*["'])?\);?$/.test(s);
}

/**
 * U2: Entry-point contract evaluation.
 * Violation when install-phase hooks execute package files AND either
 *  (a) the scanned entry IS a hook target (real entry missing/empty_index —
 *      npm will execute this exact file at install time), or
 *  (b) hook targets exist but the scanned entry is hollow/decoy.
 */
function evaluateEntryArtifactContract(results, oracleCtx) {
    let pjRaw = oracleCtx.packageJson;
    if (!pjRaw) return null;
    let pj;
    try { pj = typeof pjRaw === 'string' ? JSON.parse(pjRaw) : pjRaw; } catch (e) { return null; }
    if (!pj || typeof pj !== 'object') return null;

    // NPM-C1 G0: well-known legitimate packages keep their classification
    if (pj.name && LEGITIMATE_LIFECYCLE_PACKAGES.has(pj.name)) return null;

    const scripts = pj.scripts || {};
    const targets = new Set();
    let hasHookTarget = false;
    const hooksUsed = [];
    for (const hook of ENTRY_CONTRACT_HOOKS) {
        const cmd = scripts[hook];
        if (typeof cmd !== 'string' || !cmd.trim()) continue;
        const found = extractScriptFileTargets(cmd);
        if (found.length > 0) {
            hasHookTarget = true;
            hooksUsed.push(hook);
            found.forEach(t => targets.add(t));
        }
    }
    if (!hasHookTarget) return null;

    const filename = results.filename || '';
    const scannedBase = basenameOf(filename);
    if (!scannedBase) return null;

    // Resolve hollowness: prefer supplied content, else read from disk
    let entryHollow;
    if (results.content != null && typeof results.content === 'string') {
        entryHollow = isHollowEntry(results.content);
    } else {
        entryHollow = true; // absent/unverifiable entry fails closed
        const root = oracleCtx.projectRoot || '';
        if (root && filename) {
            try {
                const abs = path.isAbsolute(filename) ? filename : path.join(root, filename);
                if (fs.existsSync(abs)) {
                    const stat = fs.statSync(abs);
                    if (stat.isFile() && stat.size <= MAX_LIFECYCLE_TARGET_BYTES) {
                        entryHollow = isHollowEntry(fs.readFileSync(abs, 'utf8'));
                    } else if (stat.isFile()) {
                        entryHollow = false; // substantial real entry on disk
                    }
                }
            } catch (e) { /* unreadable — keep fail-closed default */ }
        }
    }

    const normTargets = [...targets];
    const scannedIsTarget = normTargets.some(t => basenameOf(t) === scannedBase);

    // Locate readable target files that were not already scanned as the entry
    const root = oracleCtx.projectRoot || '';
    const targetHits = [];
    for (const rel of normTargets) {
        if (basenameOf(rel) === scannedBase) continue;
        if (!root) continue;
        try {
            const abs = path.isAbsolute(rel) ? rel : path.join(root, rel);
            if (fs.existsSync(abs) && fs.statSync(abs).isFile()) targetHits.push({ rel, abs });
        } catch (e) { /* skip unreachable target */ }
    }

    const violation = scannedIsTarget
        ? 'LIFECYCLE_TARGET_IS_ENTRY'
        : (entryHollow ? 'HOLLOW_ENTRY_WITH_LIFECYCLE_TARGET' : null);

    if (!violation && targetHits.length === 0) return null;
    return { violation, targetHits, hooksUsed, targets: normTargets };
}

// ── U2/U9 residual: package-level entry discovery ────────────────────────────
// Hook-based contracts miss three residual FN classes:
//   - main points at an HTML page whose <script src> wiring executes the real
//     payload (1uniswapinterface: main=index.html -> script.js redirect page)
//   - a clean conventional entry that hands execution to sibling modules
//     through local require()s at load time (1imit: index.js -> lib/writer.js
//     -> lib/private/prepare-writer.js obfuscated dropper)
//   - a zero-code entry whose entire threat surface is the declared dependency
//     cluster in package.json (0xmisoke: 0-byte index.js + 31 campaign deps)
// Discovery is targeted, never a whole-package sweep: only declared targets
// (bin/main/html scripts) plus the bounded local require closure of the entry.
const ENTRY_DISCOVERY_MAX_TARGETS = 12;
const MAX_MODULE_GRAPH_TARGETS = 16;
const MAX_MODULE_GRAPH_DEPTH = 4;
// U9: minimum declared runtime dependencies behind a hollow entry before the
// cluster becomes visible as a REVIEW signal. Scoped to this signal only.
const DEP_CLUSTER_MIN_PACKAGES = 10;
const HTML_SCRIPT_SRC_RE = /<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;

function resolveEntryJsTarget(root, ref) {
    let p = String(ref || '').trim();
    if (!p) return null;
    p = p.split('#')[0].split('?')[0];
    if (/^https?:\/\//i.test(p)) {
        // Remote asset: the locally shipped same-named file is the analyzable
        // artifact of what the page executes (1uniswapinterface serves
        // script.js from unpkg while shipping the identical copy).
        const base = p.replace(/\\/g, '/').split('/').pop() || '';
        if (!/\.(?:js|mjs|cjs)$/i.test(base)) return null;
        try {
            const abs = path.join(root, base);
            if (fs.existsSync(abs) && fs.statSync(abs).isFile()) return { rel: base, abs };
        } catch (e) { /* not shipped locally */ }
        return null;
    }
    p = p.replace(/\\/g, '/');
    if (!p || p.startsWith('/') || /^[a-z]:/i.test(p)) return null;
    // Reject traversal before touching the filesystem. A package.json is attacker
    // controlled inside an uploaded archive, so a main or bin field containing
    // parent-directory segments escaped the extraction root and made the scanner
    // analyse arbitrary .js on the host. The segment test also covers
    // percent- and backslash-encoded forms, which normalise to a literal
    // parent segment above.
    const segments = p.split('/');
    if (segments.includes('..') || segments.includes('node_modules')) return null;
    for (const suf of ['', '.js', '.mjs', '.cjs', '/index.js']) {
        const cand = p + suf;
        if (!/\.(?:js|mjs|cjs)$/i.test(cand)) continue;
        try {
            const abs = path.resolve(root, cand);
            // Defence in depth: confirm the resolved target is still inside root
            // even if a symlink inside the archive pointed elsewhere.
            const rootAbs = path.resolve(root) + path.sep;
            if (!abs.startsWith(rootAbs)) continue;
            if (fs.existsSync(abs) && fs.statSync(abs).isFile()) return { rel: cand, abs };
        } catch (e) { /* try next candidate */ }
    }
    return null;
}

function extractHtmlScriptRefs(content) {
    const out = [];
    HTML_SCRIPT_SRC_RE.lastIndex = 0;
    let m;
    while ((m = HTML_SCRIPT_SRC_RE.exec(String(content || ''))) !== null) out.push(m[1]);
    return out;
}

/**
 * U2: Resolve package-declared executable entries beyond lifecycle hooks:
 * bin artifacts and the main artifact (JS directly, or an HTML main that wires
 * local scripts via <script src>). Targets are existence-checked against disk;
 * refs whose basename was already the scanned entry only mark
 * scannedIsDeclaredTarget. Violation: the declared main is not consumable by
 * the Node runtime while executable wiring resolves to real JS artifacts —
 * there is no independently verifiable conventional entry.
 */
function evaluatePackageEntryDiscovery(results, oracleCtx) {
    const pjRaw = oracleCtx.packageJson;
    if (!pjRaw) return null;
    let pj;
    try { pj = typeof pjRaw === 'string' ? JSON.parse(pjRaw) : pjRaw; } catch (e) { return null; }
    if (!pj || typeof pj !== 'object') return null;
    if (pj.name && LEGITIMATE_LIFECYCLE_PACKAGES.has(pj.name)) return null;

    const root = oracleCtx.projectRoot || '';
    if (!root) return null;
    const scannedBase = basenameOf(results.filename || '');

    const resolved = [];
    let scannedIsDeclaredTarget = false;
    let mainIsNonJs = false;
    const pushRef = (ref, origin) => {
        if (resolved.length >= ENTRY_DISCOVERY_MAX_TARGETS) return;
        const hit = resolveEntryJsTarget(root, ref);
        if (!hit) return;
        if (scannedBase && basenameOf(hit.rel) === scannedBase) {
            scannedIsDeclaredTarget = true;
            return;
        }
        if (resolved.some(r => r.abs === hit.abs)) return;
        resolved.push({ rel: hit.rel, abs: hit.abs, origin });
    };

    if (typeof pj.bin === 'string') pushRef(pj.bin, 'bin');
    else if (pj.bin && typeof pj.bin === 'object') {
        Object.values(pj.bin).forEach(v => { if (typeof v === 'string') pushRef(v, 'bin'); });
    }

    if (typeof pj.main === 'string' && pj.main.trim()) {
        const mainRef = pj.main.trim();
        if (/\.(?:js|mjs|cjs)$/i.test(mainRef)) {
            pushRef(mainRef, 'main');
        } else if (/\.html?$/i.test(mainRef)) {
            mainIsNonJs = true;
            try {
                // Same containment rule as resolveEntryJsTarget: an uploaded
                // package.json must not be able to point "main" at an HTML file
                // outside the extraction root.
                const norm = mainRef.replace(/\\/g, '/');
                if (norm.startsWith('/') || /^[a-z]:/i.test(norm) || norm.split('/').includes('..')) throw new Error('traversal');
                const abs = path.resolve(root, norm);
                if (!abs.startsWith(path.resolve(root) + path.sep)) throw new Error('escape');
                const stat = fs.existsSync(abs) ? fs.statSync(abs) : null;
                if (stat && stat.isFile() && stat.size <= MAX_LIFECYCLE_TARGET_BYTES) {
                    extractHtmlScriptRefs(fs.readFileSync(abs, 'utf8'))
                        .forEach(src => pushRef(src, 'html:' + mainRef));
                }
            } catch (e) { /* unreadable main artifact */ }
        }
    }

    const violation = (mainIsNonJs && (scannedIsDeclaredTarget || resolved.length > 0))
        ? 'NON_JS_MAIN_WITH_EXECUTABLE_TARGETS'
        : null;
    if (!violation && resolved.length === 0) return null;
    return { violation, resolved, scannedIsDeclaredTarget, mainIsNonJs };
}

const MODULE_GRAPH_REQUIRE_RES = [
    /require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g,
    /\bimport\s+[\w*$ {},]+\s+from\s*['"](\.[^'"]+)['"]/g,
    /\bimport\s*['"](\.[^'"]+)['"]/g
];

function resolveRequireSpecifier(fromDir, spec) {
    const clean = String(spec || '').split('#')[0].split('?')[0];
    if (!clean.startsWith('.')) return null; // bare specifier / URL — out of scope
    let base;
    try { base = path.resolve(fromDir, clean); } catch (e) { return null; }
    for (const cand of [base, base + '.js', base + '.mjs', base + '.cjs', path.join(base, 'index.js')]) {
        try {
            if (!/\.(?:js|mjs|cjs)$/i.test(cand)) continue;
            if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
        } catch (e) { /* try next candidate */ }
    }
    return null;
}

/**
 * U2: Bounded local require/import closure of the scanned entry. A clean-looking
 * entry may execute sibling modules at load time (1imit pattern); those modules
 * are part of the entry's runtime surface. Depth/count/size-bounded — this is
 * NOT a whole-package sweep.
 */
function resolveModuleGraphTargets(entryContent, entryFilename, projectRoot) {
    if (!projectRoot || typeof entryContent !== 'string' || !entryContent || !entryFilename) return [];
    if (!/\.(?:js|mjs|cjs)$/i.test(String(entryFilename))) return [];
    const entryAbs = path.isAbsolute(entryFilename) ? entryFilename : path.join(projectRoot, entryFilename);
    const seen = new Set([entryAbs.toLowerCase()]);
    let frontier = [{ dir: path.dirname(entryAbs), content: entryContent }];
    const out = [];
    for (let depth = 0; depth < MAX_MODULE_GRAPH_DEPTH && frontier.length > 0 && out.length < MAX_MODULE_GRAPH_TARGETS; depth++) {
        const next = [];
        for (const node of frontier) {
            for (const re of MODULE_GRAPH_REQUIRE_RES) {
                re.lastIndex = 0;
                let m;
                while ((m = re.exec(node.content)) !== null) {
                    if (out.length >= MAX_MODULE_GRAPH_TARGETS) break;
                    const abs = resolveRequireSpecifier(node.dir, m[1]);
                    if (!abs) continue;
                    const key = abs.toLowerCase();
                    if (seen.has(key)) continue;
                    seen.add(key);
                    try {
                        const stat = fs.statSync(abs);
                        if (!stat.isFile() || stat.size > MAX_LIFECYCLE_TARGET_BYTES) continue;
                        const content = fs.readFileSync(abs, 'utf8');
                        out.push({ abs, depth: depth + 1, content });
                        next.push({ dir: path.dirname(abs), content });
                    } catch (e) { /* unreadable — skip */ }
                }
            }
        }
        frontier = next;
    }
    return out;
}

/**
 * U9: Dependency visibility. A hollow/tiny entry backed by a large declared
 * runtime dependency cluster ships no behavior of its own — its entire
 * install-time surface is the packages it pulls in (0xmisoke: 0-byte index.js
 * + 31 single-campaign deps). REVIEW-only signal; it can never BLOCK because
 * the reason string stays outside EvidenceDecision's malicious-reason set.
 */
function evaluateHollowEntryDependencyCluster(results, oracleCtx) {
    const pjRaw = oracleCtx.packageJson;
    if (!pjRaw) return null;
    let pj;
    try { pj = typeof pjRaw === 'string' ? JSON.parse(pjRaw) : pjRaw; } catch (e) { return null; }
    const deps = pj && pj.dependencies && typeof pj.dependencies === 'object'
        ? Object.keys(pj.dependencies)
        : [];
    if (deps.length < DEP_CLUSTER_MIN_PACKAGES) return null;

    // Hollowness of the scanned entry artifact: prefer supplied content, else
    // fail-closed disk read (same convention as the hook contract).
    let hollow;
    if (results.content != null && typeof results.content === 'string') {
        hollow = isHollowEntry(results.content);
    } else {
        hollow = true;
        const root = oracleCtx.projectRoot || '';
        const fname = results.filename || '';
        if (root && fname) {
            try {
                const abs = path.isAbsolute(fname) ? fname : path.join(root, fname);
                if (fs.existsSync(abs)) {
                    const stat = fs.statSync(abs);
                    if (stat.isFile() && stat.size <= MAX_LIFECYCLE_TARGET_BYTES) {
                        hollow = isHollowEntry(fs.readFileSync(abs, 'utf8'));
                    } else if (stat.isFile()) {
                        hollow = false;
                    }
                }
            } catch (e) { /* unreadable — keep fail-closed default */ }
        }
    }
    if (!hollow) return null;
    return { count: deps.length, names: deps.slice(0, 40) };
}

function _analyzeFileSync(filename, content, authorMeta = null, options = { mode: 'local' }) {
    const results = { filename, content, timestamp: new Date().toISOString(), alerts: [], authorMeta };

    // W3: derive INSTALL activation from lifecycle hooks at SCAN side —
    // EvidenceGraph needs activation context too, not just EvidenceDecision.
    let egActivationScore = options.activationScore || 5;
    let derivedActivationContext = options.activationContext || null;
    if ((!options.activationScore || options.activationScore < 10) && Array.isArray(options.lifecycleScripts)) {
        if (options.lifecycleScripts.some(s => INSTALL_ACTIVATION_HOOKS.includes(String(s)))) {
            egActivationScore = 10;
            if (!derivedActivationContext) derivedActivationContext = 'INSTALL';
        }
    }
    results.activationContext = derivedActivationContext || undefined;
    
    // 1. Capability Graph Trace (v7.0 - Single-file)
    const capabilities = CapabilityGraph.trace(content);

    // --- C4.2: EvidenceGraph causal analysis per-file ---
    // EvidenceGraph requires file content for dataflow analysis.
    // Produces EVIDENCE_PATH alerts. Raw CAPABILITY_CHAIN alerts
    // lacking causal evidence are downgraded below BLOCK threshold.
    const EvidenceGraph = require('./evidence_graph');
    const eg = new EvidenceGraph();
    const egPaths = [];

    capabilities.paths.forEach(p => {
        const evidenceArr = [p.origin, ...p.intermediate, p.destination];
        if (p.isHeuristic) evidenceArr.unshift('[HEURISTIC]');

        const alert = {
            type: `CAPABILITY_CHAIN`,
            description: `Detected dangerous capability flow: ${p.origin} -> ${p.destination}`,
            riskLevel: p.severity,
            classification: 'SECURITY',
            evidence: evidenceArr,
            heuristicReasons: p.heuristicReasons || null
        };

        // NPM-C1 G0: Filter false positives — behavioral heuristics
        if (isCapabilityChainFP(alert, filename, content)) {
            return; // skip — already identified as FP
        }

        // NPM-C4.1: Behavioral Intent Analysis for high-severity chains
        // Intent analysis separates "has capability" from "uses it maliciously"
        if (p.severity >= 9) {
            const intent = BehavioralIntent.analyzeCapabilityChain(p, content, filename);
            if (intent.intent === 'BENIGN' && intent.confidence >= 0.7) {
                // U4: sev >= 9 chains are never silently discarded. Stylistic signals
                // (try/catch, comments) can read BENIGN at high confidence and would
                // hard-skip real REMOTE->EXECUTION chains. Degrade to review-tier and
                // keep the chain flowing through EvidenceGraph/EvidenceDecision.
                alert.riskLevel = Math.min(alert.riskLevel, 6);
                alert.intentFlag = 'REVIEW_REQUIRED';
                alert.description += ' [INTENT: BENIGN@' + Number(intent.confidence).toFixed(2) + ' — REVIEW_REQUIRED]';
            }
            if (intent.intent === 'AMBIGUOUS') {
                // Insufficient context — downgrade to REVIEW (riskLevel 6, below BLOCK threshold)
                alert.riskLevel = Math.min(alert.riskLevel, 6);
                alert.description += ' [INTENT: AMBIGUOUS — insufficient context for BLOCK]';
            }
        }

        // C4.2: EvidenceGraph — confirm causal evidence path
        const capOutput = { paths: [p] };
        const ePaths = eg.analyzeFile(capOutput, filename, content, {
            activationScore: egActivationScore,
            lifecycleScripts: options.lifecycleScripts || [],
            persona: options.persona || 'UNKNOWN'
        });
        egPaths.push(...ePaths);

        // If EvidenceGraph confirms a causal path with BLOCK-level severity, add EVIDENCE_PATH alert
        const blockPaths = ePaths.filter(ep => ep.severity >= 7 && ep.confidence >= 0.5);
        if (blockPaths.length > 0) {
            for (const bp of blockPaths) {
                results.alerts.push({
                    type: 'EVIDENCE_PATH',
                    description: `Causal evidence: ${bp.source.type} -> ${bp.transforms.map(t => t.type).join(' -> ')}${bp.transforms.length ? ' -> ' : ''}${bp.sink.type} [${bp.intent}]`,
                    riskLevel: bp.severity,
                    classification: 'SECURITY',
                    evidence: bp.evidence || [],
                    heuristicReasons: [
                        { signal: 'source', weight: bp.source.specificity || 0.3 },
                        { signal: 'sink', weight: bp.sink.specificity || 0.3 },
                        { signal: 'confidence', weight: bp.confidence || 0 },
                        { signal: 'activation', weight: 0.2 }
                    ],
                    crossFile: bp.crossFile || false,
                    _evidencePath: bp
                });
            }
        } else {
            // No confirmed causal path — keep alert but mark it
            // EvidenceDecision will decide if BLOCK is warranted
            alert._evidenceGraphConfirmed = false;
            results.alerts.push(alert);
        }
    });

    // 1b. Cross-file analysis (Phase 2 - ProgramGraph + ActivationGraph + CrossFileTaint)
    if (options.programGraph) {
        const graph = options.programGraph;
        
        // Build ActivationGraph for reachability analysis
        const ActivationGraph = require('./activation_graph');
        const actGraph = new ActivationGraph(graph);
        actGraph.build();
        
        // Build CrossFileTaint for data flow analysis
        const CrossFileTaint = require('./cross_file_taint');
        const taintGraph = new CrossFileTaint(graph);
        taintGraph.build();
        
        // Check for cross-file taint paths (highest priority)
        const taintPaths = taintGraph.getTaintPaths();
        for (const tp of taintPaths) {
            const sinkRel = require('path').relative(graph.rootDir, tp.sinkFile).replace(/\\/g, '/');
            if (sinkRel === filename || filename === sinkRel) {
                // This file is the sink — add cross-file taint alert
                const existingCrossFile = results.alerts.find(a => a.type === 'CROSS_FILE_TAINT');
                if (!existingCrossFile) {
                    results.alerts.push({
                        type: 'CROSS_FILE_TAINT',
                        description: `Cross-file taint: ${tp.sourceTypes.join(',')} -> ${tp.sinkTypes.join(',')} via ${path.basename(tp.sourceFile)}`,
                        riskLevel: tp.severity,
                        classification: 'SECURITY',
                        evidence: tp.evidence,
                        crossFile: true
                    });
                }
            }
        }
        
        // Check for cross-file source→sink flows
        const crossFileSinks = /(?:child_process|exec|eval|fetch|https?\.(?:get|post|request)|writeFile|writeFileSync|appendFile|execSync|spawn)/;
        const crossFileSources = /(?:process\.env|os\.(?:hostname|userInfo|homedir)|document\.cookie|localStorage)/;
        
        const crossPaths = graph.getCrossFilePaths(crossFileSources, crossFileSinks);
        for (const cp of crossPaths) {
            const relPath = require('path').relative(graph.rootDir, cp.sinkFile).replace(/\\/g, '/');
            if (relPath === filename || filename === relPath) {
                // This file is the sink — check if the source is in a different file
                const sourceRel = require('path').relative(graph.rootDir, cp.sourceFile).replace(/\\/g, '/');
                const alert = {
                    type: 'CAPABILITY_CHAIN',
                    description: `Cross-file dangerous flow: source in ${sourceRel} -> sink in ${relPath}`,
                    riskLevel: 7,
                    classification: 'SECURITY',
                    evidence: ['[CROSS-FILE]', `source: ${sourceRel}`, `sink: ${relPath}`],
                    crossFile: true
                };
                if (!results.alerts.find(a => a.type === 'CAPABILITY_CHAIN' && a.crossFile)) {
                    results.alerts.push(alert);
                }
            }
        }
        
        // Check for native addon with dangerous exports
        if (graph.hasNativeAddon()) {
            const hasDangerousExport = /(?:module\.exports|exports?\.\w+|export)\s*[=:{].*(?:decrypt|encrypt|exec|spawn|eval)/s.test(content) ||
                                       /(?:decrypt|encrypt|exec|spawn|eval)/.test(content);
            if (hasDangerousExport) {
                results.alerts.push({
                    type: 'NATIVE_ADDON_DANGER',
                    description: 'Native addon with dangerous capabilities (decrypt/exec)',
                    riskLevel: 9,
                    classification: 'SECURITY',
                    evidence: ['[NATIVE-ADDON]', filename]
                });
            }
        }
        
        // Check for lifecycle scripts that execute code
        const lifecycle = graph.hasLifecycleExecution();
        if (lifecycle.length > 0 && filename === 'package.json') {
            for (const script of lifecycle) {
                if (/(?:curl|wget|fetch|download|install|exec|eval|require|node\s)/.test(script.command)) {
                    results.alerts.push({
                        type: 'LIFECYCLE_EXECUTION',
                        description: `Lifecycle script "${script.name}" executes code: ${script.command.substring(0, 200)}`,
                        riskLevel: 8,
                        classification: 'SECURITY',
                        evidence: ['[LIFECYCLE]', script.name, script.command.substring(0, 200)]
                    });
                }
            }
        }
        
        // Check for sensitive data flowing to external dependencies
        const sensitiveFlows = graph.detectSensitiveDataWithExternalCalls();
        for (const flow of sensitiveFlows) {
            if (flow.file.includes(filename) || filename.includes(flow.file.split('/').pop())) {
                // Filter out Node.js built-in modules and known-safe npm packages
                const safeLibs = new Set([
                    // Node.js built-ins
                    'fs', 'path', 'http', 'https', 'net', 'url', 'os', 'crypto',
                    'stream', 'util', 'events', 'buffer', 'child_process', 'cluster',
                    'dgram', 'dns', 'readline', 'tls', 'zlib', 'assert', 'querystring',
                    'string_decoder', 'timers', 'tty', 'v8', 'vm', 'worker_threads',
                    // Common legitimate npm packages
                    'ip', 'validator', 'chalk', 'debug', 'lodash', 'underscore', 'moment',
                    'axios', 'node-fetch', 'cross-fetch', 'mime-types', 'mime', 'content-type',
                    'media-typer', 'cookie', 'cookie-signature', 'cookie-parser',
                    'depd', 'on-finished', 'on-headers', 'parseurl', 'encodeurl', 'escape-html',
                    'etag', 'fresh', 'range-parser', 'statuses', 'http-errors', 'ms',
                    'bytes', 'raw-body', 'type-is', 'accepts', 'negotiator',
                    'setprototypeof', 'safe-buffer', 'inherits', 'delegates', 'forwarded',
                    'proxy-addr', 'ipaddr.js', 'body-parser', 'send', 'serve-static',
                    'destroy', 'unpipe', 'toidentifier', 'array-flatten', 'vary',
                    'path-to-regexp', 'utils-merge', 'encodeurl', 'escape-html',
                    'finalhandler', 'cors', 'helmet', 'express-rate-limit',
                    'compression', 'morgan', 'multer', 'xss', 'hpp',
                    'express-mongo-sanitize', 'jsonwebtoken', 'bcrypt', 'passport',
                    'winston', 'bunyan', 'pino', 'log4js', 'zod', 'joi', 'yup', 'ajv',
                    'mongoose', 'sequelize', 'knex', 'typeorm', 'redis', 'ioredis',
                    'sharp', 'jimp', 'cheerio', 'marked', 'highlight.js',
                    'bluebird', 'async', 'semver', 'uuid', 'nanoid', 'minimist',
                    'mkdirp', 'rimraf', 'glob', 'minimatch', 'fs-extra',
                    'ws', 'socket.io', 'nodemailer', 'form-data',
                    'commander', 'inquirer', 'yargs', 'meow', 'ora',
                    'dotenv', 'cross-env', 'concurrently', 'nodemon', 'pm2',
                    'webpack', 'rollup', 'esbuild', 'vite', 'parcel',
                    'typescript', 'babel', 'eslint', 'prettier', 'stylelint',
                    'jest', 'mocha', 'chai', 'ava', 'vitest', 'cypress', 'playwright',
                ]);
                if (safeLibs.has(flow.externalDep)) continue;
                
                // Severity 9: sensitive data flowing to unknown external dependency = network exfiltration
                results.alerts.push({
                    type: 'DEPENDENCY_CHAIN',
                    description: `Sensitive data flows to external dependency: ${flow.externalDep}.${flow.call.split('(')[0]}()`,
                    riskLevel: 9,
                    classification: 'SECURITY',
                    evidence: flow.evidence,
                    crossFile: true
                });
            }
        }
        
        // Check for suspicious dependencies in package.json
        if (filename === 'package.json' && graph.npmDependencies) {
            const suspiciousDeps = [];
            for (const [dep, ver] of Object.entries(graph.npmDependencies)) {
                // Flag child_process as dependency (should be built-in, not npm)
                if (dep === 'child_process') {
                    suspiciousDeps.push({ name: dep, reason: 'child_process is a built-in module, should not be an npm dependency' });
                }
                // Flag known malicious patterns
                if (/(?:evil|malware|backdoor|trojan|steal|exfil|keylog)/i.test(dep)) {
                    suspiciousDeps.push({ name: dep, reason: 'Dependency name contains suspicious keywords' });
                }
            }
            if (suspiciousDeps.length > 0) {
                results.alerts.push({
                    type: 'SUSPICIOUS_DEPENDENCY',
                    description: `Suspicious dependencies: ${suspiciousDeps.map(d => d.name).join(', ')}`,
                    riskLevel: 9,
                    classification: 'SECURITY',
                    evidence: ['[DEPENDENCY-CHAIN]', ...suspiciousDeps.map(d => `${d.name}: ${d.reason}`)]
                });
            }
        }
        
        // Check for suspicious external data flows (broader pattern)
        const extFlows = graph.detectExternalDataFlow();
        for (const flow of extFlows) {
            if (flow.file.includes(filename) || filename.includes(flow.file.split('/').pop())) {
                const safeLibsExt = new Set([
                    'fs', 'path', 'http', 'https', 'net', 'url', 'os', 'crypto',
                    'stream', 'util', 'events', 'buffer', 'child_process', 'cluster',
                    'assert', 'querystring', 'string_decoder', 'timers', 'tty', 'v8', 'vm',
                    'ip', 'validator', 'chalk', 'debug', 'lodash', 'underscore', 'moment',
                    'axios', 'node-fetch', 'cross-fetch', 'mime-types', 'mime', 'content-type',
                    'media-typer', 'cookie', 'cookie-signature', 'depd', 'on-finished', 'on-headers',
                    'parseurl', 'encodeurl', 'escape-html', 'etag', 'fresh', 'range-parser',
                    'statuses', 'http-errors', 'ms', 'bytes', 'raw-body', 'type-is', 'accepts',
                    'negotiator', 'setprototypeof', 'safe-buffer', 'inherits', 'forwarded',
                    'proxy-addr', 'ipaddr.js', 'body-parser', 'send', 'serve-static',
                    'destroy', 'unpipe', 'toidentifier', 'array-flatten', 'vary',
                    'path-to-regexp', 'finalhandler', 'cors', 'helmet', 'ws', 'socket.io',
                    'bluebird', 'async', 'semver', 'uuid', 'minimist', 'mkdirp', 'rimraf',
                    'glob', 'minimatch', 'fs-extra', 'commander', 'inquirer', 'yargs',
                    'winston', 'bunyan', 'zod', 'joi', 'mongoose', 'redis', 'ioredis',
                    'nodemailer', 'form-data', 'jsonwebtoken', 'bcrypt', 'passport',
                    'sharp', 'cheerio', 'marked', 'highlight.js',
                    'webpack', 'rollup', 'esbuild', 'vite', 'parcel',
                    'typescript', 'babel', 'eslint', 'prettier',
                    'jest', 'mocha', 'chai', 'ava', 'vitest',
                    'dotenv', 'cross-env', 'nodemon', 'pm2',
                ]);
                if (safeLibsExt.has(flow.externalDep)) continue;
                
                // Only add if not already covered by sensitive flows
                if (!results.alerts.find(a => a.type === 'DEPENDENCY_CHAIN' && a.evidence && a.evidence.includes(`requires: ${flow.externalDep}`))) {
                    results.alerts.push({
                        type: 'DEPENDENCY_CHAIN',
                        description: `External dependency receives data: ${flow.externalDep}`,
                        riskLevel: 7,
                        classification: 'SECURITY',
                        evidence: flow.evidence,
                        crossFile: true
                    });
                }
            }
        }
    }

    // 1c. Dependency Closure analysis (Phase 3 - C3)
    if (options.dependencyClosure) {
        const closure = options.dependencyClosure;
        
        // Analyze suspicious patterns
        closure.analyzeSuspiciousPatterns();
        
        const summary = closure.getSummary();
        
        // Check for suspicious dependencies
        for (const suspicious of summary.suspicious) {
            const depPath = closure.getDependencyPath(suspicious.name);
            const provenance = closure.getProvenance(suspicious.name);
            
            // Only add alert for the root file being scanned
            if (filename === 'package.json' || filename.endsWith('.js')) {
                const reasons = suspicious.reasons.join(', ');
                const pathStr = provenance ? provenance.dependencyPath.join(' -> ') : 'unknown';
                
                results.alerts.push({
                    type: 'DEPENDENCY_CLOSURE',
                    description: `Suspicious dependency: ${suspicious.name}@${suspicious.version} (${reasons})`,
                    riskLevel: suspicious.reasons.includes('TYPOSQUATTING') ? 10 :
                              suspicious.reasons.includes('VERSION_ANOMALY') ? 9 :
                              suspicious.reasons.includes('UNKNOWN_VERSION_ANOMALY') ? 9 :
                              suspicious.reasons.includes('LIFECYCLE_ACTIVATED') ? 8 :
                              suspicious.reasons.includes('SUSPICIOUS_NAME') ? 8 :
                              suspicious.reasons.includes('UNREACHABLE_SUSPICIOUS') ? 8 : 7,
                    classification: 'SECURITY',
                    evidence: [
                        '[DEPENDENCY-CLOSURE]',
                        `package: ${suspicious.name}@${suspicious.version}`,
                        `reasons: ${reasons}`,
                        `reachable: ${suspicious.reachable}`,
                        `activated: ${suspicious.activated}`,
                        `path: ${pathStr}`
                    ],
                    provenance: provenance,
                    crossFile: true
                });
            }
        }
        
        // Check for unresolvable packages (UNKNOWN status, never silent PASS)
        for (const unresolved of summary.unresolvable) {
            if (unresolved.depth <= 2) { // Only report direct dependencies
                results.alerts.push({
                    type: 'DEPENDENCY_UNRESOLVABLE',
                    description: `Cannot resolve dependency: ${unresolved.name}@${unresolved.version} (${unresolved.reason})`,
                    riskLevel: 5,
                    classification: 'WARNING',
                    evidence: [
                        '[DEPENDENCY-UNRESOLVABLE]',
                        `package: ${unresolved.name}@${unresolved.version}`,
                        `reason: ${unresolved.reason}`,
                        `depth: ${unresolved.depth}`
                    ],
                    analysisStatus: 'INCOMPLETE'
                });
            }
        }
        
        // Check for lifecycle-activated suspicious dependencies
        for (const pkg of closure.packages.values()) {
            if (pkg.activated && pkg.suspicious && filename === 'package.json') {
                const provenance = closure.getProvenance(pkg.name);
                results.alerts.push({
                    type: 'LIFECYCLE_DEPENDENCY_ACTIVATION',
                    description: `Lifecycle-activated suspicious dependency: ${pkg.name}@${pkg.version}`,
                    riskLevel: 9,
                    classification: 'SECURITY',
                    evidence: [
                        '[LIFECYCLE-DEPENDENCY]',
                        `package: ${pkg.name}@${pkg.version}`,
                        `reasons: ${pkg.suspiciousReasons.join(', ')}`,
                        `activation: lifecycle script`
                    ],
                    provenance: provenance,
                    crossFile: true
                });
            }
        }
    }

    // C3.1: UNRESOLVABLE never auto-BLOCKs.
    // DependencyClosure alerts remain at their natural severity.
    // BLOCK requires direct evidence in the scanned code, not inference from
    // unresolvable/unknown dependencies. The analysis pipeline on resolved
    // dependencies (CapabilityGraph, CrossFileTaint, etc.) provides the evidence.

    const lines = content.split('\n').slice(0, 10000);
    let suspiciousActivity = false;

    // U8b: Bounded rules pass — skip compiled regex rules when any line exceeds
    // the safety threshold. Pathological single-line bundles (e.g., 4MB eval(atob()))
    // cause catastrophic backtracking in certain regexes (discord-bot-token).
    // The CapabilityGraph guard (U8) handles source-sink analysis; this guard
    // protects the secrets/supply-chain rules pass specifically.
    const MAX_RULE_LINE_BYTES = 16 * 1024; // 16 KB per line
    const hasOversizedLine = lines.some(l => l.length > MAX_RULE_LINE_BYTES);

    // 1. Regex Rule Matching (Domain Gated)
    if (hasOversizedLine) {
        results.alerts.push({
            type: 'OVERSIZED_INPUT_RULES_SKIP',
            description: `Compiled rules pass skipped: single line exceeds ${MAX_RULE_LINE_BYTES} bytes (${content.length} bytes total)`,
            riskLevel: 3,
            classification: 'SYSTEM',
            line: '(rules pass bypassed - U8b bounded analysis)'
        });
    } else {
        lines.forEach((line, index) => {
            compiledRules.forEach(rule => {
                if (!shouldRunRule(rule, filename)) return;
                if (rule.id === 'prototype-pollution-tamper') {
                    const trimmed = line.trim();
                    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
                        return;
                    }
                }
                rule.regex.lastIndex = 0;
                if (rule.regex.test(line)) {
                    suspiciousActivity = true;
                    results.alerts.push({
                        line_number: index + 1,
                        type: rule.id,
                        description: rule.description,
                        riskLevel: rule.severity,
                        classification: 'SECURITY',
                        line: line.trim().substring(0, 500)
                    });
                }
            });
        });
    }

    // 2. SEMANTIC INTENT ANALYSIS (v6.6 - Informative intent tagging, zero false-alarm inflation)
    const semanticNodes = SemanticNormalizer.analyze(content);
    semanticNodes.forEach(node => {
        results.alerts.push({
            type: `SEMANTIC_${node}`,
            description: `Normalized semantic intent detected: ${node}`,
            riskLevel: 1,
            classification: 'SECURITY',
            intent: mapIntent(`SEMANTIC_${node}`)
        });
    });


    // 3.5 THREAT INTELLIGENCE / IOC MATCHING (v6.10)
    // Offline seed IOCs + dynamic overlay. Matches full URLs, quoted domains and
    // hostname: literals (e.g. hostname: 'c2-relay.xyz' or spawn nc args).
    const ThreatIntel = require('./threat_intel');
    const iocContext = { isLifecycleScript: /package\.json$/.test(filename) };
    const flaggedIocs = [];
    for (const ioc of ThreatIntel.getIOCList()) {
        const domEsc = ioc.domain.replace(/\./g, '\\.');
        const iocRe = new RegExp(`(?:https?://|['"\`]|hostname\\s*[:=]\\s*['"\`])[^'"\`\\s]*${domEsc}`, 'i');
        if (iocRe.test(content)) flaggedIocs.push(ioc);
    }
    flaggedIocs.forEach(ioc => {
        suspiciousActivity = true;
        results.alerts.push({
            type: 'KNOWN_C2_DOMAIN',
            description: `Known ${ioc.campaign || 'malicious'} domain referenced in diff: ${ioc.domain}.`,
            riskLevel: ioc.severity === 'CRITICAL' ? 10 : ioc.severity === 'HIGH' ? 8 : ioc.severity === 'MEDIUM' ? 5 : 2,
            classification: 'SECURITY',
            intent: 'C2',
            evidence: [ioc.domain]
        });
    });

    // 4. Obfuscation & Entropy
    if (suspiciousActivity || content.length > 5000) {
        const entropyAlerts = detectHighEntropy(content, filename);
        entropyAlerts.forEach(a => results.alerts.push({
            line_number: a.line,
            type: a.type,
            description: a.message,
            riskLevel: a.riskLevel || (a.severity === 'CRITICAL' ? 10 : 4),
            classification: 'OBFUSCATION',
            intent: 'OBFUSCATION'
        }));
    }

    // B4.19: Obfuscation Engine — decode and re-analyze encoded payloads
    const decodedPayloads = decodeObfuscated(content, filename);
    if (decodedPayloads.length > 0) {
        const obfSignals = analyzeDecoded(decodedPayloads, filename);
        obfSignals.forEach(a => results.alerts.push({
            type: a.type,
            description: a.message,
            riskLevel: a.riskLevel || 7,
            classification: 'OBFUSCATION',
            intent: 'OBFUSCATION',
            severity: a.severity >= 9 ? 'CRITICAL' : a.severity >= 7 ? 'HIGH' : 'MEDIUM',
            evidence: a.evidence,
            source: 'obfuscation_engine',
            decoded: a.decoded,
            encoding: a.encoding
        }));
    }


    results.alerts.push(...detectInvisibleChars(content).map(a => ({ ...a, classification: 'SECURITY', intent: 'OBFUSCATION' })));

    if (filename.match(/(package\.json|pnpm-lock\.yaml|yarn\.lock)$/i)) {
        results.alerts.push(...analyzeLifecycleScripts(content, authorMeta).map(a => ({ ...a, classification: 'POLICY', intent: 'SUPPLY_CHAIN_TAMPERING' })));
    }

    if (filename.match(/package-lock\.json$/i)) {
        results.alerts.push(...analyzeLockfile(content).map(a => ({ ...a, classification: 'POLICY', intent: 'SUPPLY_CHAIN_TAMPERING' })));
    }

    // Ensure all alerts have an intent
    results.alerts.forEach(a => {
        if (!a.intent) a.intent = mapIntent(a.type);
    });

    // QW-0.5: Enrich findings when feature flag is enabled
    if (options.enrichFindings) {
        results.alerts = results.alerts.map(a => enrichAlert(a, filename, {
            provenance: options.provenance || 'UNKNOWN',
            isNewInDiff: options.isNewInDiff,
        }));
    }

    return results;
}

async function scanFile(filename, content, authorMeta = null, options = { mode: 'local' }) {
    return _analyzeFileSync(filename, content, authorMeta, options);
}

async function scanDirectory(dirPath, repoId = null, depth = 5, options = { mode: 'local', profile: 'DEFAULT' }) {
    const absRoot = path.resolve(dirPath);
    const results = { threats: 0, filesScanned: 0, rawAlerts: [], riskScore: 0, filesScanFailed: 0, alertsEnrichFailed: 0, degradationSamples: [] };
    const fileQueue = [];

    async function collect(currentPath, d) {
        if (d < 0) return;
        const items = await fsPromises.readdir(currentPath).catch(() => []);
        for (const item of items) {
            if (item === 'node_modules' || item === '.git') continue;
            const fullPath = path.join(currentPath, item);
            const stats = await fsPromises.lstat(fullPath).catch(() => null);
            if (!stats) continue;
            if (stats.isDirectory()) await collect(fullPath, d - 1);
            else if (stats.isFile()) fileQueue.push({ fullPath, item, stats });
        }
    }
    await collect(absRoot, depth);

    // ── Package context for finalizeVerdict ──
    // Read package.json to provide package-level context that U2/U9/W3/W6 need.
    let packageJson = null;
    let packageName = '';
    let packageVersion = '';
    let primaryEntry = null;
    let primaryContent = null;
    try {
        const pjRaw = await fsPromises.readFile(path.join(absRoot, 'package.json'), 'utf8').catch(() => null);
        if (pjRaw) {
            packageJson = JSON.parse(pjRaw);
            packageName = packageJson.name || '';
            packageVersion = packageJson.version || '';
            // Resolve primary entry: main field → index.js
            const mainField = packageJson.main || 'index.js';
            const mainPath = path.join(absRoot, mainField);
            if (fs.existsSync(mainPath)) {
                primaryEntry = mainField;
                primaryContent = await fsPromises.readFile(mainPath, 'utf8').catch(() => null);
            } else if (fs.existsSync(path.join(absRoot, 'index.js'))) {
                primaryEntry = 'index.js';
                primaryContent = await fsPromises.readFile(path.join(absRoot, 'index.js'), 'utf8').catch(() => null);
            }
        }
    } catch (e) { /* no package.json or unparseable — continue with defaults */ }

    for (const file of fileQueue) {
        results.filesScanned++;
        const content = await fsPromises.readFile(file.fullPath, 'utf8').catch(() => null);
        if (!content) continue;
        let scan;
        try {
            scan = await scanFile(file.item, content, null, options);
        } catch (err) {
            results.filesScanFailed++;
            if (results.degradationSamples.length < 5) {
                results.degradationSamples.push(`scanFile ${file.fullPath}: ${err && err.message}`);
            }
            continue;
        }
        const enriched = [];
        for (const a of (scan.alerts || [])) {
            try {
                const withMeta = enrichAlert(a, file.item, {
                    fullPath: file.fullPath,
                    provenance: options.provenance || 'UNKNOWN',
                    isNewInDiff: options.isNewInDiff,
                });
                // Override _fullPath with actual full path (enrichAlert uses filename)
                withMeta._fullPath = file.fullPath;
                enriched.push(withMeta);
            } catch (err) {
                results.alertsEnrichFailed++;
                if (results.degradationSamples.length < 5) {
                    results.degradationSamples.push(`enrichAlert ${file.fullPath}: ${err && err.message}`);
                }
            }
        }
        results.rawAlerts.push(...enriched);
    }
    results.threats = results.rawAlerts.length;

    // ── W3: Derive activation context from package.json lifecycle hooks ──
    let activationContext = 'UNKNOWN';
    if (packageJson && packageJson.scripts) {
        const sc = packageJson.scripts;
        if (INSTALL_ACTIVATION_HOOKS.some(h => typeof sc[h] === 'string' && sc[h].trim())) {
            activationContext = 'INSTALL';
        }
    }

    return finalizeVerdict(results, [], options.profile, {
        repoId,
        mode: options.mode,
        degraded: options.degraded === true,
        packageJson,
        packageName,
        packageVersion,
        projectRoot: absRoot,
        content: primaryContent,
        filename: primaryEntry,
        activationContext,
        embeddedBinaries: analyzeEmbeddedBinaries(absRoot)
    });
}

function finalizeVerdict(results, externalSignals = [], profile = 'balanced', oracleCtx = {}) {
    results.scan_id = crypto.randomBytes(8).toString('hex');
    results.rawAlerts = results.rawAlerts || results.alerts || [];
    const allSignals = [...results.rawAlerts, ...externalSignals];
    allSignals.forEach(a => { 
        if (!a.source) a.source = 'internal'; 
        if (!a.file && !a._file && !a._fullPath && results.filename) a.file = results.filename;
    });

    // B4.17: Analyze lockfile for transitive dependency risks
    if (oracleCtx.lockfileContent) {
        try {
            const transitiveAlerts = analyzeTransitiveDeps(oracleCtx.lockfileContent);
            transitiveAlerts.forEach(a => {
                allSignals.push({
                    type: a.type || 'TRANSITIVE_DEP',
                    severity: a.severity || 'MEDIUM',
                    riskLevel: a.riskLevel || 3,
                    message: a.message || 'Transitive dependency alert',
                    evidence: a.evidence ? [a.evidence] : [],
                    source: 'dependency_resolution',
                    package: a.package || '',
                    file: results.filename || ''
                });
            });
        } catch (e) { /* lockfile analysis failed, continue */ }
    }

    // ── U2: Entry-point contract — scan lifecycle targets, fail-closed floor ──
    // Empty/missing/decoy entry + install hooks executing another package file
    // must never yield a silent PASS. The hook-targeted payload is scanned here
    // (with INSTALL activation) so EvidenceGraph/EvidenceDecision see it too.
    let entryContract = null;
    try {
        entryContract = evaluateEntryArtifactContract(results, oracleCtx);
    } catch (e) { entryContract = null; }
    if (entryContract && entryContract.targetHits.length > 0) {
        for (const t of entryContract.targetHits) {
            try {
                const stat = fs.statSync(t.abs);
                if (!stat.isFile() || stat.size > MAX_LIFECYCLE_TARGET_BYTES) continue;
                const targetContent = fs.readFileSync(t.abs, 'utf8');
                const sub = _analyzeFileSync(t.rel, targetContent, null, {
                    mode: 'local',
                    activationScore: 10,
                    activationContext: 'INSTALL',
                    lifecycleScripts: entryContract.hooksUsed || []
                });
                (sub.alerts || []).forEach(a => {
                    const merged = { ...a, source: 'lifecycle_target', file: t.rel, _lifecycleTarget: t.rel };
                    allSignals.push(merged);
                    if (Array.isArray(results.alerts)) results.alerts.push(merged);
                });
            } catch (e) { /* unreadable target — floor still applies below */ }
        }
    }

    // ── U2/U9 residual: scan package-declared entries the primary scan missed ──
    let pkgEntryDiscovery = null;
    try { pkgEntryDiscovery = evaluatePackageEntryDiscovery(results, oracleCtx); } catch (e) { pkgEntryDiscovery = null; }
    if (pkgEntryDiscovery && pkgEntryDiscovery.resolved.length > 0) {
        for (const t of pkgEntryDiscovery.resolved) {
            try {
                const stat = fs.statSync(t.abs);
                if (!stat.isFile() || stat.size > MAX_LIFECYCLE_TARGET_BYTES) continue;
                const targetContent = fs.readFileSync(t.abs, 'utf8');
                const sub = _analyzeFileSync(t.rel, targetContent, null, { mode: 'local' });
                (sub.alerts || []).forEach(a => {
                    const merged = { ...a, source: 'package_entry', file: t.rel, _packageEntryTarget: t.rel };
                    allSignals.push(merged);
                    if (Array.isArray(results.alerts)) results.alerts.push(merged);
                });
            } catch (e) { /* unreadable declared target — floor still applies below */ }
        }
    }

    // U2: bounded require-closure of the scanned entry — runtime-reachable
    // payload modules (1imit: clean index.js -> lib/private/prepare-writer.js).
    let moduleGraphTargets = [];
    try {
        moduleGraphTargets = resolveModuleGraphTargets(
            typeof results.content === 'string' ? results.content : '',
            results.filename || '',
            oracleCtx.projectRoot || ''
        );
    } catch (e) { moduleGraphTargets = []; }
    for (const t of moduleGraphTargets) {
        try {
            const rel = path.relative(oracleCtx.projectRoot, t.abs).replace(/\\/g, '/');
            const sub = _analyzeFileSync(rel, t.content, null, { mode: 'local' });
            (sub.alerts || []).forEach(a => {
                const merged = { ...a, source: 'module_graph', file: rel, _moduleGraphTarget: rel };
                allSignals.push(merged);
                if (Array.isArray(results.alerts)) results.alerts.push(merged);
            });
        } catch (e) { /* unreadable module-graph target */ }
    }

    // ── U9: dependency visibility — hollow entry backed by a dependency cluster ──
    let depClusterSignal = null;
    try { depClusterSignal = evaluateHollowEntryDependencyCluster(results, oracleCtx); } catch (e) { depClusterSignal = null; }
    if (depClusterSignal) {
        results.dependencyVisibility = {
            signal: 'HOLLOW_ENTRY_DEPENDENCY_CLUSTER',
            declaredDependencies: depClusterSignal.count,
            verdictCeiling: 'REVIEW'
        };
    }

    // Ensure Repo ID Persistence for Slow Poisoning
    const repoId = oracleCtx.repoId || results.repoId || 'global-unassigned';

    // TC-02: The worker RiskOrchestrator is now the SAME canonical engine as the
    // Cloud product (src/core/engine/risk_orchestrator.js). Its ScoringEngine
    // (v2.0) consumes SEVERITY as a STRING ('CRITICAL'/'HIGH'/'MEDIUM'/...), but
    // the worker signal pipeline emits numeric 0-10 severities. Map to the
    // canonical string contract ON A COPY so EvidenceDecision (which keeps the
    // numeric `riskLevel`) is unaffected.
    const severityToString = (signal) => {
        const raw = signal.severity;
        if (typeof raw === 'string' && raw.trim() !== '') {
            const mapped = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', WARNING: 'MEDIUM', MEDIUM: 'MEDIUM', LOW: 'LOW', INFO: 'INFO' };
            return mapped[raw.trim().toUpperCase()] || 'MEDIUM';
        }
        const v = Number.isFinite(raw) ? raw : (Number.isFinite(signal.riskLevel) ? signal.riskLevel : 5);
        if (v >= 9) return 'CRITICAL';
        if (v >= 7) return 'HIGH';
        if (v >= 5) return 'MEDIUM';
        if (v >= 2) return 'LOW';
        return 'INFO';
    };
    const canonicalSignals = allSignals.map(s => ({ ...s, severity: severityToString(s) }));

    const decision = RiskOrchestrator.arbitrate(canonicalSignals, profile, { 
        ...oracleCtx, 
        repoId,
        mode: results.mode || 'REPO' 
    });

    // TC-02: The canonical engine reports score/impactScore in the 0-1 domain.
    // The worker's legacy contract and floors (B5-ALPHA +45, C2-C +75, obfuscation
    // ceilings) operate in the 0-100 domain. Convert back exactly once, here.
    decision.impactScore = Math.round((decision.impactScore || 0) * 100);

    // --- C4.2: EvidenceDecision IS the primary verdict decider ---
    // EvidenceDecision separates capability presence from causal evidence from
    // malicious intent. It produces the final verdict, NOT a post-processing
    // filter on top of RiskOrchestrator.
    const EvidenceDecision = require('./evidence_decision');
    const evidencePaths = allSignals
        .filter(s => s.type === 'EVIDENCE_PATH' && s._evidencePath)
        .map(s => s._evidencePath);
    const capabilityFindings = allSignals
        .filter(s => s.type === 'CAPABILITY_CHAIN')
        .map(s => ({
            origin: s.evidence && s.evidence[0] ? s.evidence[0] : 'UNKNOWN',
            destination: s.evidence && s.evidence.length > 1 ? s.evidence[s.evidence.length - 1] : 'UNKNOWN',
            severity: s.riskLevel || 0,
            confirmed: s._evidenceGraphConfirmed !== false
        }));
    const depClosureAlerts = allSignals.filter(s => s.type === 'DEPENDENCY_CLOSURE');
    const typosquatAlerts = allSignals.filter(s => s.type === 'dependency-typosquatting-anomaly');
    const dependencyEvidence = {
        suspiciousPackages: [
            ...depClosureAlerts.map(a => ({
                name: a.evidence && a.evidence[1] ? a.evidence[1].replace('package: ', '') : 'unknown',
                reasons: a.evidence && a.evidence[2] ? a.evidence[2].replace('reasons: ', '').split(', ') : [],
                severity: a.riskLevel || 0
            })),
            ...typosquatAlerts.map(a => ({
                name: 'typoquat-signal',
                reasons: ['TYPOSQUATTING'],
                severity: a.riskLevel || 0
            })),
            // U9: hollow-entry dependency-cluster visibility. Reason string is
            // deliberately outside the malicious-reason set in EvidenceDecision
            // (_extractDependencyEvidence), capping this signal at REVIEW.
            ...(depClusterSignal ? [{
                name: `${depClusterSignal.count}-dep cluster behind hollow entry`,
                reasons: ['DEPENDENCY_CLUSTER_HOLLOW_ENTRY'],
                severity: 4
            }] : [])
        ]
    };
    let activationContext = oracleCtx.activationContext || results.activationContext || 'UNKNOWN';
    // W3: derive INSTALL activation from package.json install hooks when no
    // explicit context exists — RULE 5 can never fire on UNKNOWN activation.
    if (activationContext === 'UNKNOWN' && oracleCtx.packageJson) {
        try {
            const pjAct = typeof oracleCtx.packageJson === 'string' ? JSON.parse(oracleCtx.packageJson) : oracleCtx.packageJson;
            const sc = (pjAct && pjAct.scripts) || {};
            if (INSTALL_ACTIVATION_HOOKS.some(h => typeof sc[h] === 'string' && sc[h].trim())) {
                activationContext = 'INSTALL';
            }
        } catch (e) { /* invalid package.json, keep UNKNOWN */ }
    }
    // B4.16: Derive persona from package.json instead of defaulting to UNKNOWN
    let packagePersona = oracleCtx.packagePersona || results.packagePersona || 'UNKNOWN';
    if (packagePersona === 'UNKNOWN' && oracleCtx.packageJson) {
        try {
            const pj = typeof oracleCtx.packageJson === 'string' ? JSON.parse(oracleCtx.packageJson) : oracleCtx.packageJson;
            if (pj.bin) packagePersona = 'CLI';
            else if (pj.scripts && (pj.scripts.test ||pj.scripts.jest || pj.scripts.mocha)) packagePersona = 'TEST';
            else if (pj.main && pj.main.endsWith('.json')) packagePersona = 'CONFIG';
            else if (pj.keywords && pj.keywords.some(k => k.includes('react') || k.includes('vue') || k.includes('angular'))) packagePersona = 'CLIENT';
            else if (pj.keywords && pj.keywords.some(k => k.includes('server') || k.includes('express') || k.includes('koa'))) packagePersona = 'SERVER';
            else packagePersona = 'LIBRARY';
        } catch (e) { /* invalid package.json, keep UNKNOWN */ }
    }

    // Extract VULNERABILITY_INTELLIGENCE signals for EvidenceDecision
    const vulnerabilityFindings = allSignals
        .filter(s => s.type === 'VULNERABILITY_INTELLIGENCE')
        .map(s => ({
            package: s.package,
            severity: s.severity,
            advisory: s.advisory,
            cve: s.cve,
            fixedVersion: s.fixedVersion,
            confidence: s.confidence || 1.0,
            source: s.source || 'osv'
        }));

    // B4.12: Wire all B4 channels into EvidenceDecision
    const CLOCK_B4 = function() { return new Date('2026-08-21T00:00:00Z'); };
    const pkgName = oracleCtx.packageName || results.packageName || (results.filename || '').split('@')[0] || '';
    const pkgVersion = oracleCtx.packageVersion || results.packageVersion || (results.filename || '').split('@')[1] || '1.0.0';
    const fileContent = results.content || '';

    // ThreatIntel: query against advisories if available
    let tiResult = null;
    if (oracleCtx.threatIntelAdvisories || oracleCtx.threatIntel) {
        const ti = new ThreatIntel({clock: CLOCK_B4});
        if (oracleCtx.threatIntelAdvisories) ti.loadAdvisories(oracleCtx.threatIntelAdvisories);
        if (pkgName) ti.query(pkgName, pkgVersion);
        tiResult = { getMatches: () => ti.getMatches(), getEvidence: () => ti.getEvidence(), getSummary: () => ti.getSummary() };
    }

    // Native Artifact: analyze if file is binary
    let naResult = null;
    if (/\.(node|dll|so|dylib|wasm)$/i.test(results.filename || '')) {
        const na = new NativeArtifact({clock: CLOCK_B4});
        naResult = na.analyze(results.filename || '', Buffer.from(fileContent));
    }

    // Supply-Chain Identity: analyze package identity
    let sciResult = null;
    if (pkgName) {
        const sci = new SupplyChainIdentity({clock: CLOCK_B4});
        sciResult = sci.analyze(pkgName, pkgVersion, oracleCtx.registryMetadata || {});
    }

    // Prototype Pollution: analyze code for PP patterns
    let ppResult = null;
    if (fileContent) {
        const pp = new PrototypePollution({clock: CLOCK_B4});
        ppResult = pp.analyze(results.filename || 'unknown', fileContent, allSignals);
    }

    // B4.13: Wire LifecycleGraph — analyze package.json scripts for causal chains
    let lifecycleEvidence = [];
    if (oracleCtx.packageJson) {
        try {
            const pkgJson = typeof oracleCtx.packageJson === 'string' ? JSON.parse(oracleCtx.packageJson) : oracleCtx.packageJson;
            const lg = new LifecycleGraph();
            lg.analyze(pkgJson, {
                packageName: pkgName,
                authorAge: oracleCtx.authorAge || null,
                isNewAuthor: oracleCtx.isNewAuthor || false,
                isGitDependency: oracleCtx.isGitDependency || false
            });
            lifecycleEvidence = lg.getEvidence();
            // Map malicious lifecycle chains into capabilityFindings (confirmed)
            for (const ev of lifecycleEvidence) {
                if (ev.classification === 'MALICIOUS' || ev.classification === 'SUSPICIOUS') {
                    capabilityFindings.push({
                        origin: ev.hook || 'UNKNOWN',
                        destination: ev.command || 'UNKNOWN',
                        severity: ev.risk || 5,
                        confirmed: true,
                        _lifecycleChain: ev
                    });
                }
                // Drive activationContext from lifecycle evidence
                if (ev.activation === 'INSTALL' && activationContext !== 'INSTALL') {
                    // Don't override explicit context, but note it
                }
            }
        } catch (e) { /* invalid package.json, skip */ }
    }

    // B4.13: Wire Reachability 2.0 — build PEG and check file reachability
    let reachabilityState = 'UNKNOWN';
    if (oracleCtx.files && oracleCtx.files.length > 0) {
        try {
            const peg = new PackageExecutionGraph();
            peg.buildFromFiles(oracleCtx.files, oracleCtx.packageJson || null);
            const reach = new Reachability(peg);
            const targetPath = results.filename || 'index.js';
            const reachResult = reach.check(targetPath);
            reachabilityState = reachResult.state || 'UNKNOWN';
        } catch (e) { reachabilityState = 'UNKNOWN'; }
    }

    // B4.13: Enrich vulnerabilityFindings with reachability/activation
    const enrichedVulnFindings = vulnerabilityFindings.map(vf => ({
        ...vf,
        reachability: reachabilityState,
        activation: activationContext
    }));

    const edResult = EvidenceDecision.arbitrate({
        evidencePaths,
        capabilityFindings,
        activationContext,
        packagePersona,
        dependencyEvidence,
        vulnerabilityFindings: enrichedVulnFindings.length > 0 ? enrichedVulnFindings : null,
        legacyVerdict: decision.verdict,
        filename: results.filename || 'unknown',
        content: fileContent,
        threatIntel: tiResult,
        nativeArtifact: naResult,
        supplyChainIdentity: sciResult,
        prototypePollution: ppResult
    });

    // EvidenceDecision replaces RiskOrchestrator verdict when it has
    // higher confidence, or when RiskOrchestrator produced BLOCK
    // without sufficient causal evidence.
    // B4.16: Lower threshold from 0.3 to 0.10 — EvidenceDecision produces PASS
    // at confidence ~0.14 for PRESENCE evidence (capability present, no confirmed
    // causal path). The old gate let legacy REVIEW survive even when EvidenceDecision
    // explicitly classified the case as non-causal. Threshold 0.10 ensures
    // EvidenceDecision PASS overrides legacy REVIEW for all PRESENCE cases.
    let finalVerdict = decision.verdict;
    let finalImpact = decision.impactScore;
    let finalConfidence = decision.decisionConfidence;
    let finalRationale = typeof decision.rationale === 'string' ? decision.rationale : (decision.rationale ? (decision.rationale.reason || '') : '');

    if (edResult.confidence >= 0.10) {
        finalVerdict = edResult.verdict;
        finalImpact = edResult.risk > 0 ? edResult.risk : (decision.impactScore || 0);
        finalConfidence = edResult.confidence;
        finalRationale = `EvidenceDecision: ${edResult.verdict} (evidenceClass=${edResult.evidenceClass}, intent=${edResult.intent})`;
    }

    // B4.19: Obfuscation Engine override — decoded malicious payloads → BLOCK
    // EvidenceDecision doesn't see raw alert signals; this bridge converts
    // OBFUSCATED_* alerts into a BLOCK verdict when the decoded content is
    // semantically dangerous (exec, network, mining, credential theft).
    const DANGEROUS_OBF_TYPES = new Set([
        'OBFUSCATED_EXEC', 'OBFUSCATED_NETWORK', 'OBFUSCATED_MINING',
        'OBFUSCATED_CREDENTIAL_THEFT', 'NESTED_OBFUSCATION'
    ]);
    const obfDangerousAlerts = (results.alerts || []).filter(a =>
        DANGEROUS_OBF_TYPES.has(a.type)
    );
    if (obfDangerousAlerts.length > 0) {
        const maxSeverity = Math.max(...obfDangerousAlerts.map(a => a.riskLevel || 7));
        finalVerdict = 'BLOCK';
        finalImpact = Math.max(finalImpact, maxSeverity);
        finalConfidence = Math.max(finalConfidence, 0.75);
        finalRationale += ` [OBFUSCATION_ENGINE: ${obfDangerousAlerts.length} decoded dangerous payload(s) — ${obfDangerousAlerts.map(a => a.type).join(', ')}]`;
    }

    // --- B5-ALPHA: Winning Candidate C1 (JS_OBFUSCATOR_ROTATION) + C2-C (LIFECYCLE_OBFUSCATION) ---
    // C1: JS_OBFUSCATOR_ROTATION in reachable file -> REVIEW (Impact +45, Conf >= 0.85)
    const hasArrayRotation = (results.alerts || []).some(a => a.type === 'js-obfuscator-array-rotation');
    if (hasArrayRotation && finalVerdict === 'PASS') {
        finalVerdict = 'REVIEW';
        finalImpact = Math.max(finalImpact, 45);
        finalConfidence = Math.max(finalConfidence, 0.85);
        finalRationale += ' [B5_ALPHA: JS_OBFUSCATOR_ROTATION (C1)]';
    }

    // C2-C: Install Lifecycle Script + Obfuscation -> REVIEW (Impact +75, Conf >= 0.88)
    let pkgJsonObj = oracleCtx.packageJson;
    if (typeof pkgJsonObj === 'string') {
        try { pkgJsonObj = JSON.parse(pkgJsonObj); } catch { pkgJsonObj = null; }
    }
    const scripts = (pkgJsonObj && pkgJsonObj.scripts) ? pkgJsonObj.scripts : {};
    const installHooks = [scripts.preinstall, scripts.install, scripts.postinstall].filter(Boolean);
    const hasInstallHook = installHooks.length > 0;

    if (hasInstallHook && finalVerdict === 'PASS') {
        const scannedFile = (results.filename || '').replace(/\\/g, '/');
        const isPackageJson = scannedFile.endsWith('package.json');
        const isInstallTarget = isPackageJson || installHooks.some(h => {
            const base = scannedFile.split('/').pop();
            return base && h.includes(base);
        });

        const hasLifecycleObf = (results.alerts || []).some(a =>
            a.type === 'js-obfuscator-array-rotation'
        ) || (isInstallTarget && (results.alerts || []).some(a =>
            a.type === 'SEMANTIC_OBFUSCATION_CHAIN' ||
            a.type === 'suspicious-obfuscation-base64' ||
            a.type === 'obfuscated-eval-reconstruction'
        ));

        if (hasLifecycleObf) {
            finalVerdict = 'REVIEW';
            finalImpact = Math.max(finalImpact, 75);
            finalConfidence = Math.max(finalConfidence, 0.88);
            finalRationale += ' [B5_ALPHA: LIFECYCLE_OBFUSCATION (C2_C)]';
        }
    }

    // C3: Install Lifecycle Script + Secret/Env Access -> REVIEW (Impact +65, Conf >= 0.87)
    if (hasInstallHook && finalVerdict === 'PASS') {
        const hasSecretAccess = (results.alerts || []).some(a =>
            a.type === 'SEMANTIC_SECRET_ACCESS' ||
            a.type === 'building-block-env-access'
        );

        if (hasSecretAccess) {
            finalVerdict = 'REVIEW';
            finalImpact = Math.max(finalImpact, 65);
            finalConfidence = Math.max(finalConfidence, 0.87);
            finalRationale += ' [B5_BETA: LIFECYCLE_ENV_SECRET (C3)]';
        }
    }

    // C4 (Gamma): Install Lifecycle Script + Network Capability -> REVIEW (Impact +60, Conf >= 0.86)
    if (hasInstallHook && finalVerdict === 'PASS') {
        const hasNetworkCap = (results.alerts || []).some(a =>
            a.type === 'SEMANTIC_NETWORK_CAPABILITY' ||
            a.type === 'building-block-network-import'
        );

        if (hasNetworkCap) {
            finalVerdict = 'REVIEW';
            finalImpact = Math.max(finalImpact, 60);
            finalConfidence = Math.max(finalConfidence, 0.86);
            finalRationale += ' [B5_GAMMA: LIFECYCLE_NETWORK (C4)]';
        }
    }

    // --- B4.18: Dependency Reachability + Failure Policy ---
    // If dependency scan results are available, analyze reachability of
    // non-PASS transitive deps and enforce failure policy.
    let depReachability = {};
    let depFailurePolicy = null;
    if (oracleCtx.depScanResults && oracleCtx.depScanResults.results) {
        const depScan = oracleCtx.depScanResults;

        // Failure policy: PARTIAL or SCAN_FAILED → NEVER PASS
        if (depScan.resolutionStatus === 'PARTIAL' || depScan.resolutionStatus === 'SCAN_FAILED') {
            depFailurePolicy = {
                status: depScan.resolutionStatus,
                reason: depScan.resolutionStatus === 'PARTIAL'
                    ? 'Dependency resolution incomplete — node_modules missing or partial'
                    : 'Dependency scan failed — analysis incomplete'
            };
            // Never PASS on incomplete analysis
            if (finalVerdict === 'PASS') {
                finalVerdict = 'REVIEW';
                finalConfidence = Math.max(finalConfidence, 0.3);
                finalRationale += ` [DEP_RESOLUTION_INCOMPLETE: ${depScan.resolutionStatus}]`;
            }
        }

        // Analyze reachability of non-PASS transitive deps
        if (oracleCtx.files && oracleCtx.files.length > 0) {
            try {
                const rootFiles = oracleCtx.files.map(f => f.path || f.name || '');
                const pkgJson = oracleCtx.packageJson || null;
                const projectRoot = oracleCtx.projectRoot || '';
                if (projectRoot) {
                    const depReach = new DependencyReachability(projectRoot);
                    depReachability = depReach.analyze(rootFiles, pkgJson, depScan);

                    // B4.18.D: Behavioral escalation — malicious transitive + REACHABLE → BLOCK
                    for (const dep of depScan.results) {
                        if (dep.verdict === 'BLOCK' || dep.verdict === 'REVIEW') {
                            const reach = depReachability[dep.name];
                            if (reach && reach.state === 'REACHABLE') {
                                // Escalate to BLOCK if malicious dep is reachable
                                if (dep.verdict === 'BLOCK' || (dep.verdict === 'REVIEW' && dep.filesScanned > 0)) {
                                    finalVerdict = 'BLOCK';
                                    finalImpact = Math.max(finalImpact, 8);
                                    finalConfidence = Math.max(finalConfidence, 0.7);
                                    finalRationale += ` [DEP_REACHABLE: ${dep.name}@${dep.version} reached via ${reach.provenance.importedBy}]`;
                                }
                            }
                        }
                    }
                }
            } catch (e) { /* reachability analysis failed, continue */ }
        }
    }

    // ── U2: Entry-point contract floor (fail-closed) ─────────────────────────
    // A package whose install hooks execute package files while its scanned
    // entry artifact is missing/hollow/decoy (or IS the hook target) may never
    // report PASS. Floor at REVIEW; BLOCK from stronger evidence is preserved.
    if (entryContract && entryContract.violation && finalVerdict === 'PASS') {
        finalVerdict = 'REVIEW';
        finalConfidence = Math.max(finalConfidence, 0.3);
        finalRationale += ` [ENTRY_POINT_CONTRACT: ${entryContract.violation} — ${entryContract.hooksUsed.join('/')} execute(s) ${(entryContract.targets || []).join(', ')}; entry artifact not independently verifiable]`;
    }
    if (entryContract && entryContract.violation) {
        results.entryPointContract = entryContract.violation;
    }

    // ── Package-entry discovery floor (fail-closed, U2 residual) ─────────────
    // A package whose declared main is not runtime-consumable (HTML page) while
    // executable wiring resolves to real JS artifacts has no independently
    // verifiable conventional entry. It may never report a silent PASS.
    if (pkgEntryDiscovery && pkgEntryDiscovery.violation && finalVerdict === 'PASS') {
        finalVerdict = 'REVIEW';
        finalConfidence = Math.max(finalConfidence, 0.3);
        finalRationale += ` [PACKAGE_ENTRY_DISCOVERY: ${pkgEntryDiscovery.violation}${pkgEntryDiscovery.resolved.length ? ' — executes ' + pkgEntryDiscovery.resolved.map(t => t.rel).join(', ') : ''}]`;
    }
    if (pkgEntryDiscovery && pkgEntryDiscovery.violation) {
        results.packageEntryDiscovery = pkgEntryDiscovery.violation;
    }

    // ── Module-graph payload floor (fail-closed, U2 residual) ────────────────
    // Executable modules reachable from the scanned entry through local
    // requires are part of its runtime surface; when they carry security
    // signals, the clean-looking entry must not silently PASS.
    const mgAlerts = (results.alerts || []).filter(a => a._moduleGraphTarget && (
        (a.type === 'EVIDENCE_PATH') ||
        (a.type === 'CAPABILITY_CHAIN' && (a.riskLevel || 0) >= 7) ||
        ((a.riskLevel || 0) >= 5 && a.type !== 'CAPABILITY_CHAIN')
    ));
    if (mgAlerts.length > 0 && finalVerdict === 'PASS') {
        finalVerdict = 'REVIEW';
        finalConfidence = Math.max(finalConfidence, 0.3);
        finalRationale += ` [MODULE_GRAPH_FLOOR: ${[...new Set(mgAlerts.map(a => a._moduleGraphTarget))].join(', ')} reachable from scanned entry]`;
    }

    // ── U5: Dynamic-execution chain floor (fail-closed) ──────────────────────
    // IMPLICIT→EXECUTION chains kept by Filter 5 (danger co-occurring: dynamic
    // eval/Function, remote fetch reads, base64/hex decode, obfuscation) must not
    // silently PASS. BehavioralIntent's stylistic BENIGN/AMBIGUOUS review-tier cap
    // (sev>=9 → riskLevel 6) plus PRESENCE-only classification lets them slip under
    // every decision threshold. Floor at REVIEW; stronger verdicts are preserved.
    const u5Chains = (results.alerts || []).filter(a =>
        a.type === 'CAPABILITY_CHAIN' && Array.isArray(a.u5DangerFactors) && a.u5DangerFactors.length > 0
    );
    if (u5Chains.length > 0 && finalVerdict === 'PASS') {
        finalVerdict = 'REVIEW';
        finalConfidence = Math.max(finalConfidence, 0.3);
        finalRationale += ` [DYNAMIC_EXECUTION_FLOOR: IMPLICIT→EXECUTION with ${[...new Set(u5Chains.flatMap(a => a.u5DangerFactors))].join(' + ')}]`;
    }

    // P1 (Precision): Safe de-escalation of isolated metadata-only dependency alerts
    // when package has NO lifecycle hooks and NO executable threat signals.
    if (finalVerdict === 'REVIEW' && !hasInstallHook && !(pkgJsonObj && pkgJsonObj.scripts && Object.keys(pkgJsonObj.scripts).length > 0)) {
        const alerts = results.alerts || [];
        const hasMetaTrigger = alerts.some(a => a.type === 'DIRECT_URL_DEPENDENCY' || a.type === 'DEPENDENCY_TYPOSQUATTING');
        
        if (hasMetaTrigger) {
            const hasSuspiciousCode = alerts.some(a =>
                a.type === 'SEMANTIC_DYNAMIC_EXECUTION' ||
                a.type === 'SEMANTIC_SECRET_ACCESS' ||
                a.type === 'SEMANTIC_NETWORK_CAPABILITY' ||
                a.type === 'building-block-network-import' ||
                a.type === 'building-block-env-access' ||
                a.type === 'building-block-child-process' ||
                a.type === 'KNOWN_C2_DOMAIN' ||
                a.type === 'generic-shell-execution' ||
                a.type === 'js-obfuscator-array-rotation' ||
                a.type === 'SEMANTIC_OBFUSCATION_CHAIN' ||
                a.type === 'suspicious-obfuscation-base64' ||
                a.type === 'obfuscated-eval-reconstruction'
            );

            if (!hasSuspiciousCode) {
                finalVerdict = 'PASS';
                finalImpact = Math.min(finalImpact, 20);
                finalRationale += ' [B5_PRECISION: SAFE_METADATA_DE_ESCALATION]';
            }
        }
    }

    // ── B6-B: EMBEDDED_BINARY + independent malicious signal → REVIEW ────────
    // Policy: an embedded native/binary artifact is NOT sufficient on its own.
    // It only escalates PASS → REVIEW (never BLOCK, never downgrades) when it
    // co-occurs with a STRONG independent malicious signal (secret access,
    // obfuscation, dynamic execution, network egress, dangerous lifecycle).
    // Benign-native prebuilds (prebuilds/, build/Release, .node addons) are
    // exempt. The 6 zero-signal C-category packages (binary-only) do NOT fire.
    // Fallback: if no caller supplied embeddedBinaries but a package dir is
    // available, run the pre-pass here so every real-scan path is covered.
    let embeddedBinariesForGate = oracleCtx.embeddedBinaries;
    if (!Array.isArray(embeddedBinariesForGate) && oracleCtx.projectRoot) {
        try { embeddedBinariesForGate = analyzeEmbeddedBinaries(oracleCtx.projectRoot); }
        catch { embeddedBinariesForGate = []; }
    }
    if (finalVerdict === 'PASS' && Array.isArray(embeddedBinariesForGate) && embeddedBinariesForGate.length > 0
        && hasReviewableBinary(embeddedBinariesForGate)
        && (hasIndependentMaliciousSignal(allSignals) || hasDangerousInternalBinary(embeddedBinariesForGate))) {

        const binSummary = embeddedBinariesForGate
            .map(b => `${b.path}(${b.format}/${b.severity})`)
            .slice(0, 5)
            .join(', ');
        finalVerdict = 'REVIEW';
        finalImpact = Math.max(finalImpact, 70);
        finalConfidence = Math.max(finalConfidence, 0.85);
        const hasJS = hasIndependentMaliciousSignal(allSignals);
        const hasSelfContained = hasDangerousInternalBinary(embeddedBinariesForGate);
        const mechanism = (hasJS && hasSelfContained) ? 'JS_SIGNAL_AND_SELF_CONTAINED' : (hasJS ? 'JS_SIGNAL' : 'SELF_CONTAINED_BINARY');
        finalRationale += ` [B6_B: EMBEDDED_BINARY (${mechanism}): ${binSummary}]`;
    }

    // ── M0: P0 gated signal (READ-ONLY evidence, frozen policy) ──────────────
    // CLEAN/PASS + P0 HIGH_CONFIDENCE_EXFIL_HOOK_TARGET → REVIEW + evidence
    // pack (attachment only). Never BLOCK, never override Cloud, never escalate
    // WATCH/NOTICE, never convert UNKNOWN/TIMEOUT, never bypass allowBlocked.
    // Deterministic: byte-identical output on identical inputs.
    if (oracleCtx.p0Signal) {
        const p0Gate = applyP0GatedSignal(
            {
                verdict: finalVerdict,
                impactScore: finalImpact,
                decisionConfidence: finalConfidence,
                rationale: finalRationale
            },
            oracleCtx.p0Signal
        );
        if (p0Gate.escalated) {
            finalVerdict = p0Gate.verdictState.verdict;
            finalImpact = p0Gate.verdictState.impactScore;
            finalConfidence = p0Gate.verdictState.decisionConfidence;
            finalRationale = p0Gate.verdictState.rationale;
            results.p0Signal = p0Gate.evidencePack;
        }
    }

    // --- CLEAN OUTPUT (no more schema drift) ---
    // Canonical fields: verdict, impactScore, decisionConfidence, fingerprint
    // Everything else is internal/trace-only
    const evidenceGraph = allSignals.filter(s => s.type === 'CAPABILITY_CHAIN').map(s => {
        let trace = s.evidence.join(' → ');
        if (s.heuristicReasons && s.heuristicReasons.length > 0) {
            const reasonsStr = s.heuristicReasons.map(r => `${r.signal} (wt: ${r.weight})`).join(' | ');
            trace += ` (Reasons: ${reasonsStr})`;
        }
        return trace;
    });

    Object.assign(results, {
        // --- CANONICAL (frozen) ---
        verdict: finalVerdict,
        impactScore: finalImpact,
        decisionConfidence: finalConfidence,
        fingerprint: decision.fingerprint,
        traceId: decision.traceId,
        
        // --- LEGACY COMPAT (deprecated, downstream should use canonical) ---
        impact: finalImpact,
        riskScore: finalImpact,

        // --- FORENSIC ---
        reasoningTrace: decision.reasoningTrace,
        rationale: finalRationale,
        metrics: decision.metrics,
        evidenceGraph,
        evidenceDecision: edResult,
        // B4.18: Dependency reachability and failure policy
        depReachability: Object.keys(depReachability).length > 0 ? depReachability : undefined,
        depFailurePolicy: depFailurePolicy || undefined
    });

    // Fail-closed: propagate a degraded/unverifiable arbitration onto the results
    // so downstream formatters never render it as a green PASS.
    if (decision.degraded) results.scan_degraded = true;

    return results;
}

function generateHardenedFingerprint(dirPath) {
    return crypto.createHash('sha256').update(dirPath).digest('hex');
}

module.exports = { 
    scanFile, 
    scanDirectory, 
    finalizeVerdict, 
    generateHardenedFingerprint,
    loadRules,
    DependencyScanner,
    DependencyReachability,
    analyzeTransitiveDeps
};
