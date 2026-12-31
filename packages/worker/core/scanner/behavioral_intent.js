'use strict';

/**
 * NPM-C4.1: Behavioral Intent Analyzer
 * 
 * Classifies capability chains by behavioral CONTEXT, not just co-occurrence.
 * Separates: "this code HAS a capability" from "this code USES it maliciously".
 * 
 * Architecture:
 *   CapabilityGraph detects: source, transform, sink
 *   BehavioralIntent classifies: intent of each source→sink flow
 *   RiskOrchestrator consumes: both severity AND intent confidence
 * 
 * Key insight: capability ≠ intent.
 *   process.env.TOKEN + fetch() = possible exfiltration (BLOCK)
 *   process.env.PORT + http.createServer() = legitimate server (PASS)
 *   Both have SECRET→NETWORK chain, but different INTENT.
 * 
 * This module does NOT modify CapabilityGraph (frozen in C1/C2).
 * It provides CLASSIFICATION that downstream consumers use for decisions.
 */

// ─── Benign Library Indicators ──────────────────────────────────────────────

const KNOWN_LIBRARIES = new Set([
    'express', 'fastify', 'koa', 'hapi', 'restify', 'polka',
    'axios', 'got', 'node-fetch', 'whatwg-fetch', 'superagent', 'request',
    'socket.io', 'ws', 'socket', 'redis', 'ioredis',
    'jsonwebtoken', 'passport', 'bcrypt', 'crypto-js', 'argon2',
    'body-parser', 'cors', 'helmet', 'morgan', 'compression', 'cookie-parser',
    'multer', 'formidable', 'express-session', 'express-rate-limit',
    'serve-static', 'finalhandler', 'send', 'mime',
    'async', 'bluebird', 'lodash', 'underscore', 'ramda',
    'chalk', 'commander', 'inquirer', 'ora', 'boxen', 'figures',
    'dotenv', 'cross-env', 'concurrently',
    'uuid', 'nanoid', 'ulid',
    'mkdirp', 'rimraf', 'glob', 'minimatch', 'fs-extra',
    'semver', 'chalk', 'debug', 'ms', 'bytes',
    'winston', 'bunyan', 'pino', 'log4js',
    'zod', 'joi', 'yup', 'ajv', 'jsonschema',
    'mongoose', 'sequelize', 'knex', 'typeorm', 'prisma',
    'nodemailer', 'twilio', 'sendgrid',
    'sharp', 'jimp', 'gm', 'image-size',
    'iconv-lite', 'mime-types', 'content-type', 'raw-body',
    'xss', 'hpp', 'express-mongo-sanitize', 'csurf',
    'depd', 'destroy', 'unpipe', 'forwarded', 'proxy-addr',
    'accepts', 'etag', 'type-is', 'range-parser', 'setprototypeof',
    'toidentifier', 'http-errors', 'encodeurl', 'escape-html',
    'finalhandler', 'parseurl', 'path-to-regexp',
    'safe-buffer', 'buffer-from', 'array-flatten',
    'media-typer', 'vary', 'util-deprecate',
    'inflight', 'once', 'wrappy', 'brace-expansion',
    'minimist', 'word-wrap', 'json5', 'strip-json-comments',
    'ansi-styles', 'supports-color', 'has-flag',
    'strip-ansi', 'ansi-regex', 'string-width', 'is-fullwidth-code-point',
    'get-stdin', 'meow', 'minimist-options', 'yargs-parser',
    'cli-cursor', 'cli-spinners', 'log-symbols',
    'node-notifier', 'update-notifier', 'is-online',
    'express-handlebars', 'ejs', 'pug', 'nunjucks',
    'webpack', 'rollup', 'esbuild', 'vite', 'parcel',
    'typescript', 'babel', 'eslint', 'prettier', 'stylelint',
    'jest', 'mocha', 'chai', 'ava', 'vitest', 'cypress', 'playwright',
    'husky', 'lint-staged', 'commitlint',
    'pm2', 'nodemon', 'forever', 'concurrently',
]);

// HTTP library patterns — these are common in legitimate packages
const HTTP_LIBRARY_PATTERNS = [
    /require\s*\(\s*['"]express['"]\s*\)/,
    /require\s*\(\s*['"]fastify['"]\s*\)/,
    /require\s*\(\s*['"]koa['"]\s*\)/,
    /require\s*\(\s*['"]axios['"]\s*\)/,
    /require\s*\(\s*['"]got['"]\s*\)/,
    /require\s*\(\s*['"]node-fetch['"]\s*\)/,
    /require\s*\(\s*['"]whatwg-fetch['"]\s*\)/,
    /require\s*\(\s*['"]superagent['"]\s*\)/,
    /require\s*\(\s*['"]request['"]\s*\)/,
    /require\s*\(\s*['"]socket\.io['"]\s*\)/,
    /require\s*\(\s*['"]ws['"]\s*\)/,
    /require\s*\(\s*['"]nodemailer['"]\s*\)/,
    /require\s*\(\s*['"]redis['"]\s*\)/,
    /require\s*\(\s*['"]ioredis['"]\s*\)/,
    /require\s*\(\s*['"]passport['"]\s*\)/,
    /require\s*\(\s*['"]body-parser['"]\s*\)/,
    /require\s*\(\s*['"]cors['"]\s*\)/,
    /require\s*\(\s*['"]helmet['"]\s*\)/,
    /require\s*\(\s*['"]multer['"]\s*\)/,
    /require\s*\(\s*['"]formidable['"]\s*\)/,
    /require\s*\(\s*['"]cookie-parser['"]\s*\)/,
    /require\s*\(\s*['"]express-session['"]\s*\)/,
    /require\s*\(\s*['"]serve-static['"]\s*\)/,
    /require\s*\(\s*['"]finalhandler['"]\s*\)/,
    /require\s*\(\s*['"]send['"]\s*\)/,
    /require\s*\(\s*['"]express-rate-limit['"]\s*\)/,
    /require\s*\(\s*['"]express-handlebars['"]\s*\)/,
    /require\s*\(\s*['"]ejs['"]\s*\)/,
    /require\s*\(\s*['"]pug['"]\s*\)/,
    /require\s*\(\s*['"]nunjucks['"]\s*\)/,
];

// Build tools that legitimately use child_process
const BUILD_TOOLS = new Set([
    'node', 'npm', 'npx', 'yarn', 'pnpm', 'bun',
    'tsc', 'ts-node', 'tsx',
    'webpack', 'rollup', 'esbuild', 'vite', 'parcel',
    'babel', '@babel/core', '@babel/cli',
    'eslint', 'prettier', 'stylelint',
    'jest', 'mocha', 'ava', 'vitest',
    'husky', 'lint-staged',
    'nodemon', 'pm2', 'forever',
    'docker', 'docker-compose',
    'terraform', 'ansible',
    'go', 'gofmt', 'golangci-lint',
    'cargo', 'rustc', 'clippy',
    'python', 'python3', 'pip', 'pip3', 'pytest', 'ruff', 'black', 'flake8', 'mypy',
    'git',
    'make', 'cmake',
    'java', 'javac', 'gradle', 'mvn',
    'gcc', 'g++', 'clang',
    'zip', 'unzip', 'tar', 'gzip',
]);

// Known malicious data exfiltration sinks — specific patterns, not broad URL matching
const EXFIL_SINKS = [
    /sendBeacon\s*\(/,
    /new\s+Image\s*\(\s*\)/,
    /createElement\s*\(\s*['"]link['"]\s*\)/,
    /\.href\s*=\s*(?!['"]https?:\/\/(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com|maxcdn\.bootstrapcdn\.com))/,
    /XMLHttpRequest\s*\(\s*\)/,
    /\$\.ajax\s*\(/,
    /fetch\s*\(\s*['"]https?:\/\/[^'"]+['"]\s*,/,
    /dns\.resolve\s*\(/,
    /dns\.setServers\s*\(/,
];

// Dangerous exec payloads — ONLY match in actual exec-like contexts (inside exec/spawn calls)
// Not in comments, documentation, or string literals
const DANGEROUS_EXEC_IN_EXEC = /(?:exec|spawn|execSync|system|popen)\s*\([^)]*(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh\s+-c|python|nc|netcat|\/dev\/tcp)/;

// Obfuscation indicators
const OBFUSCATION_INDICATORS = [
    /var\s+_0x[a-f0-9]{4,}/,
    /_0x[a-f0-9]{4,}\s*\[.*\]\s*\(/,
    /function\s*\(\s*a\s*,\s*b\s*\)\s*\{[^}]*return\s+\w+\s*\(/,
    /while\s*\(\s*!!\[\]\s*\)/,
    /atob\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]\s*\)/,
    /Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]/,
    /require\s*\(\s*_0x/,
    /fromCharCode\s*\(/,
    /String\.fromCharCode\s*\(/,
    /\bFunction\s*\(\s*['"][^'"]*['"]\s*\)/,
    /eval\s*\(\s*atob/,
    /eval\s*\(\s*Buffer\.from/,
    /Function\s*\(\s*['"]return/,
];

// ─── Core Analysis Functions ────────────────────────────────────────────────

/**
 * Analyze whether a specific capability chain represents benign or malicious behavior.
 * 
 * @param {Object} path - CapabilityGraph path { origin, intermediate, destination, severity }
 * @param {string} code - Full file content
 * @param {string} filename - File name/path
 * @returns {Object} { intent, confidence, evidence, recommendedAction }
 */
function analyzeCapabilityChain(path, code, filename) {
    const { origin, intermediate, destination } = path;

    // 1. Check for known library/HTTP patterns
    const isKnownLib = _isKnownLibrary(code, filename);
    if (isKnownLib && destination === 'NETWORK') {
        return {
            intent: 'BENIGN',
            confidence: 0.85,
            evidence: ['KNOWN_HTTP_LIBRARY', ...intermediate, destination],
            recommendedAction: 'PASS',
            reason: 'HTTP library with no obfuscation or exfil patterns'
        };
    }

    // 2. Check for known library with EXECUTION
    if (isKnownLib && destination === 'EXECUTION') {
        const hasDangerousExec = DANGEROUS_EXEC_IN_EXEC.test(code);
        if (!hasDangerousExec) {
            return {
                intent: 'BENIGN',
                confidence: 0.75,
                evidence: ['KNOWN_EXEC_LIBRARY', ...intermediate, destination],
                recommendedAction: 'PASS',
                reason: 'Library with exec but no dangerous payloads'
            };
        }
    }

    // 3. Analyze malicious indicators
    const maliciousIndicators = _detectMaliciousIndicators(code, filename);
    const benignIndicators = _detectBenignIndicators(code, filename);

    // 4. Compute intent
    return _computeIntent(path, maliciousIndicators, benignIndicators, code, filename);
}

/**
 * Detect malicious behavioral indicators in code.
 */
function _detectMaliciousIndicators(code, filename) {
    const indicators = [];

    // Obfuscation
    const hasObfuscation = OBFUSCATION_INDICATORS.some(p => p.test(code));
    if (hasObfuscation) indicators.push('OBFUSCATION');

    // Dangerous exec payloads
    if (DANGEROUS_EXEC_IN_EXEC.test(code)) indicators.push('DANGEROUS_EXEC_PAYLOAD');

    // Network exfiltration — data sent to unknown external endpoint
    const hasExfil = EXFIL_SINKS.some(p => p.test(code));
    if (hasExfil) indicators.push('NETWORK_EXFIL');

    // Obfuscated URLs
    const hasObfuscatedUrl = /atob\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]\s*\)/.test(code) ||
        /Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}['"]/.test(code) ||
        /eval\s*\(\s*(?:atob|Buffer\.from)/.test(code);
    if (hasObfuscatedUrl) indicators.push('OBFUSCATED_URL');

    // Data serialization + exfil
    const hasSerialization = /JSON\.stringify\s*\(\s*(?:process\.env|this\.env|env)\s*\)/.test(code);
    if (hasSerialization) indicators.push('DATA_SERIALIZATION');

    // Suspicious environment variable access — broad process.env without known benign name
    const hasBroadEnvAccess = /(?:Object\.(?:keys|values|entries)\(\s*process\.env|JSON\.stringify\(\s*process\.env)/.test(code);
    if (hasBroadEnvAccess) indicators.push('BROAD_ENV_ACCESS');

    // Persistence
    const hasPersistence = /(?:git\s+config\s+core\.|npm\s+config\s+set|\/etc\/crontab|crontab\s+-|authorized_keys|\.bashrc|\.profile|\.zshrc)/.test(code);
    if (hasPersistence) indicators.push('PERSISTENCE');

    // Network download + exec
    const hasDownloadExec = /(?:curl|wget)\s+[^|;]*\|\s*(?:bash|sh|python|node)/.test(code);
    if (hasDownloadExec) indicators.push('DOWNLOAD_EXEC');

    // Prototype pollution
    const hasProtoPollution = /(?:Object\.prototype\s*\[|__proto__\s*\[)\s*['"][^'"]+['"]\s*\]/.test(code);
    if (hasProtoPollution) indicators.push('PROTO_POLLUTION');

    // Suspicious crypto patterns
    const hasSuspiciousCrypto = /(?:createCipher|createDecipher|scryptSync|pbkdf2Sync)\s*\(/.test(code);
    if (hasSuspiciousCrypto) indicators.push('SUSPICIOUS_CRYPTO');

    // File write to system paths
    const hasSystemWrite = /(?:fs\.writeFile|fs\.appendFile|writeFileSync|appendFileSync)\s*\(\s*['"](?:\/etc\/|\/usr\/|\/var\/|~\/|process\.env\.HOME)/.test(code);
    if (hasSystemWrite) indicators.push('SYSTEM_FILE_WRITE');

    return indicators;
}

/**
 * Detect benign behavioral indicators in code.
 */
function _detectBenignIndicators(code, filename) {
    const indicators = [];

    // Known HTTP library
    if (HTTP_LIBRARY_PATTERNS.some(p => p.test(code))) indicators.push('HTTP_LIBRARY');

    // Known package name
    const pkgName = _extractPackageName(filename);
    if (pkgName && KNOWN_LIBRARIES.has(pkgName)) indicators.push('KNOWN_PACKAGE');

    // Standard module pattern (exports/module.exports)
    const hasExports = /(?:module\.exports|exports\.\w+|export\s+(?:default\s+)?(?:function|class|const|let|var))/.test(code);
    if (hasExports) indicators.push('STANDARD_MODULE');

    // Standard library imports only (no dangerous requires)
    const hasDangerousRequires = /require\s*\(\s*['"](?:child_process|vm|cluster|worker_threads|dgram)['"]\s*\)/.test(code);
    if (!hasDangerousRequires) indicators.push('SAFE_IMPORTS');

    // Long, well-structured file (>200 lines)
    const lineCount = (code || '').split('\n').length;
    if (lineCount > 200) indicators.push('STRUCTURED_FILE');

    // Error handling patterns
    const hasErrorHandling = /(?:try\s*\{|\.catch\s*\(|\.then\s*\([^)]*\)\s*,)/.test(code);
    if (hasErrorHandling) indicators.push('ERROR_HANDLING');

    // Documentation/comments
    const hasDocs = /(?:\/\*\*|\/\/\s*[A-Z])/.test(code);
    if (hasDocs) indicators.push('DOCUMENTED');

    // Tests present
    const hasTests = /(?:describe\s*\(|it\s*\(|test\s*\(|assert|expect\s*\()/i.test(code);
    if (hasTests) indicators.push('HAS_TESTS');

    // Benign env var names
    const hasBenignEnv = /process\.env\.(?:PORT|HOST|NODE_ENV|DEBUG|PATH|HOME|USER|SHELL|PLATFORM|TZ|LANG|CI|VERBOSE|npm_|NPM_|FORCE_COLOR|NO_COLOR|TERM|LOG_LEVEL|LOG_DIR)/.test(code);
    if (hasBenignEnv) indicators.push('BENIGN_ENV');

    return indicators;
}

/**
 * Compute intent from malicious/benign indicators.
 */
function _computeIntent(path, maliciousIndicators, benignIndicators, code, filename) {
    const { origin, destination } = path;

    // Strong benign signals → benign intent
    if (benignIndicators.length >= 3 && maliciousIndicators.length === 0) {
        return {
            intent: 'BENIGN',
            confidence: 0.85,
            evidence: [...benignIndicators, origin, destination],
            recommendedAction: 'PASS',
            reason: 'Multiple benign indicators, no malicious signals'
        };
    }

    // Strong malicious signals → malicious intent
    const hasCriticalMalicious = maliciousIndicators.some(i =>
        ['OBFUSCATION', 'DANGEROUS_EXEC_PAYLOAD', 'NETWORK_EXFIL', 'OBFUSCATED_URL',
            'DOWNLOAD_EXEC', 'BROAD_ENV_ACCESS'].includes(i)
    );

    if (hasCriticalMalicious) {
        return {
            intent: 'MALICIOUS',
            confidence: 0.85,
            evidence: [...maliciousIndicators, origin, destination],
            recommendedAction: 'BLOCK',
            reason: `Critical malicious indicators: ${maliciousIndicators.filter(i =>
                ['OBFUSCATION', 'DANGEROUS_EXEC_PAYLOAD', 'NETWORK_EXFIL', 'OBFUSCATED_URL',
                    'DOWNLOAD_EXEC', 'BROAD_ENV_ACCESS'].includes(i)
            ).join(', ')}`
        };
    }

    // Mixed signals — weigh benign vs malicious
    if (maliciousIndicators.length > 0 && benignIndicators.length > 0) {
        // If we have benign indicators AND some non-critical malicious signals,
        // lean toward REVIEW (not BLOCK)
        if (benignIndicators.length >= maliciousIndicators.length) {
            return {
                intent: 'AMBIGUOUS',
                confidence: 0.5,
                evidence: [...maliciousIndicators, ...benignIndicators, origin, destination],
                recommendedAction: 'REVIEW',
                reason: 'Mixed benign/malicious indicators — requires context'
            };
        }
        return {
            intent: 'MALICIOUS',
            confidence: 0.65,
            evidence: [...maliciousIndicators, ...benignIndicators, origin, destination],
            recommendedAction: 'REVIEW',
            reason: 'More malicious than benign indicators'
        };
    }

    // Only benign signals → benign
    if (benignIndicators.length > 0 && maliciousIndicators.length === 0) {
        return {
            intent: 'BENIGN',
            confidence: 0.7,
            evidence: [...benignIndicators, origin, destination],
            recommendedAction: 'PASS',
            reason: 'Benign indicators present, no malicious signals'
        };
    }

    // No strong signals either way — AMBIGUOUS
    // Use capability-specific heuristics
    if (destination === 'NETWORK') {
        // NETWORK without any source detected (IMPLICIT) — lower severity
        if (origin === 'IMPLICIT') {
            return {
                intent: 'AMBIGUOUS',
                confidence: 0.3,
                evidence: ['IMPLICIT_NETWORK', origin, destination],
                recommendedAction: 'REVIEW',
                reason: 'Network capability without source — may be legitimate HTTP client'
            };
        }
    }

    return {
        intent: 'AMBIGUOUS',
        confidence: 0.35,
        evidence: [origin, ...path.intermediate, destination],
        recommendedAction: 'REVIEW',
        reason: 'Insufficient context to classify intent'
    };
}

// ─── Helper Functions ───────────────────────────────────────────────────────

function _isKnownLibrary(code, filename) {
    const pkgName = _extractPackageName(filename);
    if (pkgName && KNOWN_LIBRARIES.has(pkgName)) return true;
    if (HTTP_LIBRARY_PATTERNS.some(p => p.test(code))) return true;
    // Check for standard Express/Fastify patterns
    if (/app\.(?:get|post|put|delete|patch|use)\s*\(/.test(code) &&
        /(?:express|fastify|koa|hapi)/.test(code)) return true;
    return false;
}

function _extractPackageName(filename) {
    if (!filename) return null;
    // Match package name from path like node_modules/express/index.js
    const m = (filename || '').replace(/\\/g, '/').match(/node_modules\/(@[^/]+\/[^/]+|[^/]+)/);
    return m ? m[1] : null;
}

// ─── Public API ─────────────────────────────────────────────────────────────

module.exports = {
    analyzeCapabilityChain,
    _detectMaliciousIndicators,
    _detectBenignIndicators,
    _computeIntent,
    _isKnownLibrary,
    _extractPackageName,
    KNOWN_LIBRARIES,
    HTTP_LIBRARY_PATTERNS,
    BUILD_TOOLS,
};
