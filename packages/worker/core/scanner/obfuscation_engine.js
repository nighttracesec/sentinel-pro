'use strict';

/**
 * B4.19 Obfuscation Engine
 *
 * Decodes obfuscated payloads and re-extracts semantic evidence.
 * Architecture:
 *
 *   raw source
 *     ↓
 *   detect encoding candidates
 *     ↓
 *   safe decode (bounded, no DoS)
 *     ↓
 *   decoded representation
 *     ↓
 *   re-run capability + source/sink extraction
 *     ↓
 *   evidence signals
 *
 * Hard limits:
 *   MAX_DECODE_DEPTH = 3 (nested decoding)
 *   MAX_DECODED_BYTES = 50KB (decoded output)
 *   MAX_EXEC評価_ATTEMPTS = 5 (eval/Function calls)
 */

const MAX_DECODE_DEPTH = 3;
const MAX_DECODED_BYTES = 50 * 1024;
const MAX_EXEC_ATTEMPTS = 5;

/**
 * Detect and decode obfuscated content in source code.
 * Returns an array of decoded payloads with their source locations.
 */
function decodeObfuscated(source, filename) {
    if (!source || typeof source !== 'string') return [];
    if (source.length > MAX_DECODED_BYTES * 4) return []; // Source too large

    const decoded = [];
    const seen = new Set();

    // Phase 1: Extract encoding candidates
    const candidates = _extractCandidates(source, filename);

    // Phase 2: Decode each candidate
    for (const c of candidates) {
        const result = _safeDecode(c);
        if (result && result.decoded && !seen.has(result.decoded)) {
            seen.add(result.decoded);
            decoded.push(result);
        }
    }

    return decoded;
}

/**
 * Extract encoding candidates from source code.
 * Returns array of { type, raw, start, end, depth }
 */
function _extractCandidates(source, filename) {
    const candidates = [];

    // Base64: Buffer.from('...', 'base64') / new Buffer('...', 'base64') / atob('...')
    _extractWithRegex(source, /Buffer\.from\s*\(\s*['"`]([A-Za-z0-9+/=]{8,})['"`]\s*,\s*['"`]base64['"`]\s*\)/g, 'BASE64', candidates);
    _extractWithRegex(source, /new\s+Buffer\s*\(\s*['"`]([A-Za-z0-9+/=]{8,})['"`]\s*,\s*['"`]base64['"`]\s*\)/g, 'BASE64', candidates);
    _extractWithRegex(source, /\batob\s*\(\s*['"`]([A-Za-z0-9+/=]{8,})['"`]\s*\)/g, 'BASE64', candidates);

    // Hex: Buffer.from('...', 'hex') / \x41\x42 pattern
    _extractWithRegex(source, /Buffer\.from\s*\(\s*['"`]([0-9a-fA-F]{8,})['"`]\s*,\s*['"`]hex['"`]\s*\)/g, 'HEX', candidates);
    _extractWithRegex(source, /\\x([0-9a-fA-F]{2})/g, 'HEX_BYTE', candidates);

    // Unicode escapes: \u0041\u0042
    _extractWithRegex(source, /\\u([0-9a-fA-F]{4})/g, 'UNICODE', candidates);

    // String.fromCharCode(104, 101, ...)
    _extractWithRegex(source, /String\.fromCharCode\s*\(\s*((?:[0-9]{1,3}\s*,?\s*){2,})\)/g, 'CHARCODE', candidates);

    // Char-code arrays: [104, 101, 108, 108, 111] (long arrays)
    _extractWithRegex(source, /\[(?:[0-9]{1,3}\s*,\s*){5,}[0-9]{1,3}\]/g, 'CHARCODE_ARRAY', candidates);

    // Dynamic require: require(Buffer.from('...', 'base64').toString())
    _extractWithRegex(source, /require\s*\(\s*(?:Buffer\.from\s*\(\s*['"`]([A-Za-z0-9+/=]{8,})['"`]\s*,\s*['"`]base64['"`]\s*\)\.toString|eval\s*\(\s*['"`]([^'"]+)['"`]\s*\))/g, 'DYNAMIC_REQUIRE', candidates);

    return candidates;
}

/**
 * Extract matches with a regex and return candidate objects.
 */
function _extractWithRegex(source, regex, type, candidates) {
    let match;
    while ((match = regex.exec(source)) !== null) {
        candidates.push({
            type: type,
            raw: match[0],
            capture: match[1] || match[0],
            start: match.index,
            end: match.index + match[0].length,
            depth: 0
        });
    }
}

/**
 * Safely decode a candidate.
 * Returns { type, raw, decoded, encoding, confidence }
 */
function _safeDecode(candidate) {
    try {
        let decoded = null;
        let encoding = candidate.type;
        let confidence = 0.5;

        switch (candidate.type) {
            case 'BASE64': {
                const buf = Buffer.from(candidate.capture, 'base64');
                if (buf.length > MAX_DECODED_BYTES) return null;
                decoded = buf.toString('utf8');
                // Check if decoded content is printable
                if (!_isPrintable(decoded)) return null;
                confidence = 0.7;
                break;
            }
            case 'HEX': {
                const buf = Buffer.from(candidate.capture, 'hex');
                if (buf.length > MAX_DECODED_BYTES) return null;
                decoded = buf.toString('utf8');
                if (!_isPrintable(decoded)) return null;
                confidence = 0.7;
                break;
            }
            case 'HEX_BYTE': {
                // Single \xNN — decode the whole sequence
                const hexBytes = candidate.raw.match(/\\x([0-9a-fA-F]{2})/g);
                if (!hexBytes || hexBytes.length < 3) return null; // Skip short sequences
                const bytes = hexBytes.map(h => parseInt(h.slice(2), 16));
                const buf = Buffer.from(bytes);
                if (buf.length > MAX_DECODED_BYTES) return null;
                decoded = buf.toString('utf8');
                if (!_isPrintable(decoded)) return null;
                confidence = 0.6;
                break;
            }
            case 'UNICODE': {
                const uniBytes = candidate.raw.match(/\\u([0-9a-fA-F]{4})/g);
                if (!uniBytes || uniBytes.length < 3) return null;
                const chars = uniBytes.map(u => parseInt(u.slice(2), 16));
                decoded = String.fromCharCode(...chars);
                if (!_isPrintable(decoded)) return null;
                confidence = 0.6;
                break;
            }
            case 'CHARCODE': {
                // Extract numbers from String.fromCharCode(104, 101, ...)
                const nums = candidate.capture.match(/[0-9]{1,3}/g);
                if (!nums || nums.length < 3) return null;
                const charCodes = nums.map(Number).filter(n => n >= 0 && n <= 65535);
                if (charCodes.length < 3) return null;
                decoded = String.fromCharCode(...charCodes);
                if (!_isPrintable(decoded)) return null;
                confidence = 0.7;
                break;
            }
            case 'CHARCODE_ARRAY': {
                const nums = candidate.capture.match(/[0-9]{1,3}/g);
                if (!nums || nums.length < 5) return null;
                const charCodes = nums.map(Number).filter(n => n >= 0 && n <= 65535);
                if (charCodes.length < 5) return null;
                decoded = String.fromCharCode(...charCodes);
                if (!_isPrintable(decoded)) return null;
                confidence = 0.8; // High confidence — long char-code arrays are almost always obfuscation
                break;
            }
            case 'DYNAMIC_REQUIRE': {
                // Decode the base64 part
                const b64 = candidate.capture;
                if (b64) {
                    const buf = Buffer.from(b64, 'base64');
                    if (buf.length > MAX_DECODED_BYTES) return null;
                    decoded = buf.toString('utf8');
                    if (!_isPrintable(decoded)) return null;
                    confidence = 0.9; // Dynamic require with encoding = very suspicious
                }
                break;
            }
            default:
                return null;
        }

        if (!decoded || decoded.length === 0) return null;

        return {
            type: candidate.type,
            raw: candidate.raw,
            decoded: decoded,
            encoding: encoding,
            confidence: confidence,
            start: candidate.start,
            end: candidate.end
        };
    } catch (e) {
        return null;
    }
}

/**
 * Check if a string is mostly printable (ASCII + common Unicode).
 */
function _isPrintable(str) {
    if (str.length === 0) return false;
    let printable = 0;
    for (let i = 0; i < str.length; i++) {
        const code = str.charCodeAt(i);
        if (code >= 32 && code < 127) printable++;
        else if (code === 9 || code === 10 || code === 13) printable++; // tab/newline/cr
        else if (code > 127 && code < 65535) printable++; // Unicode
    }
    return printable / str.length > 0.7;
}

/**
 * Analyze decoded payloads for malicious patterns.
 * Returns array of evidence signals.
 */
function analyzeDecoded(decodedPayloads, filename) {
    const signals = [];

    for (const d of decodedPayloads) {
        const text = d.decoded;

        // child_process patterns
        if (/\b(exec|execSync|spawn|spawnSync|execFile|fork)\s*\(/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_EXEC',
                severity: 10,
                riskLevel: 10,
                message: `Decoded ${d.type} contains child_process execution`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // Network patterns
        if (/\b(http|https|net|dgram|dns)\b/.test(text) && /\b(request|get|post|connect|createConnection|lookup)\s*\(/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_NETWORK',
                severity: 8,
                riskLevel: 8,
                message: `Decoded ${d.type} contains network activity`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // eval/Function
        if (/\beval\s*\(/.test(text) || /\bnew\s+Function\s*\(/.test(text) || /\bFunction\s*\(/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_EVAL',
                severity: 9,
                riskLevel: 9,
                message: `Decoded ${d.type} contains eval/Function constructor`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // require with dynamic path
        if (/\brequire\s*\(/.test(text) && !/require\s*\(\s*['"][a-z@]/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_REQUIRE',
                severity: 8,
                riskLevel: 8,
                message: `Decoded ${d.type} contains dynamic require`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // fs operations
        if (/\bfs\b/.test(text) && /\b(writeFile|appendFile|unlink|chmod|chown|mkdir)\s*\(/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_FS',
                severity: 7,
                riskLevel: 7,
                message: `Decoded ${d.type} contains filesystem modification`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // crypto mining patterns
        if (/\b(crypto|hash|sha256|md5|scrypt|argon)\b/.test(text) && /\b(require\s*\(\s*['"]crypto['"]\)|createHash\s*\(|pbkdf2\s*\(|scrypt\s*\(|randomBytes\s*\()/) {
            // Only flag if combined with network (mining pool connection)
            if (/\b(http|net|ws|wss|socket|stratum)\b/.test(text)) {
                signals.push({
                    type: 'OBFUSCATED_MINING',
                    severity: 10,
                    riskLevel: 10,
                    message: `Decoded ${d.type} contains crypto + network (possible miner)`,
                    evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                    source: 'obfuscation_engine',
                    decoded: text.slice(0, 500),
                    encoding: d.type
                });
            }
        }

        // Credential stealing patterns
        if (/\b(password|secret|token|key|credential|auth)\b/i.test(text) &&
            /\b(fs\.read|fs\.write|http|net|request|fetch|axios)\b/.test(text)) {
            signals.push({
                type: 'OBFUSCATED_CREDENTIAL_THEFT',
                severity: 10,
                riskLevel: 10,
                message: `Decoded ${d.type} accesses credentials + external channel`,
                evidence: [d.type + ' decode from ' + filename, text.slice(0, 200)],
                source: 'obfuscation_engine',
                decoded: text.slice(0, 500),
                encoding: d.type
            });
        }

        // Nested encoding (decode again)
        if (d.depth < MAX_DECODE_DEPTH) {
            const nested = decodeObfuscated(text, filename + ':decoded');
            for (const n of nested) {
                n.depth = d.depth + 1;
                signals.push({
                    type: 'NESTED_OBFUSCATION',
                    severity: 9,
                    riskLevel: 9,
                    message: `Nested ${n.type} inside ${d.type} (depth ${n.depth})`,
                    evidence: [d.type + ' → ' + n.type + ' in ' + filename, n.decoded.slice(0, 200)],
                    source: 'obfuscation_engine',
                    decoded: n.decoded.slice(0, 500),
                    encoding: n.type
                });
                // Recursively analyze nested decoded content
                const nestedSignals = analyzeDecoded([n], filename);
                signals.push(...nestedSignals);
            }
        }
    }

    return signals;
}

module.exports = { decodeObfuscated, analyzeDecoded, MAX_DECODE_DEPTH, MAX_DECODED_BYTES, MAX_EXEC_ATTEMPTS };
