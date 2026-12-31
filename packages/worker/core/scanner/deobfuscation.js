/**
 * Sentinel: Deobfuscation Normalizer (v1.0)
 * 
 * Deterministic code normalization for capability graph analysis.
 * NO code execution, NO network calls, NO eval.
 * 
 * Applied BEFORE capability_graph.trace() to reveal hidden patterns
 * in obfuscated code.
 */

'use strict';

class DeobfuscationNormalizer {
    constructor() {
        this.maxIterations = 5;
        this.maxStringResolveDepth = 3;
    }

    /**
     * Main entry point: normalize code through all transforms.
     * Returns normalized code string.
     */
    normalize(code) {
        if (!code || typeof code !== 'string') return code;
        if (code.length > 2000000) return this._normalizeLargeFile(code);

        // U8b: For large inputs (>16KB), skip expensive cosmetic transforms
        // that run in a loop and cause O(n*iterations) slowdown on single-line bundles.
        // _normalizeComputedProperties and _simplifyBracketAccess normalize bracket
        // notation (obj["x"] → obj.x) which is useful for pattern matching but
        // catastrophic on 50KB+ single-line inputs due to regex backtracking.
        const skipCosmetic = code.length > 8 * 1024;

        let result = code;
        let prev = '';
        let iter = 0;

        // Iterate until stable (constant folding, alias resolution)
        while (result !== prev && iter < this.maxIterations) {
            prev = result;
            result = this._decodeHexStrings(result);
            result = this._decodeCharCodes(result);
            result = this._decodeBase64Strings(result);
            result = this._decodeBufferFrom(result);
            result = this._foldStringConcat(result);
            result = this._resolveVariableAliases(result);
            result = this._resolveArrayAccess(result);
            if (!skipCosmetic) {
                result = this._normalizeComputedProperties(result);
                result = this._simplifyBracketAccess(result);
            }
            iter++;
        }

        return result;
    }

    /**
     * For files >2MB: sample chunks instead of full normalization.
     */
    _normalizeLargeFile(code) {
        const chunks = [];
        const chunkSize = 50000;
        const samplePoints = [0, 100000, 300000, 600000, 1000000, 1500000];

        for (const start of samplePoints) {
            if (start >= code.length) break;
            const end = Math.min(start + chunkSize, code.length);
            chunks.push(this.normalize(code.substring(start, end)));
        }

        return chunks.join('\n');
    }

    /**
     * 1. Decode hex escape sequences in strings.
     * "\x65\x76\x69\x6c" → "evil"
     */
    _decodeHexStrings(code) {
        return code.replace(/"((?:\\x[0-9a-fA-F]{2})+)"/g, (match, hexStr) => {
            try {
                const decoded = hexStr.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
                    String.fromCharCode(parseInt(hex, 16))
                );
                if (this._isPrintable(decoded) && decoded.length > 1) {
                    return JSON.stringify(decoded);
                }
            } catch (e) {}
            return match;
        }).replace(/'((?:\\x[0-9a-fA-F]{2})+)'/g, (match, hexStr) => {
            try {
                const decoded = hexStr.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
                    String.fromCharCode(parseInt(hex, 16))
                );
                if (this._isPrintable(decoded) && decoded.length > 1) {
                    return JSON.stringify(decoded);
                }
            } catch (e) {}
            return match;
        });
    }

    /**
     * 2. Decode String.fromCharCode calls.
     * String.fromCharCode(101,118,105,108) → "evil"
     */
    _decodeCharCodes(code) {
        return code.replace(
            /String\.fromCharCode\s*\(\s*([\d\s,]+)\s*\)/g,
            (match, nums) => {
                try {
                    const chars = nums.split(',').map(n => parseInt(n.trim(), 10));
                    if (chars.every(c => c >= 32 && c <= 126)) {
                        return JSON.stringify(String.fromCharCode(...chars));
                    }
                } catch (e) {}
                return match;
            }
        );
    }

    /**
     * 3. Decode Base64 strings via atob().
     * atob("ZXZpbA==") → "evil"
     */
    _decodeBase64Strings(code) {
        return code.replace(
            /\batob\s*\(\s*["']([A-Za-z0-9+/=]{8,})["']\s*\)/g,
            (match, b64) => {
                try {
                    const decoded = Buffer.from(b64, 'base64').toString('utf8');
                    if (this._isPrintable(decoded) && decoded.length > 1 && decoded.length < 500) {
                        return JSON.stringify(decoded);
                    }
                } catch (e) {}
                return match;
            }
        );
    }

    /**
     * 3b. Decode Buffer.from() with numeric arrays.
     * Buffer.from([100,108,45,116,97,114]).toString() → "dl-tar"
     */
    _decodeBufferFrom(code) {
        return code.replace(
            /Buffer\.from\s*\(\s*\[([\d\s,x,a-fA-F]+)\]\s*(?:,\s*['"][^'"]*['"]\s*)?\)\s*\.\s*toString\s*\(\s*\)/g,
            (match, numsStr) => {
                try {
                    const nums = numsStr.split(',').map(n => {
                        n = n.trim();
                        if (n.startsWith('0x') || n.startsWith('0X')) return parseInt(n, 16);
                        return parseInt(n, 10);
                    });
                    if (nums.every(n => n >= 0 && n <= 255) && nums.length > 0) {
                        return JSON.stringify(Buffer.from(nums).toString('utf8'));
                    }
                } catch (e) {}
                return match;
            }
        );
    }

    /**
     * 4. Fold string concatenation.
     * "ht" + "tp" + "s" → "https"
     * "https://" + domain → leave as-is (contains variable)
     */
    _foldStringConcat(code) {
        const strLit = /["']([^"']+)["']/;
        const concat = /(["'][^"']+["'])\s*\+\s*(["'][^"']+["'])/g;

        let result = code;
        let safety = 0;
        while (concat.test(result) && safety < 20) {
            result = result.replace(concat, (match, a, b) => {
                const aMatch = a.match(strLit);
                const bMatch = b.match(strLit);
                if (aMatch && bMatch) {
                    return JSON.stringify(aMatch[1] + bMatch[1]);
                }
                return match;
            });
            concat.lastIndex = 0;
            safety++;
        }
        return result;
    }

    /**
     * 5. Resolve simple variable aliases.
     * var _0x1234 = "eval"; ... window[_0x1234](...) → window["eval"](...)
     * var a = "child_process"; require(a) → require("child_process")
     */
    _resolveVariableAliases(code) {
        // Find simple string assignments: var x = "literal"
        const assignments = new Map();
        const assignRegex = /(?:var|let|const)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*["']([^"']+)["']\s*;/g;
        let m;
        while ((m = assignRegex.exec(code)) !== null) {
            const varName = m[1];
            const value = m[2];
            // Only alias short variable names (likely obfuscation aliases)
            if (varName.length <= 15 && value.length <= 100) {
                assignments.set(varName, value);
            }
        }

        if (assignments.size === 0) return code;

        let result = code;
        for (const [varName, value] of assignments) {
            // Replace: varName used in property access, require, function calls
            // But NOT: the assignment itself, or other var declarations
            const patterns = [
                // window[varName] → window["value"]
                new RegExp(`(\\w+)\\[\\s*${this._escRegex(varName)}\\s*\\]`, 'g'),
                // require(varName) → require("value")
                new RegExp(`require\\s*\\(\\s*${this._escRegex(varName)}\\s*\\)`, 'g'),
                // obj[varName] → obj["value"]
                new RegExp(`(\\w+\\.\\w+)\\[\\s*${this._escRegex(varName)}\\s*\\]`, 'g'),
            ];

            for (const pat of patterns) {
                result = result.replace(pat, (match, prefix) => {
                    // Don't replace if it's part of a larger expression
                    if (match.includes('=') || match.includes('var ') || match.includes('const ')) {
                        return match;
                    }
                    return match.replace(new RegExp(this._escRegex(varName), 'g'), JSON.stringify(value));
                });
            }
        }

        return result;
    }

    /**
     * 5b. Resolve array access on string literal arrays.
     * var _0x1234=["https://evil.com"]; _0x1234[0] → "https://evil.com"
     * obj._0x1234[0] → obj."https://evil.com" → obj["https://evil.com"]
     * obj[_0x1234[0]] → obj["https://evil.com"]
     */
    _resolveArrayAccess(code) {
        // Find: var name = ["lit1", "lit2", ...];
        const arrayAssignRegex = /(?:var|let|const)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*\[((?:["'][^"']*["']\s*,?\s*)+)\]\s*;/g;
        const arrays = new Map();
        let m;
        while ((m = arrayAssignRegex.exec(code)) !== null) {
            const varName = m[1];
            const itemsStr = m[2];
            const items = [];
            const itemRegex = /["']([^"']*)["']/g;
            let im;
            while ((im = itemRegex.exec(itemsStr)) !== null) {
                items.push(im[1]);
            }
            if (items.length > 0 && varName.length <= 20) {
                arrays.set(varName, items);
            }
        }

        if (arrays.size === 0) return code;

        let result = code;
        for (const [varName, items] of arrays) {
            // Case 1: .varName[index] → .value (property access, no quotes)
            result = result.replace(
                new RegExp(`\\.(${this._escRegex(varName)})\\s*\\[\\s*(\\d+)\\s*\\]`, 'g'),
                (match, vn, idx) => {
                    const i = parseInt(idx, 10);
                    if (i >= 0 && i < items.length) {
                        const val = items[i];
                        if (/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(val)) {
                            return `.${val}`;
                        }
                        return `[${JSON.stringify(val)}]`;
                    }
                    return match;
                }
            );
            // Case 2: obj[varName[index]] → obj["value"]
            result = result.replace(
                new RegExp(`(\\w+)\\[\\s*${this._escRegex(varName)}\\s*\\[\\s*(\\d+)\\s*\\]\\s*\\]`, 'g'),
                (match, obj, idx) => {
                    const i = parseInt(idx, 10);
                    if (i >= 0 && i < items.length) {
                        return `${obj}[${JSON.stringify(items[i])}]`;
                    }
                    return match;
                }
            );
            // Case 3: varName[index] standalone → "value"
            result = result.replace(
                new RegExp(`(?<![.\\w])${this._escRegex(varName)}\\s*\\[\\s*(\\d+)\\s*\\]`, 'g'),
                (match, idx) => {
                    const i = parseInt(idx, 10);
                    if (i >= 0 && i < items.length) {
                        return JSON.stringify(items[i]);
                    }
                    return match;
                }
            );
        }
        return result;
    }

    /**
     * 6. Normalize computed property access.
     * obj["expr"] → obj.expr (when identifier-safe)
     */
    _normalizeComputedProperties(code) {
        return code.replace(
            /(\w+)\[\s*["']([a-zA-Z_$][a-zA-Z0-9_$]*)["']\s*\]/g,
            (match, obj, prop) => `${obj}.${prop}`
        );
    }

    /**
     * 7. Simplify bracket notation for simple identifiers.
     * obj["prop"] → obj.prop
     * $["ajax"] → $.ajax
     * window["eval"] → window.eval
     */
    _simplifyBracketAccess(code) {
        // obj["identifier"] → obj.identifier (only for valid JS identifiers)
        return code.replace(
            /(\w+|\$\w*)\s*\[\s*["']([a-zA-Z_$][a-zA-Z0-9_$]*)["']\s*\]/g,
            (match, obj, prop) => `${obj}.${prop}`
        );
    }

    /**
     * Check if string is printable ASCII (likely meaningful).
     */
    _isPrintable(str) {
        return /^[\x20-\x7E\s]+$/.test(str);
    }

    /**
     * Escape regex special characters.
     */
    _escRegex(str) {
        return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
}

// Singleton
const instance = new DeobfuscationNormalizer();
module.exports = instance;
