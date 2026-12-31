'use strict';

/**
 * Reachability 2.0 — Determines if code is actually executable.
 *
 * Three states:
 *   REACHABLE      — confirmed path from entry point
 *   NOT_REACHABLE  — confirmed no path from entry point
 *   UNKNOWN        — cannot determine (insufficient analysis)
 *
 * Rules:
 *   UNKNOWN → NEVER BLOCK
 *   NOT_REACHABLE → NEVER BLOCK
 *   REACHABLE → requires provenance
 *
 * Part of Sentinel Detection Engine. No product-specific imports.
 */

const REACHABILITY_STATES = {
    REACHABLE:      'REACHABLE',
    NOT_REACHABLE:  'NOT_REACHABLE',
    UNKNOWN:        'UNKNOWN'
};

const DYNAMIC_PATTERNS = [
    /require\s*\(\s*[^'"`\s]/,           // require(variable) — not a string literal
    /require\s*\(\s*\`/,                 // require(`template`)
    /eval\s*\(/,                          // eval(...)
    /Function\s*\(/,                     // Function(...)
    /new\s+Function/,                    // new Function(...)
    /\$_\[/,                             // eval-based obfuscation
    /atob\s*\(/,                         // base64 decode
    /Buffer\.from\s*\(\s*[^,]+,\s*['"]base64['"]/  // base64 decode
];

class Reachability {

    /**
     * @param {PackageExecutionGraph} peg - The package execution graph
     */
    constructor(peg) {
        this.peg = peg;
        this._cache = new Map();
    }

    /**
     * Check reachability for a target file.
     *
     * @param {string} targetPath - The file to check
     * @returns {{ state: string, provenance: Object }}
     */
    check(targetPath) {
        if (this._cache.has(targetPath)) {
            return this._cache.get(targetPath);
        }

        const result = this._evaluate(targetPath);
        this._cache.set(targetPath, result);
        return result;
    }

    _evaluate(targetPath) {
        const targetNode = this.peg.getNode(targetPath);
        if (!targetNode) {
            return this._unknown('FILE_NOT_FOUND');
        }

        // Native addons → UNKNOWN (separate analysis via NativeArtifact)
        if (targetNode.type === 'NATIVE_ARTIFACT') {
            return this._unknown('NATIVE_ARTIFACT');
        }

        // Build effective entry points: main/bin/exports + lifecycle targets
        const entryPoints = this._getEffectiveEntryPoints();
        if (entryPoints.length === 0) {
            return this._unknown('NO_ENTRY_POINTS');
        }

        // Check for dynamic patterns in any entry point
        // If any entry point has dynamic require/eval, we can't statically prove
        // that non-imported files are NOT_REACHABLE
        const hasDynamicEntryPoint = this._hasDynamicEntryPoint(entryPoints);

        // Check for dynamic patterns in import chain ancestors (not the target itself)
        const hasDynamicAncestor = this._hasDynamicAncestor(targetPath);
        if (hasDynamicAncestor) {
            return this._unknown('DYNAMIC_IMPORT_IN_CHAIN');
        }

        // Walk from each entry point to see if we can reach the target
        for (const ep of entryPoints) {
            const path = this._findPath(ep.path, targetPath, new Set());
            if (path) {
                const activation = ep.type === 'lifecycle' ? 'INSTALL' : 'RUNTIME';
                const confidence = this._computeConfidence(path.length, targetNode.lazy);
                return {
                    state: REACHABILITY_STATES.REACHABLE,
                    provenance: {
                        source: 'Reachability',
                        entryFile: ep.path,
                        entryType: ep.type,
                        targetFile: targetPath,
                        path: path,
                        confidence: confidence,
                        analysisMethod: 'STATIC_IMPORT_CHAIN',
                        activation: activation
                    }
                };
            }
        }

        // Not reachable — but if any entry point has dynamic patterns,
        // we can't be sure the file isn't loaded dynamically
        if (hasDynamicEntryPoint) {
            return this._unknown('DYNAMIC_ENTRY_POINT');
        }

        // Target exists but is not reachable from any entry point
        return {
            state: REACHABILITY_STATES.NOT_REACHABLE,
            provenance: {
                source: 'Reachability',
                targetFile: targetPath,
                reason: 'File exists but no import chain connects it to any entry point',
                confidence: 0.85,
                analysisMethod: 'STATIC_IMPORT_CHAIN'
            }
        };
    }

    _getEffectiveEntryPoints() {
        const entryPoints = [...this.peg.entryPoints];

        // Add lifecycle script targets as entry points
        for (const ls of this.peg.lifecycleScripts) {
            const targetFile = this._extractScriptTarget(ls.command);
            if (targetFile) {
                entryPoints.push({ path: targetFile, type: 'lifecycle' });
            }
        }

        return entryPoints;
    }

    _extractScriptTarget(cmd) {
        const match = cmd.match(/node\s+([^\s&|;]+)/);
        if (match) {
            const target = match[1].replace(/^\.\//, '');
            return this.peg.getNode(target) ? target : null;
        }
        return null;
    }

    _hasDynamicEntryPoint(entryPoints) {
        for (const ep of entryPoints) {
            const node = this.peg.getNode(ep.path);
            if (node && node.content && this._hasDynamicPatterns(node.content)) {
                return true;
            }
        }
        return false;
    }

    _findPath(fromPath, targetPath, visited) {
        if (fromPath === targetPath) return [fromPath];
        if (visited.has(fromPath)) return null;
        visited.add(fromPath);

        const fromNode = this.peg.getNode(fromPath);
        if (!fromNode) return null;

        // Get files that this file imports (forward edges)
        const allNodes = this.peg.getNodes();
        const imports = allNodes
            .filter(n => n.importedBy && n.importedBy.includes(fromPath))
            .map(n => n.path);

        for (const imp of imports) {
            const subPath = this._findPath(imp, targetPath, new Set(visited));
            if (subPath) {
                const lazy = this.peg.getNode(imp);
                const lazyMark = lazy && lazy.lazy ? ' (dynamic)' : '';
                return [`${fromPath} -> require('${imp}')${lazyMark}`, ...subPath];
            }
        }

        return null;
    }

    _hasDynamicAncestor(targetPath) {
        const targetNode = this.peg.getNode(targetPath);
        if (!targetNode) return false;

        // Only check import chain ancestors, NOT the target itself
        // The target's own content is irrelevant — we're asking "how did we get here?"
        const ancestors = targetNode.importedBy || [];
        for (const ancestor of ancestors) {
            const ancestorNode = this.peg.getNode(ancestor);
            if (ancestorNode && ancestorNode.content && this._hasDynamicPatterns(ancestorNode.content)) {
                return true;
            }
        }

        return false;
    }

    _hasDynamicPatterns(content) {
        return DYNAMIC_PATTERNS.some(pattern => pattern.test(content));
    }

    _computeConfidence(pathLength, isLazy) {
        // Confidence decreases with distance from entry point
        // Base: 0.95, each hop -0.05, lazy -0.2
        let confidence = 0.95;
        confidence -= (pathLength - 1) * 0.05;
        if (isLazy) confidence -= 0.2;
        return Math.max(0.1, Math.min(1.0, confidence));
    }

    _unknown(reason) {
        return {
            state: REACHABILITY_STATES.UNKNOWN,
            provenance: {
                source: 'Reachability',
                reason: reason,
                confidence: 0.0,
                analysisMethod: 'ABSENCE'
            }
        };
    }
}

Reachability.REACHABILITY_STATES = REACHABILITY_STATES;

module.exports = Reachability;
