'use strict';

/**
 * B4.18 Dependency Reachability
 *
 * Determines whether a transitive dependency is reachable from a root
 * package's entry points by analyzing import/require statements.
 *
 * Reachability flow:
 *   root package entry points
 *     → root files (via PEG import chain)
 *       → require('dep-name') / import('dep-name')
 *         → node_modules/dep-name/...
 *
 * States:
 *   REACHABLE    — proven import chain from entry point to dep
 *   NOT_REACHABLE — no import chain found
 *   UNKNOWN      — dynamic imports defeat static analysis
 *
 * Policy (from reachability.js):
 *   UNKNOWN never blocks
 *   NOT_REACHABLE never blocks
 *   REACHABLE requires provenance
 */

const fs = require('fs');
const path = require('path');

const REACHABILITY_STATES = {
    REACHABLE: 'REACHABLE',
    NOT_REACHABLE: 'NOT_REACHABLE',
    UNKNOWN: 'UNKNOWN'
};

class DependencyReachability {
    constructor(rootDir, options = {}) {
        this.rootDir = rootDir;
        this.clock = options.clock || new Date();
    }

    /**
     * Analyze reachability of transitive dependencies from root package files.
     *
     * @param {string[]} rootFiles - Array of relative paths to root package files
     * @param {Object} packageJson - Root package.json
     * @param {Array} depScanResults - Results from DependencyScanner.scanAll
     * @returns {Object} reachability map: depName → { state, provenance }
     */
    analyze(rootFiles, packageJson, depScanResults) {
        if (!rootFiles || rootFiles.length === 0 || !depScanResults || !depScanResults.results) {
            return {};
        }

        const results = {};

        // Build set of reachable root files (from entry points)
        const reachableRootFiles = this._findReachableRootFiles(rootFiles, packageJson);

        // Check for dynamic imports in root files (defeats static analysis)
        const hasDynamicImports = this._checkDynamicImports(rootFiles);

        for (const dep of depScanResults.results) {
            if (dep.verdict === 'PASS') continue; // Only analyze non-PASS deps

            const depName = dep.name;
            const reachResult = this._analyzeDepReachability(depName, reachableRootFiles, rootFiles, hasDynamicImports);
            results[depName] = reachResult;
        }

        return results;
    }

    /**
     * Find root files that are reachable from entry points.
     * Uses BFS through require/import statements.
     */
    _findReachableRootFiles(rootFiles, packageJson) {
        const reachable = new Set();
        const queue = [];

        // Find entry points from package.json
        const entryPoints = this._getEntryPoints(packageJson, rootFiles);

        for (const ep of entryPoints) {
            if (rootFiles.includes(ep)) {
                reachable.add(ep);
                queue.push(ep);
            }
        }

        // BFS through imports
        const DYNAMIC_PATTERNS = [
            /require\s*\(\s*[^'"]/,
            /import\s*\(\s*[^'"]/,
            /eval\s*\(/,
            /Function\s*\(/
        ];

        while (queue.length > 0) {
            const current = queue.shift();
            const fullPath = path.join(this.rootDir, current);
            let content;
            try {
                content = fs.readFileSync(fullPath, 'utf8');
            } catch { continue; }

            // Extract require/import paths
            const imports = this._extractImports(content, current);

            for (const imp of imports) {
                if (!rootFiles.includes(imp)) continue;
                if (reachable.has(imp)) continue;
                reachable.add(imp);
                queue.push(imp);
            }
        }

        return reachable;
    }

    /**
     * Get entry points from package.json
     */
    _getEntryPoints(packageJson, rootFiles) {
        const entries = [];

        if (packageJson.main) {
            entries.push(this._normalizePath(packageJson.main));
        }
        if (packageJson.bin) {
            if (typeof packageJson.bin === 'string') {
                entries.push(this._normalizePath(packageJson.bin));
            } else {
                for (const v of Object.values(packageJson.bin)) {
                    entries.push(this._normalizePath(v));
                }
            }
        }
        if (packageJson.exports) {
            if (typeof packageJson.exports === 'string') {
                entries.push(this._normalizePath(packageJson.exports));
            } else if (typeof packageJson.exports === 'object') {
                for (const v of Object.values(packageJson.exports)) {
                    if (typeof v === 'string') entries.push(this._normalizePath(v));
                    else if (v && v.import) entries.push(this._normalizePath(v.import));
                    else if (v && v.require) entries.push(this._normalizePath(v.require));
                }
            }
        }

        // Fallback: if no entry points found, try common defaults
        if (entries.length === 0) {
            for (const candidate of ['index.js', 'main.js', 'lib/index.js', 'src/index.js']) {
                if (rootFiles.includes(candidate)) {
                    entries.push(candidate);
                    break;
                }
            }
        }

        // Filter to files that exist in rootFiles
        return entries.filter(e => rootFiles.includes(e));
    }

    /**
     * Extract require/import paths from file content
     */
    _extractImports(content, fromFile) {
        const imports = [];
        const requirePattern = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
        const importPattern = /import\s*(?:\([^)]+\)|)\s*['"]([^'"]+)['"]/g;

        let match;
        while ((match = requirePattern.exec(content)) !== null) {
            const resolved = this._resolvePath(path.dirname(fromFile), match[1]);
            if (resolved) imports.push(resolved);
        }
        while ((match = importPattern.exec(content)) !== null) {
            const resolved = this._resolvePath(path.dirname(fromFile), match[1]);
            if (resolved) imports.push(resolved);
        }

        return imports;
    }

    /**
     * Resolve a relative path (only handles ./ and ../ paths)
     */
    _resolvePath(fromDir, importPath) {
        if (!importPath.startsWith('.')) return null;

        let resolved = path.join(fromDir, importPath);
        // Try .js extension
        if (!resolved.endsWith('.js')) {
            resolved += '.js';
        }
        // Normalize
        resolved = resolved.replace(/\\/g, '/');
        return resolved;
    }

    /**
     * Normalize a path from package.json
     */
    _normalizePath(p) {
        return p.replace(/^\.\//, '').replace(/\\/g, '/');
    }

    /**
     * Check if any root files contain dynamic imports
     */
    _checkDynamicImports(rootFiles) {
        const DYNAMIC_PATTERNS = [
            /require\s*\(\s*[^'"]/,
            /import\s*\(\s*[^'"]/,
            /eval\s*\(/,
            /Function\s*\(/,
            /\$_\[/
        ];

        for (const f of rootFiles) {
            const fullPath = path.join(this.rootDir, f);
            let content;
            try { content = fs.readFileSync(fullPath, 'utf8'); } catch { continue; }

            for (const pat of DYNAMIC_PATTERNS) {
                if (pat.test(content)) return true;
            }
        }
        return false;
    }

    /**
     * Analyze reachability of a single transitive dependency.
     * Checks if any root file requires/imports the dependency by name.
     */
    _analyzeDepReachability(depName, reachableRootFiles, allRootFiles, hasDynamicImports) {
        // Check if any reachable root file imports this dependency
        for (const rootFile of reachableRootFiles) {
            const fullPath = path.join(this.rootDir, rootFile);
            let content;
            try { content = fs.readFileSync(fullPath, 'utf8'); } catch { continue; }

            if (this._fileImportsDep(content, depName)) {
                return {
                    state: REACHABILITY_STATES.REACHABLE,
                    provenance: {
                        source: 'DependencyReachability',
                        method: 'STATIC_IMPORT_CHAIN',
                        importedBy: rootFile,
                        confidence: 0.9
                    }
                };
            }
        }

        // If dynamic imports exist in root files, can't prove absence
        if (hasDynamicImports) {
            // Check all root files (not just reachable ones) for static imports
            for (const rootFile of allRootFiles) {
                if (reachableRootFiles.has(rootFile)) continue; // Already checked
                const fullPath = path.join(this.rootDir, rootFile);
                let content;
                try { content = fs.readFileSync(fullPath, 'utf8'); } catch { continue; }
                if (this._fileImportsDep(content, depName)) {
                    return {
                        state: REACHABILITY_STATES.UNKNOWN,
                        provenance: {
                            source: 'DependencyReachability',
                            reason: 'DYNAMIC_IMPORT_IN_CHAIN',
                            importedBy: rootFile,
                            confidence: 0.0
                        }
                    };
                }
            }
            // Dynamic imports exist but no static import found
            return {
                state: REACHABILITY_STATES.UNKNOWN,
                provenance: {
                    source: 'DependencyReachability',
                    reason: 'DYNAMIC_ENTRY_POINT',
                    confidence: 0.0
                }
            };
        }

        // No dynamic imports, no static import found → NOT_REACHABLE
        return {
            state: REACHABILITY_STATES.NOT_REACHABLE,
            provenance: {
                source: 'DependencyReachability',
                reason: 'No import chain connects root entry point to dependency',
                method: 'STATIC_IMPORT_CHAIN',
                confidence: 0.85
            }
        };
    }

    /**
     * Check if a file imports a dependency by name.
     * Matches require('dep-name') and import 'dep-name'.
     */
    _fileImportsDep(content, depName) {
        // Escape special characters in dep name for regex
        const escaped = depName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const patterns = [
            new RegExp(`require\\s*\\(\\s*['"]${escaped}['"]\\s*\\)`),
            new RegExp(`import\\s+(?:\\([^)]+\\)|)\\s*['"]${escaped}['"]`),
            new RegExp(`from\\s+['"]${escaped}['"]`)
        ];

        for (const pat of patterns) {
            if (pat.test(content)) return true;
        }
        return false;
    }
}

DependencyReachability.REACHABILITY_STATES = REACHABILITY_STATES;
module.exports = DependencyReachability;
