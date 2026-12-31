/**
 * Sentinel: Dependency Closure Engine (Phase 3)
 * 
 * Resolves dependency graphs, determines reachability, and analyzes
 * external dependencies for malicious patterns.
 * 
 * CONSTRAINTS (from user mandate):
 * - MAX_DEPTH ≤ 3
 * - MAX_PACKAGES ≤ 100
 * - MAX_BYTES ≤ 100 MB (total unpacked)
 * - MAX_SINGLE_PACKAGE ≤ 10 MB
 * - CACHE_BY_INTEGRITY
 * - CYCLE_DETECTION
 * - TIMEOUTS
 * - Unresolvable → UNKNOWN (never silent PASS)
 * 
 * Architecture:
 * package → manifest → dependency graph → bounded closure → reachability
 * → scan reachable dependency → provenance → risk
 */

'use strict';

const path = require('path');
const NpmRegistryClient = require('./npm_registry');

// Hard limits
const MAX_DEPTH = 3;
const MAX_PACKAGES = 100;
const MAX_TOTAL_BYTES = 100 * 1024 * 1024; // 100 MB
const MAX_SINGLE_PACKAGE_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_FILES_PER_PACKAGE = 50;
const TIMEOUT_MS = 5000;

// Known legitimate packages (allowlist for reachability analysis)
const KNOWN_LEGITIMATE = new Set([
    'lodash', 'express', 'react', 'react-dom', 'axios', 'moment', 'chalk',
    'commander', 'webpack', 'babel-core', 'typescript', 'eslint', 'prettier',
    'jest', 'mocha', 'chai', 'async', 'request', 'debug', 'mkdirp',
    'rimraf', 'glob', 'minimist', 'semver', 'uuid', 'bluebird', 'q',
    'when', 'underscore', 'backbone', 'jquery', 'd3', 'moment', 'lodash',
    'ramda', 'rxjs', 'lodash', 'underscore', 'immutable', 'mobservable',
    'mobx', 'redux', 'vuex', 'ngrx', 'akita', 'ngxs',
    // Common scoped packages
    '@angular/core', '@angular/common', '@angular/compiler',
    '@angular/platform-browser', '@angular/platform-browser-dynamic',
    '@angular/forms', '@angular/router', '@angular/animations',
    '@angular/cdk', '@angular/material', '@angular/cdk/testing',
    '@babel/core', '@babel/preset-env', '@babel/preset-react',
    '@babel/preset-typescript', '@babel/plugin-transform-runtime',
    '@babel/plugin-proposal-decorators', '@babel/plugin-proposal-class-properties',
    '@babel/plugin-proposal-optional-chaining', '@babel/plugin-proposal-nullish-coalescing-operator',
    '@babel/plugin-proposal-object-rest-spread', '@babel/plugin-proposal-numeric-separator',
    '@babel/plugin-proposal-dynamic-import', '@babel/plugin-proposal-export-default-from',
    '@babel/plugin-proposal-export-namespace-from', '@babel/plugin-proposal-throw-expressions',
    '@babel/plugin-proposal-logical-assignment-operators', '@babel/plugin-proposal-pipeline-operator',
    '@babel/plugin-proposal-do-expressions', '@babel/plugin-proposal-function-bind',
    '@babel/plugin-proposal-function-sent', '@babel/plugin-proposal-async-generators',
    '@babel/plugin-proposal-async-generator-functions', '@babel/plugin-proposal-async-iteration',
    '@babel/plugin-proposal-async-iteration-of', '@babel/plugin-proposal-async-generator-iteration',
    '@babel/plugin-proposal-async-iteration-of-async-iterables',
    // npm ecosystem
    'npm', 'yarn', 'pnpm', 'npx', 'node-gyp', 'node-pre-gyp',
    'prebuild-install', 'prebuild', 'node-pre-gyp-github',
    // Common utilities
    'uuid', 'bluebird', 'when', 'q', 'rsvp', 'deferred',
    'pify', 'p-limit', 'p-queue', 'p-retry', 'p-wait-for',
    'delay', 'timeout', 'sleep', 'ms', 'pretty-ms', 'time-ms',
    'parse-ms', 'convert-ms', 'format-ms', 'humanize-ms',
]);

class DependencyClosure {
    constructor(rootDir, options = {}) {
        this.rootDir = rootDir;
        this.maxDepth = options.maxDepth || MAX_DEPTH;
        this.maxPackages = options.maxPackages || MAX_PACKAGES;
        this.maxTotalBytes = options.maxTotalBytes || MAX_TOTAL_BYTES;
        this.maxSinglePackage = options.maxSinglePackage || MAX_SINGLE_PACKAGE_BYTES;
        this.maxFilesPerPackage = options.maxFilesPerPackage || MAX_FILES_PER_PACKAGE;
        this.timeout = options.timeout || TIMEOUT_MS;

        // Graph state
        this.packages = new Map();     // name@version → package info
        this.edges = [];               // dependency edges
        this.reachable = new Set();    // reachable package names
        this.activated = new Set();    // lifecycle-activated packages
        this.unresolvable = [];        // packages that couldn't be resolved
        this.cache = new Map();        // integrity → package info
        this.npmData = new Map();      // name@version → npm resolution result (pre-fetched)

        // Limits tracking
        this.totalBytes = 0;
        this.packageCount = 0;
        this.depthExceeded = false;
        this.packageLimitExceeded = false;
        this.byteLimitExceeded = false;
    }

    /**
     * C3.1-E: Classify dependency source type from version specifier.
     * Returns { sourceType, specifier, resolved?, integrity?, registry?, version?, resolutionStatus }
     */
    static classifyDependencySource(name, versionSpec, npmResult) {
        const spec = String(versionSpec || '');

        // registry: standard npm version ranges
        if (spec.match(/^[~^>=<\d]/) || spec === 'latest' || spec === '*' || spec === '') {
            return {
                sourceType: 'REGISTRY',
                specifier: spec,
                resolved: npmResult ? npmResult.version : null,
                integrity: npmResult ? npmResult.integrity : null,
                registry: 'https://registry.npmjs.org',
                version: npmResult ? npmResult.version : spec,
                resolutionStatus: npmResult && !npmResult.error ? 'RESOLVED'
                    : npmResult && npmResult.error ? npmResult.error
                    : 'NOT_RESOLVED'
            };
        }

        // git+https
        if (spec.startsWith('git+https://') || spec.startsWith('github:')) {
            return {
                sourceType: 'GIT_HTTPS',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // git+ssh
        if (spec.startsWith('git+ssh://') || spec.startsWith('git@')) {
            return {
                sourceType: 'GIT_SSH',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // http/https tarball URL
        if (spec.startsWith('http://') || spec.startsWith('https://')) {
            return {
                sourceType: 'HTTP_TARBALL',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // file: local path
        if (spec.startsWith('file:')) {
            return {
                sourceType: 'FILE',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // workspace:
        if (spec.startsWith('workspace:')) {
            return {
                sourceType: 'WORKSPACE',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // link:
        if (spec.startsWith('link:') || spec.startsWith('portal:')) {
            return {
                sourceType: 'LINK',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        // bundled
        if (spec === 'bundled') {
            return {
                sourceType: 'BUNDLED',
                specifier: spec,
                resolved: null,
                integrity: null,
                registry: null,
                version: spec,
                resolutionStatus: 'NOT_RESOLVED'
            };
        }

        return {
            sourceType: 'UNKNOWN',
            specifier: spec,
            resolved: null,
            integrity: null,
            registry: null,
            version: spec,
            resolutionStatus: 'UNKNOWN_SPECIFIER'
        };
    }

    /**
     * C3.1-E: Get source classification for all dependencies in the closure.
     * Returns array of { name, sourceType, specifier, resolutionStatus, integrity, ... }
     */
    getDependencyClassifications() {
        const classifications = [];
        for (const [key, pkg] of this.packages) {
            if (pkg.type === 'root') continue;

            const classification = DependencyClosure.classifyDependencySource(
                pkg.name,
                pkg.specifier || pkg.version,
                this.npmData.get(key) || { name: pkg.name, version: pkg.version, error: pkg.analysisStatus === 'UNRESOLVABLE' ? 'NOT_RESOLVED' : null }
            );

            classifications.push({
                name: pkg.name,
                version: pkg.version,
                depth: pkg.depth,
                sourceType: classification.sourceType,
                specifier: classification.specifier,
                resolutionStatus: classification.resolutionStatus,
                integrity: classification.integrity,
                registry: classification.registry,
                analysisStatus: pkg.analysisStatus
            });
        }
        return classifications;
    }

    /**
     * Pre-fetch dependencies from npm registry (async).
     * Call this before build() to enable real dependency resolution.
     * @param {Array<{name, version}>} deps - dependencies to resolve
     * @returns {Promise<Map>} npmData map
     */
    async resolveFromNpm(deps) {
        const client = new NpmRegistryClient({
            timeout: this.timeout,
            maxBytes: this.maxSinglePackage,
            maxFiles: this.maxFilesPerPackage
        });

        const results = await Promise.allSettled(
            deps.map(async (dep) => {
                const result = await client.resolve(dep.name, dep.version);
                if (result && !result.error) {
                    const key = `${dep.name}@${dep.version}`;
                    this.npmData.set(key, result);
                    // Also cache by resolved version
                    const resolvedKey = `${result.name}@${result.version}`;
                    this.npmData.set(resolvedKey, result);
                }
                return result;
            })
        );

        return this.npmData;
    }

    /**
     * Build dependency closure from package.json content.
     */
    build(packageJsonContent, files = []) {
        const startTime = Date.now();

        try {
            const pkg = JSON.parse(packageJsonContent);
            this.rootPackage = pkg.name || 'unknown';
            this._addPackage(this.rootPackage, pkg.version || '0.0.0', {
                type: 'root',
                packageJson: pkg,
                files,
                depth: 0
            });

            // Resolve dependencies recursively
            this._resolveDependencies(pkg, 0, [pkg.name || 'unknown']);

            // Analyze reachability from entry points
            this._analyzeReachability(pkg, files);

            // Analyze lifecycle activation
            this._analyzeLifecycleActivation(pkg, files);

        } catch (e) {
            this.unresolvable.push({
                name: 'root',
                version: 'unknown',
                error: e.message,
                reason: 'PARSE_ERROR'
            });
        }

        // Check timeout
        if (Date.now() - startTime > this.timeout) {
            this.unresolvable.push({
                name: '_timeout',
                version: 'unknown',
                error: 'Timeout exceeded',
                reason: 'TIMEOUT'
            });
        }

        return this;
    }

    /**
     * Add a package to the graph.
     */
    _addPackage(name, version, info) {
        const key = `${name}@${version}`;
        if (this.packages.has(key)) return this.packages.get(key);

        // Check limits
        if (this.packageCount >= this.maxPackages) {
            this.packageLimitExceeded = true;
            return null;
        }

        const pkg = {
            name,
            version,
            key,
            depth: info.depth,
            type: info.type, // 'root', 'dependency', 'devDependency', 'optionalDependency', 'peerDependency'
            packageJson: info.packageJson,
            files: info.files || [],
            reachable: false,
            activated: false,
            suspicious: false,
            suspiciousReasons: [],
            analysisStatus: 'PENDING' // PENDING, ANALYZED, UNRESOLVABLE, UNKNOWN
        };

        this.packages.set(key, pkg);
        this.packageCount++;

        return pkg;
    }

    /**
     * Resolve dependencies recursively (bounded by depth and limits).
     */
    _resolveDependencies(pkg, depth, path) {
        if (depth >= this.maxDepth) {
            this.depthExceeded = true;
            return;
        }

        const depTypes = [
            { field: 'dependencies', type: 'dependency' },
            { field: 'devDependencies', type: 'devDependency' },
            { field: 'optionalDependencies', type: 'optionalDependency' },
            { field: 'peerDependencies', type: 'peerDependency' }
        ];

        for (const { field, type } of depTypes) {
            const deps = pkg[field] || {};
            for (const [depName, depVersion] of Object.entries(deps)) {
                // Skip known legitimate packages for deep recursion
                if (depth > 0 && KNOWN_LEGITIMATE.has(depName)) continue;

                const depKey = `${depName}@${depVersion}`;
                this.edges.push({
                    from: path[path.length - 1],
                    to: depKey,
                    type,
                    depth: depth + 1
                });

                // Check if we can resolve this dependency
                const resolved = this._resolvePackage(depName, depVersion, depth + 1);

                if (resolved) {
                    // Recurse into the dependency
                    this._resolveDependencies(
                        resolved.packageJson || {},
                        depth + 1,
                        [...path, depName]
                    );
                } else {
                    this.unresolvable.push({
                        name: depName,
                        version: depVersion,
                        error: 'Package not in annotation data',
                        reason: 'NOT_IN_ANNOTATION',
                        depth: depth + 1,
                        parentPath: path
                    });
                }
            }
        }
    }

    /**
     * Resolve a single package (from npm data, annotation data, or cache).
     * Returns null if the package can't be resolved.
     */
    _resolvePackage(name, version, depth) {
        const key = `${name}@${version}`;

        // Check cache
        if (this.cache.has(key)) {
            return this.cache.get(key);
        }

        // Check pre-fetched npm data
        const npmResult = this.npmData.get(key);
        if (npmResult && npmResult.files && npmResult.files.length > 0) {
            const pkg = this._addPackage(name, npmResult.version || version, {
                type: 'dependency',
                packageJson: npmResult.packageJson,
                files: npmResult.files,
                depth
            });

            if (pkg) {
                pkg.analysisStatus = 'RESOLVED_FROM_NPM';
                pkg.npmIntegrity = npmResult.integrity;
                pkg.npmTarballUrl = npmResult.tarballUrl;
                this.cache.set(key, pkg);

                // C3.1-C: Recursive closure — resolve transitive deps
                if (npmResult.packageJson && depth < this.maxDepth) {
                    const transitiveDeps = npmResult.packageJson.dependencies || {};
                    for (const [depName, depVersion] of Object.entries(transitiveDeps)) {
                        if (this.packages.size >= this.maxPackages) break;
                        this._resolvePackage(depName, depVersion, depth + 1);
                    }
                }

                return pkg;
            }
        }

        // Fallback: no annotation data and no npm data
        const pkg = this._addPackage(name, version, {
            type: 'dependency',
            packageJson: null,
            files: [],
            depth
        });

        if (pkg) {
            pkg.analysisStatus = 'UNRESOLVABLE';
            this.cache.set(key, pkg);
            
            this.unresolvable.push({
                name,
                version,
                error: 'No annotation data and not available on npm',
                reason: 'NOT_IN_ANNOTATION',
                depth
            });
            
            return pkg;
        }

        return null;
    }

    /**
     * Analyze reachability from entry points.
     */
    _analyzeReachability(rootPkg, rootFiles) {
        const entryPoints = this._findEntryPoints(rootPkg, rootFiles);
        const visited = new Set();
        const queue = entryPoints.map(ep => ep.file);

        // BFS from entry points through dependency graph
        while (queue.length > 0) {
            const file = queue.shift();
            if (visited.has(file)) continue;
            visited.add(file);

            // Mark the package containing this file as reachable
            const pkgName = this._getPackageForFile(file);
            if (pkgName) {
                const pkg = this.packages.get(pkgName);
                if (pkg) {
                    pkg.reachable = true;
                    this.reachable.add(pkgName);
                }
            }

            // Follow imports to other files/packages
            const imports = this._findImports(file, rootFiles);
            for (const imp of imports) {
                if (!visited.has(imp)) {
                    queue.push(imp);
                }
            }
        }
    }

    /**
     * Find entry points from package.json.
     */
    _findEntryPoints(pkg, files) {
        const entryPoints = [];

        // main field
        if (pkg.main) {
            entryPoints.push({ type: 'main', file: pkg.main });
        }

        // bin field
        if (pkg.bin) {
            const bins = typeof pkg.bin === 'string' ? { default: pkg.bin } : pkg.bin;
            for (const [name, target] of Object.entries(bins)) {
                entryPoints.push({ type: 'bin', name, file: target });
            }
        }

        // exports field
        if (pkg.exports) {
            if (typeof pkg.exports === 'string') {
                entryPoints.push({ type: 'exports', file: pkg.exports });
            } else if (typeof pkg.exports === 'object') {
                for (const [key, val] of Object.entries(pkg.exports)) {
                    let target;
                    if (typeof val === 'string') target = val;
                    else if (val && val.import) target = val.import;
                    else if (val && val.require) target = val.require;
                    if (target) {
                        entryPoints.push({ type: 'exports', key, file: target });
                    }
                }
            }
        }

        // If no explicit entry points, use first JS file
        if (entryPoints.length === 0 && files.length > 0) {
            const firstJs = files.find(f => f.path.endsWith('.js'));
            if (firstJs) {
                entryPoints.push({ type: 'default', file: firstJs.path });
            }
        }

        return entryPoints;
    }

    /**
     * Find imports in a file.
     */
    _findImports(file, files) {
        const imports = [];
        const fileData = files.find(f => f.path === file || f.path.endsWith('/' + file));
        if (!fileData) return imports;

        const content = fileData.content;

        // CommonJS require
        const requirePattern = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
        let m;
        while ((m = requirePattern.exec(content)) !== null) {
            imports.push(m[1]);
        }

        // ES import
        const importPattern = /import\s+.*?\s+from\s+['"]([^'"]+)['"]/g;
        while ((m = importPattern.exec(content)) !== null) {
            imports.push(m[1]);
        }

        return imports;
    }

    /**
     * Get the package name for a file.
     */
    _getPackageForFile(file) {
        for (const [key, pkg] of this.packages) {
            if (pkg.files.some(f => f.path === file || f.path.endsWith('/' + file))) {
                return key;
            }
        }
        return null;
    }

    /**
     * Analyze lifecycle activation.
     */
    _analyzeLifecycleActivation(pkg, files) {
        const scripts = pkg.scripts || {};
        const lifecycleScripts = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly'];

        for (const scriptName of lifecycleScripts) {
            if (scripts[scriptName]) {
                // Find which packages are activated by this script
                const activated = this._findActivatedByScript(scripts[scriptName], files);
                for (const pkgName of activated) {
                    const p = this.packages.get(pkgName);
                    if (p) {
                        p.activated = true;
                        this.activated.add(pkgName);
                    }
                }
            }
        }
    }

    /**
     * Find packages activated by a lifecycle script.
     */
    _findActivatedByScript(command, files) {
        const activated = new Set();

        // Parse the command to find which files/packages it executes
        // node <file> → the file's package is activated
        const nodeMatch = command.match(/node\s+([^\s;&|]+)/g);
        if (nodeMatch) {
            for (const m of nodeMatch) {
                const file = m.replace(/node\s+/, '').trim();
                const pkgName = this._getPackageForFile(file);
                if (pkgName) activated.add(pkgName);
            }
        }

        // ./<file> → the file's package is activated
        const fileMatch = command.match(/(?:\.\/|\.\.\/)([^\s;&|]+)/g);
        if (fileMatch) {
            for (const m of fileMatch) {
                const pkgName = this._getPackageForFile(m);
                if (pkgName) activated.add(pkgName);
            }
        }

        return activated;
    }

    /**
     * Analyze suspicious patterns in dependencies.
     */
    analyzeSuspiciousPatterns() {
        for (const [key, pkg] of this.packages) {
            if (pkg.type === 'root') continue;

            const reasons = [];

            // 1. Typosquatting detection
            if (this._isTyposquatting(pkg.name)) {
                reasons.push('TYPOSQUATTING');
            }

            // 2. Suspicious naming patterns
            if (this._hasSuspiciousName(pkg.name)) {
                reasons.push('SUSPICIOUS_NAME');
            }

            // 3. Version anomaly (very high version)
            if (this._hasVersionAnomaly(pkg.version)) {
                reasons.push('VERSION_ANOMALY');
            }

            // 4. Lifecycle activated
            if (pkg.activated) {
                reasons.push('LIFECYCLE_ACTIVATED');
            }

            // 5. Unreachable + suspicious name (combined signal — not alone)
            // Alone, UNREACHABLE is too noisy (scanner only scans entry file).
            // Combined with suspicious name, it's a meaningful signal.
            if (!pkg.reachable && pkg.type === 'dependency' && this._hasSuspiciousName(pkg.name)) {
                reasons.push('UNREACHABLE_SUSPICIOUS');
            }

            // 6. Unknown + version anomaly (combined signal)
            // Alone, UNKNOWN is too noisy (millions of npm packages).
            // Combined with version anomaly, it's a meaningful signal.
            if (!KNOWN_LEGITIMATE.has(pkg.name) && !pkg.name.startsWith('@types/') && this._hasVersionAnomaly(pkg.version)) {
                reasons.push('UNKNOWN_VERSION_ANOMALY');
            }

            if (reasons.length > 0) {
                pkg.suspicious = true;
                pkg.suspiciousReasons = reasons;
            }
        }

        return this;
    }

    /**
     * Check for typosquatting.
     */
    _isTyposquatting(name) {
        // Skip short names (< 4 chars) — too many false positives with Levenshtein
        if (name.length < 4) return false;

        // Skip known legitimate packages
        if (KNOWN_LEGITIMATE.has(name)) return false;

        // Check Levenshtein distance against known popular packages
        for (const legit of KNOWN_LEGITIMATE) {
            if (legit.length < 4) continue; // skip short legit names too
            if (this._levenshtein(name, legit) <= 1 && name !== legit) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check for suspicious naming patterns.
     */
    _hasSuspiciousName(name) {
        // Pattern: exact suspicious names (not substrings of legitimate names)
        if (/^(test|debug|dev|mock|fake|stub|evil|malware|backdoor|trojan|steal|exfil|keylog)$/i.test(name)) {
            return true;
        }

        // Pattern: very long name with random hex characters
        if (name.length > 30 && /[a-f0-9]{8,}/.test(name)) {
            return true;
        }

        // Pattern: scoped package with very unusual scope (>30 chars)
        if (name.startsWith('@')) {
            const scope = name.split('/')[0];
            if (scope.length > 30) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check for version anomalies.
     */
    _hasVersionAnomaly(version) {
        // Very high major version (dependency confusion indicator)
        const match = version.match(/^(\d+)/);
        if (match && parseInt(match[1]) > 50) {
            return true;
        }

        // Exact version with very high numbers
        if (/^\d+\.\d+\.\d+$/.test(version)) {
            const parts = version.split('.').map(Number);
            if (parts.some(p => p > 1000)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Levenshtein distance (for typosquatting detection).
     */
    _levenshtein(a, b) {
        const matrix = [];
        for (let i = 0; i <= b.length; i++) matrix[i] = [i];
        for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

        for (let i = 1; i <= b.length; i++) {
            for (let j = 1; j <= a.length; j++) {
                if (b.charAt(i - 1) === a.charAt(j - 1)) {
                    matrix[i][j] = matrix[i - 1][j - 1];
                } else {
                    matrix[i][j] = Math.min(
                        matrix[i - 1][j - 1] + 1,
                        matrix[i][j - 1] + 1,
                        matrix[i - 1][j] + 1
                    );
                }
            }
        }
        return matrix[b.length][a.length];
    }

    /**
     * Get the full dependency path to a suspicious package.
     */
    getDependencyPath(targetName) {
        // BFS to find path from root to target
        const visited = new Set();
        const queue = [['root', []]];

        while (queue.length > 0) {
            const [current, path] = queue.shift();
            if (visited.has(current)) continue;
            visited.add(current);

            if (current === targetName) {
                return path;
            }

            // Find edges from current
            for (const edge of this.edges) {
                const edgeFromName = edge.from.split('@')[0];
                const edgeToName = edge.to.split('@')[0];
                if (edgeFromName === current && !visited.has(edgeToName)) {
                    queue.push([edgeToName, [...path, { from: current, to: edgeToName, type: edge.type, depth: edge.depth }]]);
                }
            }
        }

        return null;
    }

    /**
     * Get provenance for a suspicious package.
     */
    getProvenance(pkgName) {
        // Search by name (not key, which includes version)
        let pkg = null;
        for (const [key, p] of this.packages) {
            if (p.name === pkgName) {
                pkg = p;
                break;
            }
        }
        if (!pkg) return null;

        const path = this.getDependencyPath(pkgName);

        return {
            package: pkgName,
            version: pkg.version,
            type: pkg.type,
            depth: pkg.depth,
            reachable: pkg.reachable,
            activated: pkg.activated,
            suspicious: pkg.suspicious,
            suspiciousReasons: pkg.suspiciousReasons,
            dependencyPath: path ? path.map(p => `${p.from} → ${p.to}`) : ['unknown'],
            analysisStatus: pkg.analysisStatus
        };
    }

    /**
     * Analyze all resolved dependencies using the full analysis pipeline.
     * Runs CapabilityGraph, CrossFileTaint, ProgramGraph, ActivationGraph,
     * and deobfuscation on each resolved dependency's code.
     * Returns { analyzed, findings[] }.
     *
     * C3.1-A: Analyze resolved dependencies.
     * C3.1-B: Activation-aware risk — tracks activation state per package.
     */
    async analyzeResolvedDeps() {
        const ProgramGraph = require('./program_graph');
        const ActivationGraph = require('./activation_graph');
        const CrossFileTaint = require('./cross_file_taint');
        const CapabilityGraph = require('./capability_graph');

        const findings = [];
        let analyzed = 0;

        for (const [key, pkg] of this.packages) {
            if (pkg.analysisStatus !== 'RESOLVED_FROM_NPM') continue;

            // Get files — stored on the package itself during _resolvePackage
            const depFiles = (pkg.files && pkg.files.length > 0)
                ? pkg.files
                : [];
            if (depFiles.length === 0) continue;
            analyzed++;

            // --- Build ProgramGraph for this dependency ---
            const depGraph = new ProgramGraph(this.rootDir);
            depGraph.buildFromFiles(depFiles, pkg.packageJson || {});

            // --- ActivationGraph: reachability + lifecycle ---
            const depActivation = new ActivationGraph(depGraph);
            depActivation.build();
            const activationSummary = depActivation.getSummary();

            // Track activation state (C3.1-B)
            pkg.activationLevel = activationSummary.activatedCount > 0
                ? 'install-time'
                : activationSummary.reachableCount > 0
                    ? 'reachable'
                    : 'installed';

            // --- CrossFileTaint: data flow across files ---
            const depTaint = new CrossFileTaint(depGraph);
            depTaint.build();
            const taintPaths = depTaint.getTaintPaths();

            // --- CapabilityGraph: per-file capability chains ---
            const depCapabilities = [];
            for (const f of depFiles) {
                const cap = CapabilityGraph.trace(f.content);
                if (cap.paths && cap.paths.length > 0) {
                    depCapabilities.push({ file: f.path, paths: cap.paths });
                }
            }

            // --- Lifecycle analysis ---
            const lifecycleInfo = depActivation.getLifecycleActivatedFiles();

            // --- Build provenance ---
            const depProvenance = this.getProvenance(pkg.name) || {};

            // --- Emit findings for dangerous patterns ---
            const pkgFindings = {
                package: pkg.name,
                version: pkg.version,
                rootPackage: this.rootPackage,
                dependencyPackage: pkg.name,
                dependencyVersion: pkg.version,
                dependencyPath: depProvenance.dependencyPath || [`${this.rootPackage} → ${pkg.name}@${pkg.version}`],
                integrity: pkg.npmIntegrity || null,
                activationLevel: pkg.activationLevel,
                activationContext: pkg.activationLevel,
                activationScore: activationSummary.activationDistribution || {},
                crossFileTaint: [],
                capabilityChains: [],
                lifecycleFiles: lifecycleInfo,
                analysisStatus: 'ANALYZED'
            };

            // CrossFileTaint findings
            for (const tp of taintPaths) {
                pkgFindings.crossFileTaint.push({
                    sourceFile: tp.sourceFile,
                    sinkFile: tp.sinkFile,
                    sourceTypes: tp.sourceTypes,
                    sinkTypes: tp.sinkTypes,
                    severity: tp.severity,
                    evidence: tp.evidence,
                    // Full provenance
                    rootPackage: this.rootPackage,
                    dependencyPackage: pkg.name,
                    dependencyVersion: pkg.version,
                    dependencyPath: depProvenance.dependencyPath,
                    integrity: pkg.integrity,
                    activationContext: pkg.activationLevel
                });
            }

            // CapabilityChain findings
            for (const dc of depCapabilities) {
                for (const p of dc.paths) {
                    pkgFindings.capabilityChains.push({
                        file: dc.file,
                        origin: p.origin,
                        destination: p.destination,
                        severity: p.severity,
                        intermediate: p.intermediate,
                        isHeuristic: p.isHeuristic,
                        // Full provenance
                        rootPackage: this.rootPackage,
                        dependencyPackage: pkg.name,
                        dependencyVersion: pkg.version,
                        dependencyPath: depProvenance.dependencyPath,
                        integrity: pkg.integrity,
                        activationContext: pkg.activationLevel
                    });
                }
            }

            // Determine risk from findings
            const maxSeverity = Math.max(
                0,
                ...pkgFindings.crossFileTaint.map(f => f.severity),
                ...pkgFindings.capabilityChains.map(f => f.severity)
            );

            if (maxSeverity >= 9 && pkg.activationLevel === 'install-time') {
                // install-time + dangerous code = highest risk
                pkgFindings.riskLevel = maxSeverity;
                pkgFindings.riskReason = 'INSTALL_TIME_DANGEROUS_CODE';
            } else if (maxSeverity >= 7) {
                pkgFindings.riskLevel = maxSeverity;
                pkgFindings.riskReason = 'DANGEROUS_CODE_IN_DEPENDENCY';
            } else if (pkgFindings.crossFileTaint.length > 0) {
                pkgFindings.riskLevel = 5;
                pkgFindings.riskReason = 'CROSS_FILE_TAIN_IN_DEPENDENCY';
            } else {
                pkgFindings.riskLevel = 0;
                pkgFindings.riskReason = 'CLEAN';
            }

            findings.push(pkgFindings);
            pkg.analysisStatus = 'ANALYZED';
        }

        return { analyzed, findings };
    }

    /**
     * Get the full closure summary.
     */
    getSummary() {
        const packages = [...this.packages.values()];
        const suspicious = packages.filter(p => p.suspicious);
        const reachable = packages.filter(p => p.reachable);
        const activated = packages.filter(p => p.activated);
        const unresolvable = this.unresolvable;

        return {
            totalPackages: packages.length,
            rootPackage: packages.find(p => p.type === 'root')?.name,
            suspicious: suspicious.map(p => ({
                name: p.name,
                version: p.version,
                reasons: p.suspiciousReasons,
                reachable: p.reachable,
                activated: p.activated
            })),
            reachableCount: reachable.length,
            activatedCount: activated.length,
            unresolvableCount: unresolvable.length,
            unresolvable: unresolvable.map(u => ({
                name: u.name,
                version: u.version,
                reason: u.reason,
                depth: u.depth
            })),
            limits: {
                depthExceeded: this.depthExceeded,
                packageLimitExceeded: this.packageLimitExceeded,
                byteLimitExceeded: this.byteLimitExceeded,
                maxDepth: this.maxDepth,
                maxPackages: this.maxPackages,
                maxTotalBytes: this.maxTotalBytes
            }
        };
    }
}

module.exports = DependencyClosure;
