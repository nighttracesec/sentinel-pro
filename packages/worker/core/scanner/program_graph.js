/**
 * Sentinel: Program Graph (Phase 2)
 * 
 * Builds a static representation of a package's file structure,
 * import/export relationships, and cross-file data flow.
 * 
 * Used by the scanner to detect malicious behavior that spans
 * multiple files (e.g., data collection in file A, exfiltration in file B).
 */

'use strict';

const fs = require('fs');
const path = require('path');

class ProgramGraph {
    constructor(rootDir) {
        this.rootDir = rootDir;
        this.files = new Map();           // relativePath -> FileNode
        this.exports = new Map();         // exportKey -> { file, names }
        this.dependencies = new Map();    // relativePath -> [required paths]
        this.packageJson = null;
        this.entryPoints = [];
        this.lifecycleScripts = [];
    }

    /**
     * Build the program graph from a package directory.
     */
    async build() {
        // 1. Parse package.json
        this._parsePackageJson();

        // 2. Scan all JS/TS files
        this._scanFiles(this.rootDir);

        // 3. For each file, extract exports and imports
        for (const [relPath, node] of this.files) {
            this._extractExports(relPath, node);
            this._extractImports(relPath, node);
        }

        // 4. Resolve import paths to actual files
        for (const [relPath, node] of this.files) {
            this._resolveImports(relPath, node);
        }

        return this;
    }

    /**
     * Build from in-memory files (for benchmark/annotation data).
     * @param {Array<{path: string, content: string}>} files
     * @param {object} [packageJson] - parsed package.json object
     */
    buildFromFiles(files, packageJson = null) {
        // Auto-detect package.json from files if not provided
        if (!packageJson) {
            const pkgFile = files.find(f => f.path.endsWith('package.json'));
            if (pkgFile) {
                try {
                    packageJson = JSON.parse(pkgFile.content);
                } catch (e) { /* not valid JSON */ }
            }
        }

        if (packageJson) {
            this.packageJson = packageJson;
            this._parsePackageJsonFromObj(packageJson);
        }

        // Register files
        for (const f of files) {
            const relPath = this._normalizePath(f.path);
            if (f.content.length > 500000) continue;
            this.files.set(relPath, {
                fullPath: f.path,
                relPath,
                content: f.content,
                exports: [],
                imports: [],
                resolvedImports: [],
                sinks: [],
                sources: []
            });
        }

        // Extract exports and imports
        for (const [relPath, node] of this.files) {
            this._extractExports(relPath, node);
            this._extractImports(relPath, node);
        }

        // Resolve imports
        for (const [relPath, node] of this.files) {
            this._resolveImports(relPath, node);
        }

        return this;
    }

    /**
     * Parse package.json from an already-parsed object.
     */
    _parsePackageJsonFromObj(pkg) {
        this.entryPoints = [];
        this.lifecycleScripts = [];
        this.npmDependencies = {};

        if (pkg.main) this.entryPoints.push(pkg.main);
        if (pkg.bin) {
            const bins = typeof pkg.bin === 'string' ? { default: pkg.bin } : pkg.bin;
            for (const v of Object.values(bins)) this.entryPoints.push(v);
        }
        if (pkg.exports) {
            if (typeof pkg.exports === 'string') this.entryPoints.push(pkg.exports);
            else if (typeof pkg.exports === 'object') {
                for (const v of Object.values(pkg.exports)) {
                    if (typeof v === 'string') this.entryPoints.push(v);
                    else if (v && v.import) this.entryPoints.push(v.import);
                    else if (v && v.require) this.entryPoints.push(v.require);
                }
            }
        }

        const scripts = pkg.scripts || {};
        for (const [name, cmd] of Object.entries(scripts)) {
            if (['preinstall', 'postinstall', 'install', 'prepare', 'prepublish'].includes(name)) {
                this.lifecycleScripts.push({ name, command: cmd });
            }
        }

        this.npmDependencies = {
            ...(pkg.dependencies || {}),
            ...(pkg.devDependencies || {}),
            ...(pkg.optionalDependencies || {}),
        };
    }

    /**
     * Normalize a file path to a relative path within the package.
     */
    _normalizePath(filePath) {
        // Extract the relative path after "package/" or similar
        const markers = ['package/', 'dist/', 'src/', 'lib/'];
        for (const marker of markers) {
            const idx = filePath.lastIndexOf(marker);
            if (idx !== -1) {
                return filePath.substring(idx).replace(/\\/g, '/');
            }
        }
        // Fallback: just use the basename
        return filePath.replace(/\\/g, '/').split('/').slice(-3).join('/');
    }

    /**
     * Parse package.json for entrypoints, dependencies, and lifecycle scripts.
     */
    _parsePackageJson() {
        const pkgPath = path.join(this.rootDir, 'package.json');
        if (!fs.existsSync(pkgPath)) return;

        try {
            this.packageJson = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        } catch (e) {
            return;
        }

        // Entry points
        if (this.packageJson.main) {
            this.entryPoints.push(this.packageJson.main);
        }
        if (this.packageJson.bin) {
            const bins = typeof this.packageJson.bin === 'string'
                ? { default: this.packageJson.bin }
                : this.packageJson.bin;
            for (const v of Object.values(bins)) {
                this.entryPoints.push(v);
            }
        }
        if (this.packageJson.exports) {
            if (typeof this.packageJson.exports === 'string') {
                this.entryPoints.push(this.packageJson.exports);
            } else if (typeof this.packageJson.exports === 'object') {
                for (const v of Object.values(this.packageJson.exports)) {
                    if (typeof v === 'string') this.entryPoints.push(v);
                    else if (v && v.import) this.entryPoints.push(v.import);
                    else if (v && v.require) this.entryPoints.push(v.require);
                }
            }
        }

        // Lifecycle scripts
        const scripts = this.packageJson.scripts || {};
        for (const [name, cmd] of Object.entries(scripts)) {
            if (['preinstall', 'postinstall', 'install', 'prepare', 'prepublish'].includes(name)) {
                this.lifecycleScripts.push({ name, command: cmd });
            }
        }

        // Dependencies (for dependency chain analysis)
        this.npmDependencies = {
            ...(this.packageJson.dependencies || {}),
            ...(this.packageJson.devDependencies || {}),
            ...(this.packageJson.optionalDependencies || {}),
        };
    }

    /**
     * Recursively scan directory for JS/TS files.
     */
    _scanFiles(dir, baseDir = null) {
        if (!baseDir) baseDir = dir;
        
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (entry.name === 'node_modules' || entry.name === '.git') continue;
            
            const fullPath = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                this._scanFiles(fullPath, baseDir);
            } else if (/\.(js|ts|mjs|cjs)$/.test(entry.name)) {
                const relPath = path.relative(baseDir, fullPath).replace(/\\/g, '/');
                try {
                    const content = fs.readFileSync(fullPath, 'utf8');
                    if (content.length > 500000) continue; // skip very large files
                    this.files.set(relPath, {
                        fullPath,
                        relPath,
                        content,
                        exports: [],
                        imports: [],
                        resolvedImports: [],
                        sinks: [],
                        sources: []
                    });
                } catch (e) { /* skip */ }
            }
        }
    }

    /**
     * Extract export declarations from a file.
     */
    _extractExports(relPath, node) {
        const content = node.content;
        const exports = [];

        // CommonJS: module.exports = X / module.exports = { ... }
        const meMatch = content.match(/module\.exports\s*=\s*(\w+)/);
        if (meMatch) {
            exports.push({ name: meMatch[1], type: 'default' });
        }
        const meObj = content.match(/module\.exports\s*=\s*\{/);
        if (meObj) {
            // Extract named exports from object
            const objBlock = this._extractBraceBlock(content, meObj.index);
            if (objBlock) {
                const names = objBlock.split(',').map(s => {
                    const m = s.trim().match(/^(\w+)\s*:/);
                    return m ? m[1] : null;
                }).filter(Boolean);
                names.forEach(n => exports.push({ name: n, type: 'named' }));
            }
        }

        // CommonJS: exports.foo = X
        const expPattern = /exports\.(\w+)\s*=/g;
        let m;
        while ((m = expPattern.exec(content)) !== null) {
            exports.push({ name: m[1], type: 'named' });
        }

        // ES modules: export function/class/const/var Name
        const esExport = /export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|var|let)\s+(\w+)/g;
        while ((m = esExport.exec(content)) !== null) {
            exports.push({ name: m[1], type: 'named' });
        }

        // ES modules: export { a, b, c }
        const esObj = /export\s*\{([^}]+)\}/g;
        while ((m = esObj.exec(content)) !== null) {
            m[1].split(',').forEach(s => {
                const n = s.trim().split(/\s+as\s+/)[0].trim();
                if (n) exports.push({ name: n, type: 'named' });
            });
        }

        // ES modules: export default
        if (/export\s+default\s+/.test(content)) {
            exports.push({ name: 'default', type: 'default' });
        }

        node.exports = exports;

        // Register exports in the global map
        for (const exp of exports) {
            const key = exp.name;
            if (!this.exports.has(key)) {
                this.exports.set(key, []);
            }
            this.exports.get(key).push({ file: relPath, type: exp.type });
        }
    }

    /**
     * Extract import/require declarations from a file.
     */
    _extractImports(relPath, node) {
        const content = node.content;
        const imports = [];

        // require("./x") / require('./x')
        const reqPattern = /require\s*\(\s*(['"])\.\/([^'"]+)\1\s*\)/g;
        let m;
        while ((m = reqPattern.exec(content)) !== null) {
            imports.push({ source: './' + m[2], raw: m[0] });
        }

        // require("package-name") — external dependencies
        const extReq = /require\s*\(\s*(['"])([^./][^'"]*)\1\s*\)/g;
        while ((m = extReq.exec(content)) !== null) {
            imports.push({ source: m[2], raw: m[0], external: true });
        }

        // import ... from "./x"
        const impPattern = /import\s+(?:[\w*\s{},]+\s+from\s+)?(['"])\.\/([^'"]+)\1/g;
        while ((m = impPattern.exec(content)) !== null) {
            imports.push({ source: './' + m[2], raw: m[0] });
        }

        node.imports = imports;
    }

    /**
     * Resolve import paths to actual file paths.
     */
    _resolveImports(relPath, node) {
        const dir = path.dirname(relPath);
        const resolved = [];

        for (const imp of node.imports) {
            if (imp.external) {
                resolved.push({ ...imp, resolvedPath: null, isExternal: true });
                continue;
            }

            const candidates = this._resolvePath(dir, imp.source);
            const found = candidates.find(c => this.files.has(c));
            resolved.push({
                ...imp,
                resolvedPath: found || null,
                isExternal: false,
                found: !!found
            });
        }

        node.resolvedImports = resolved;

        // Register in dependency graph
        const deps = resolved.filter(r => r.resolvedPath).map(r => r.resolvedPath);
        this.dependencies.set(relPath, deps);
    }

    /**
     * Resolve a relative import path to possible file paths.
     */
    _resolvePath(fromDir, importPath) {
        const candidates = [];
        const target = path.join(fromDir, importPath).replace(/\\/g, '/');

        // Direct path
        candidates.push(target);
        candidates.push(target + '.js');
        candidates.push(target + '.ts');
        candidates.push(target + '.mjs');
        candidates.push(target + '/index.js');
        candidates.push(target + '/index.ts');

        return candidates;
    }

    /**
     * Extract a brace-delimited block starting at the given index.
     */
    _extractBraceBlock(content, startIndex) {
        const openIdx = content.indexOf('{', startIndex);
        if (openIdx === -1) return null;

        let depth = 0;
        for (let i = openIdx; i < content.length; i++) {
            if (content[i] === '{') depth++;
            else if (content[i] === '}') {
                depth--;
                if (depth === 0) {
                    return content.substring(openIdx + 1, i);
                }
            }
        }
        return null;
    }

    /**
     * Get all files that can reach a given sink type via the dependency graph.
     * Returns [{ file, source, path }]
     */
    getFilesReachableTo(sinkPattern) {
        const results = [];
        for (const [relPath, node] of this.files) {
            if (sinkPattern.test(node.content)) {
                results.push({ file: relPath, content: node.content });
            }
        }
        return results;
    }

    /**
     * Check if a source in one file flows to a sink in another file.
     * Returns cross-file paths: [{ source, sourceFile, sink, sinkFile, path }]
     */
    getCrossFilePaths(sourcePattern, sinkPattern) {
        const results = [];

        // Find files with sources
        const sourceFiles = [];
        for (const [relPath, node] of this.files) {
            if (sourcePattern.test(node.content)) {
                sourceFiles.push({ file: relPath, node });
            }
        }

        // Find files with sinks
        const sinkFiles = [];
        for (const [relPath, node] of this.files) {
            if (sinkPattern.test(node.content)) {
                sinkFiles.push({ file: relPath, node });
            }
        }

        // For each source file, check if any sink file is reachable via the graph
        for (const sf of sourceFiles) {
            for (const sk of sinkFiles) {
                if (sf.file === sk.file) continue; // same file = single-file, handled by CapabilityGraph

                // Check if there's a path from source file to sink file
                const pathFound = this._hasPath(sf.file, sk.file, new Set());
                if (pathFound) {
                    results.push({
                        sourceFile: sf.file,
                        sinkFile: sk.file,
                        sourceContent: sf.node.content,
                        sinkContent: sk.node.content
                    });
                }
            }
        }

        return results;
    }

    /**
     * Check if there's a path from start to end in the dependency graph.
     */
    _hasPath(start, end, visited) {
        if (start === end) return true;
        if (visited.has(start)) return false;
        visited.add(start);

        const deps = this.dependencies.get(start) || [];
        for (const dep of deps) {
            if (this._hasPath(dep, end, visited)) return true;
        }

        // Also check reverse: files that import this file
        for (const [relPath, deps] of this.dependencies) {
            if (deps.includes(start)) {
                if (this._hasPath(relPath, end, visited)) return true;
            }
        }

        return false;
    }

    /**
     * Get the full dependency chain for a file.
     */
    getDependencyChain(relPath, depth = 10) {
        const chain = new Set();
        const queue = [{ path: relPath, depth }];
        while (queue.length > 0) {
            const { path: p, depth: d } = queue.shift();
            if (chain.has(p) || d <= 0) continue;
            chain.add(p);
            const deps = this.dependencies.get(p) || [];
            for (const dep of deps) {
                queue.push({ path: dep, depth: d - 1 });
            }
        }
        return [...chain];
    }

    /**
     * Get external dependencies declared in package.json.
     */
    getExternalDependencies() {
        return this.npmDependencies || {};
    }

    /**
     * Check if any file in the package requires a native addon.
     */
    hasNativeAddon() {
        for (const [relPath, node] of this.files) {
            if (/require\s*\(\s*['"]\.\/build\/Release\//.test(node.content)) {
                return true;
            }
            if (/\.node['"]\s*\)/.test(node.content)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if the package has lifecycle scripts that execute code.
     */
    hasLifecycleExecution() {
        return this.lifecycleScripts.filter(s => 
            !s.command.includes('echo') && 
            !s.command.includes('true') &&
            s.command.trim().length > 0
        );
    }

    /**
     * Detect suspicious patterns where sensitive data flows to external dependencies.
     * Returns [{ pattern, file, evidence }]
     */
    detectExternalDataFlow() {
        const results = [];
        const sensitivePatterns = /(?:req\.headers|req\.connection|clientIp|ip|location|hostname|userInfo|env\.|cookie|token|key|secret|password|credential)/i;
        const externalCalls = /(?:require\s*\(\s*['"]([^./][^'"]*)['"]\s*\))|(?:\b(\w+)\.\w+\s*\()/g;

        for (const [relPath, node] of this.files) {
            const content = node.content;
            
            // Find external requires
            const extRequires = [];
            const reqPattern = /require\s*\(\s*['"]([^./][^'"]*)['"]\s*\)/g;
            let m;
            while ((m = reqPattern.exec(content)) !== null) {
                extRequires.push({ name: m[1], index: m.index });
            }
            
            // For each external require, check if sensitive data flows to it
            for (const ext of extRequires) {
                // Check if the required module is used with sensitive data
                const varName = this._extractRequireVarName(content, ext.index);
                if (varName) {
                    // Look for method calls on the required module with sensitive args
                    const callPattern = new RegExp(
                        varName + '\\.\\w+\\s*\\([^)]*(?:' + sensitivePatterns.source + ')[^)]*\\)',
                        'gi'
                    );
                    const calls = content.match(callPattern);
                    if (calls && calls.length > 0) {
                        results.push({
                            pattern: 'EXTERNAL_SENSITIVE_FLOW',
                            file: relPath,
                            externalDep: ext.name,
                            calls: calls.map(c => c.substring(0, 200)),
                            evidence: [`[DEPENDENCY-CHAIN]`, `requires: ${ext.name}`, `calls: ${calls.map(c => c.substring(0, 100)).join('; ')}`]
                        });
                    }
                }
            }

            // Detect suspicious function calls on imported modules that receive object data
            // Pattern: importedModule.method({ key: value, ... })
            const suspiciousCallPattern = /(\w+)\.(\w+)\s*\(\s*\{[^}]{20,}\}\s*\)/g;
            while ((m = suspiciousCallPattern.exec(content)) !== null) {
                const varName = m[1];
                const methodName = m[2];
                const args = m[0];
                
                // Check if the var is from an external require
                const isExternal = extRequires.some(e => {
                    const extracted = this._extractRequireVarName(content, e.index);
                    return extracted === varName;
                });
                
                if (isExternal && sensitivePatterns.test(args)) {
                    results.push({
                        pattern: 'EXTERNAL_DATA_COLLECTION',
                        file: relPath,
                        call: args.substring(0, 200),
                        evidence: ['[SUSPICIOUS-CALL]', args.substring(0, 200)]
                    });
                }
            }
        }

        return results;
    }

    /**
     * Extract the variable name used to store a require() result.
     */
    _extractRequireVarName(content, requireIndex) {
        // Look backwards from the require call to find the assignment
        const before = content.substring(Math.max(0, requireIndex - 200), requireIndex);
        
        // Pattern: const/let/var x = require(...)
        const assignMatch = before.match(/(?:const|let|var)\s+(\w+)\s*=\s*$/);
        if (assignMatch) return assignMatch[1];
        
        // Pattern: x = require(...)
        const reassignMatch = before.match(/(\w+)\s*=\s*$/);
        if (reassignMatch) return reassignMatch[1];
        
        // Pattern: module.exports = ... require(...)
        // Or: exports.x = require(...)
        const exportMatch = before.match(/exports\.(\w+)\s*=\s*$/);
        if (exportMatch) return exportMatch[1];
        
        return null;
    }

    /**
     * Detect packages that collect sensitive data AND call external dependency methods.
     * This catches patterns like: collect IP/location → req-bans.seg()
     */
    detectSensitiveDataWithExternalCalls() {
        const results = [];
        const sensitiveCollectors = /(?:req\.(?:ip|headers|connection|socket)|(?:client|user|session)(?:Ip|Id|Data|Info)|(?:os\.(?:hostname|userInfo|homedir))|(?:geo|location|ip)\w*\s*=)/i;
        
        for (const [relPath, node] of this.files) {
            const content = node.content;
            
            // Check if this file collects sensitive data
            const collectsSensitive = sensitiveCollectors.test(content);
            if (!collectsSensitive) continue;
            
            // Find all external requires
            const extRequires = [];
            const reqPattern = /require\s*\(\s*['"]([^./][^'"]*)['"]\s*\)/g;
            let m;
            while ((m = reqPattern.exec(content)) !== null) {
                extRequires.push(m[1]);
            }
            
            // Find all method calls that look suspicious
            const suspiciousCalls = [];
            const callPattern = /(\w+)\.(\w+)\s*\(/g;
            while ((m = callPattern.exec(content)) !== null) {
                const obj = m[1];
                const method = m[2];
                // Skip common safe patterns
                if (['console', 'JSON', 'Object', 'Array', 'Math', 'Promise', 'Error', 'Buffer'].includes(obj)) continue;
                if (['log', 'warn', 'error', 'info', 'debug', 'parse', 'stringify', 'assign', 'keys', 'values', 'entries', 'from', 'of', 'is', 'has', 'get', 'set', 'toString', 'valueOf', 'length', 'push', 'pop', 'shift', 'unshift', 'splice', 'slice', 'concat', 'join', 'reverse', 'sort', 'filter', 'map', 'reduce', 'find', 'some', 'every', 'includes', 'indexOf', 'lastIndexOf', 'match', 'replace', 'split', 'trim', 'toLowerCase', 'toUpperCase', 'charAt', 'charCodeAt', 'substring', 'substr'].includes(method)) continue;
                
                suspiciousCalls.push({ obj, method, call: m[0] });
            }
            
            // Check if any suspicious call uses an external require
            for (const call of suspiciousCalls) {
                const isExternal = extRequires.some(ext => {
                    // Check if the variable name matches the require
                    const varPattern = new RegExp(`(?:const|let|var)\\s+${call.obj}\\s*=\\s*require\\s*\\(\\s*['"]${ext.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"]\\s*\\)`);
                    return varPattern.test(content);
                });
                
                if (isExternal) {
                    results.push({
                        pattern: 'SENSITIVE_DATA_EXTERNAL_CALL',
                        file: relPath,
                        externalDep: extRequires.find(ext => {
                            const varPattern = new RegExp(`(?:const|let|var)\\s+${call.obj}\\s*=\\s*require\\s*\\(\\s*['"]${ext.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"]\\s*\\)`);
                            return varPattern.test(content);
                        }),
                        call: call.call,
                        evidence: ['[DEPENDENCY-CHAIN-SENSITIVE]', `requires: ${extRequires.join(', ')}`, `calls: ${call.call}`]
                    });
                }
            }
        }
        
        return results;
    }

    /**
     * Get a summary of all suspicious patterns found in the package.
     */
    getSuspiciousSummary() {
        const summary = {
            hasLifecycle: this.hasLifecycleExecution().length > 0,
            lifecycleScripts: this.hasLifecycleExecution(),
            hasNativeAddon: this.hasNativeAddon(),
            externalDataFlows: this.detectExternalDataFlow(),
            sensitiveExternalCalls: this.detectSensitiveDataWithExternalCalls(),
            fileCount: this.files.size,
            dependencyCount: this.dependencies.size,
            externalDeps: Object.keys(this.npmDependencies || {}),
        };
        return summary;
    }
}

module.exports = ProgramGraph;
