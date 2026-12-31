'use strict';

const MAGIC_BYTES = {
    wasm: [0x00, 0x61, 0x73, 0x6d],
    elf: [0x7f, 0x45, 0x4c, 0x46],
    pe: [0x4d, 0x5a],
    macho: [0xfe, 0xed, 0xfa],
    macho64: [0xfe, 0xed, 0xfa, 0xce],
    macho_fat: [0xca, 0xfe, 0xba, 0xbe]
};

const NATIVE_EXTENSIONS = new Set([
    '.node', '.dll', '.so', '.dylib', '.wasm',
    '.exe', '.bin', '.o', '.a'
]);

const LIFECYCLE_SCRIPTS = new Set([
    'preinstall', 'install', 'postinstall', 'prepare', 'prepublish'
]);

const FILE_STATE = {
    DISCOVERED: 'DISCOVERED',
    REACHABLE:  'REACHABLE',
    EXECUTED:   'EXECUTED'
};

const NODE_TYPE = {
    ENTRYPOINT:      'ENTRYPOINT',
    RUNTIME_MODULE:  'RUNTIME_MODULE',
    LAZY_MODULE:     'LAZY_MODULE',
    LIFECYCLE:       'LIFECYCLE',
    NATIVE_ARTIFACT: 'NATIVE_ARTIFACT',
    TEST:            'TEST',
    EXAMPLE:         'EXAMPLE',
    DOC:             'DOC',
    UNKNOWN:         'UNKNOWN'
};

class PackageExecutionGraph {
    constructor() {
        this.nodes = new Map();
        this.entryPoints = [];
        this.lifecycleScripts = [];
    }

    buildFromFiles(files, packageJson = null) {
        this.nodes.clear();
        this.entryPoints = [];
        this.lifecycleScripts = [];

        if (!packageJson) {
            const pkgFile = files.find(f => f.path.endsWith('package.json'));
            if (pkgFile) {
                try { packageJson = JSON.parse(pkgFile.content); } catch (e) { /* ignore */ }
            }
        }

        for (const f of files) {
            const relPath = f.path;
            const ext = this._getExtension(relPath);
            const isNative = NATIVE_EXTENSIONS.has(ext) || this._hasNativeMagicBytes(f.content);
            const isTest = this._isTestFile(relPath);
            const isExample = this._isExampleFile(relPath);
            const isDoc = this._isDocFile(relPath);
            let type = NODE_TYPE.UNKNOWN;
            if (isNative) type = NODE_TYPE.NATIVE_ARTIFACT;
            else if (isDoc) type = NODE_TYPE.DOC;
            else if (isTest) type = NODE_TYPE.TEST;
            else if (isExample) type = NODE_TYPE.EXAMPLE;

            this.nodes.set(relPath, {
                path: relPath, type,
                state: FILE_STATE.DISCOVERED,
                tier: this._computeTier(type, false, false),
                content: f.content || '',
                size: f.content ? f.content.length : 0,
                importedBy: [], importType: null,
                confidence: 0, guards: [], lazy: false
            });
        }

        if (packageJson) {
            this._parseEntryPoints(packageJson);
            this._parseLifecycleScripts(packageJson);
        }

        for (const ep of this.entryPoints) {
            const node = this.nodes.get(ep.path);
            if (node) {
                node.state = FILE_STATE.REACHABLE;
                node.type = NODE_TYPE.ENTRYPOINT;
                node.tier = 0;
            }
        }

        for (const ep of this.entryPoints) {
            this._walkImports(ep.path, new Set());
        }

        for (const ls of this.lifecycleScripts) {
            const targetFile = this._extractScriptTarget(ls.command);
            if (targetFile) {
                const node = this.nodes.get(targetFile);
                if (node) {
                    node.state = FILE_STATE.REACHABLE;
                    node.type = NODE_TYPE.LIFECYCLE;
                    node.tier = 0;
                }
            }
        }

        for (const [, node] of this.nodes) {
            node.tier = this._computeTier(node.type, node.state === FILE_STATE.REACHABLE, false);
        }

        return this;
    }

    getNodes() { return [...this.nodes.values()]; }
    getNode(p) { return this.nodes.get(p) || null; }

    getSummary() {
        const nodes = this.getNodes();
        return {
            totalFiles: nodes.length,
            reachable: nodes.filter(n => n.state === FILE_STATE.REACHABLE).length,
            executed: nodes.filter(n => n.state === FILE_STATE.EXECUTED).length,
            discovered: nodes.filter(n => n.state === FILE_STATE.DISCOVERED).length,
            entryPoints: this.entryPoints.length,
            lifecycleScripts: this.lifecycleScripts.length,
            nativeArtifacts: nodes.filter(n => n.type === NODE_TYPE.NATIVE_ARTIFACT).length
        };
    }

    _parseEntryPoints(pkg) {
        if (pkg.main) this.entryPoints.push({ path: this._normalizePath(pkg.main), type: 'main' });
        if (pkg.bin) {
            const bins = typeof pkg.bin === 'string' ? { default: pkg.bin } : pkg.bin;
            for (const target of Object.values(bins)) {
                if (typeof target === 'string') this.entryPoints.push({ path: this._normalizePath(target), type: 'bin' });
            }
        }
        if (pkg.exports) {
            if (typeof pkg.exports === 'string') {
                this.entryPoints.push({ path: this._normalizePath(pkg.exports), type: 'exports' });
            } else if (typeof pkg.exports === 'object') {
                for (const val of Object.values(pkg.exports)) {
                    if (typeof val === 'string') this.entryPoints.push({ path: this._normalizePath(val), type: 'exports' });
                    else if (val && typeof val === 'object') {
                        if (typeof val.import === 'string') this.entryPoints.push({ path: this._normalizePath(val.import), type: 'exports' });
                        if (typeof val.require === 'string') this.entryPoints.push({ path: this._normalizePath(val.require), type: 'exports' });
                    }
                }
            }
        }
        if (pkg.browser && typeof pkg.browser === 'string') this.entryPoints.push({ path: this._normalizePath(pkg.browser), type: 'browser' });
        if (pkg.module && typeof pkg.module === 'string') this.entryPoints.push({ path: this._normalizePath(pkg.module), type: 'module' });
    }

    _parseLifecycleScripts(pkg) {
        const scripts = pkg.scripts || {};
        for (const [name, cmd] of Object.entries(scripts)) {
            if (LIFECYCLE_SCRIPTS.has(name)) this.lifecycleScripts.push({ name, command: cmd });
        }
    }

    _walkImports(fromPath, visited) {
        if (visited.has(fromPath)) return;
        visited.add(fromPath);
        const fromNode = this.nodes.get(fromPath);
        if (!fromNode) return;
        const imports = this._extractImports(fromPath, fromNode);
        for (const imp of imports) {
            const targetNode = this.nodes.get(imp.path);
            if (!targetNode) continue;
            if (targetNode.state === FILE_STATE.DISCOVERED) {
                targetNode.state = FILE_STATE.REACHABLE;
                if (targetNode.type === NODE_TYPE.UNKNOWN) targetNode.type = NODE_TYPE.RUNTIME_MODULE;
            }
            if (!targetNode.importedBy.includes(fromPath)) targetNode.importedBy.push(fromPath);
            targetNode.importType = imp.lazy ? 'dynamic' : 'require';
            targetNode.confidence = imp.lazy ? 0.5 : 0.9;
            targetNode.lazy = imp.lazy;
            this._walkImports(imp.path, visited);
        }
    }

    _extractImports(filePath, node) {
        const content = node.content || '';
        const imports = [];
        const dir = this._getDir(filePath);
        const requireRegex = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
        let match;
        while ((match = requireRegex.exec(content)) !== null) {
            const target = this._resolvePath(dir, match[1]);
            if (this.nodes.has(target)) imports.push({ path: target, lazy: false });
        }
        const dynamicImportRegex = /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
        while ((match = dynamicImportRegex.exec(content)) !== null) {
            const target = this._resolvePath(dir, match[1]);
            if (this.nodes.has(target)) imports.push({ path: target, lazy: true });
        }
        return imports;
    }

    _extractScriptTarget(cmd) {
        const nodeMatch = cmd.match(/node\s+([^\s&|;]+)/);
        if (nodeMatch) {
            const target = this._normalizePath(nodeMatch[1]);
            return this.nodes.has(target) ? target : null;
        }
        return null;
    }

    _normalizePath(p) { return p.replace(/^\.\//, '').replace(/\\/g, '/'); }

    _getDir(filePath) {
        const parts = filePath.split('/');
        parts.pop();
        return parts.join('/');
    }

    _resolvePath(dir, importPath) {
        if (!importPath.startsWith('.')) return importPath;
        const base = dir ? dir + '/' + importPath : importPath;
        const resolved = [];
        for (const part of base.split('/')) {
            if (part === '..') resolved.pop();
            else if (part !== '.' && part !== '') resolved.push(part);
        }
        let result = resolved.join('/');
        if (!result.endsWith('.js') && !result.endsWith('.json') && !result.endsWith('.node')) {
            if (this.nodes.has(result + '.js')) result = result + '.js';
            else if (this.nodes.has(result + '/index.js')) result = result + '/index.js';
        }
        return result;
    }

    _getExtension(filePath) {
        const match = filePath.match(/(\.[^.]+)$/);
        return match ? match[1].toLowerCase() : '';
    }

    _hasNativeMagicBytes(content) {
        if (!content || content.length < 4) return false;
        const buf = typeof content === 'string' ? Buffer.from(content, 'binary') : content;
        for (const sig of Object.values(MAGIC_BYTES)) {
            let match = true;
            for (let i = 0; i < sig.length && i < buf.length; i++) {
                if (buf[i] !== sig[i]) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    _isTestFile(p) {
        return /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(p) || /\.test\./i.test(p) || /\.spec\./i.test(p);
    }
    _isExampleFile(p) { return /(^|\/)(example|examples|sample|samples)\//i.test(p); }
    _isDocFile(p) { return /(^|\/)(doc|docs|documentation)\//i.test(p) || /\.md$/i.test(p) || /\.txt$/i.test(p); }

    _computeTier(type, isReachable, isExecuted) {
        if (type === NODE_TYPE.ENTRYPOINT || type === NODE_TYPE.LIFECYCLE) return 0;
        if (type === NODE_TYPE.RUNTIME_MODULE && isReachable) return 1;
        if (type === NODE_TYPE.NATIVE_ARTIFACT) return 3;
        if (type === NODE_TYPE.TEST || type === NODE_TYPE.EXAMPLE) return 3;
        if (type === NODE_TYPE.DOC) return 3;
        if (isReachable) return 1;
        return 2;
    }
}

PackageExecutionGraph.FILE_STATE = FILE_STATE;
PackageExecutionGraph.NODE_TYPE = NODE_TYPE;

module.exports = PackageExecutionGraph;
