/**
 * Sentinel: Activation Graph (Phase 2)
 * 
 * Determines which code in a package is actually reachable and executed.
 * Builds on ProgramGraph to add:
 * - Entry point resolution (main, bin, exports)
 * - Lifecycle script activation (postinstall, preinstall)
 * - Reachability analysis from entry points
 * - Activation priority scoring
 */

'use strict';

const path = require('path');

class ActivationGraph {
    constructor(programGraph) {
        this.pg = programGraph;
        this.reachable = new Set();       // files reachable from entry points
        this.activated = new Set();       // files activated by lifecycle scripts
        this.entryFiles = [];             // resolved entry point files
        this.lifecycleTargets = [];       // files executed by lifecycle scripts
        this.activationScores = new Map(); // file -> activation score (0-10)
    }

    /**
     * Build the activation graph from a ProgramGraph.
     */
    build() {
        // 1. Resolve entry points
        this._resolveEntryPoints();

        // 2. Trace reachability from entry points
        this._traceReachability();

        // 3. Identify lifecycle-activated files
        this._identifyLifecycleTargets();

        // 4. Score each file by activation priority
        this._scoreFiles();

        return this;
    }

    /**
     * Resolve entry point files from package.json.
     */
    _resolveEntryPoints() {
        const pkg = this.pg.packageJson;
        if (!pkg) return;

        // main field
        if (pkg.main) {
            const resolved = this._resolveFile(pkg.main);
            if (resolved) this.entryFiles.push({ type: 'main', file: resolved });
        }

        // bin field
        if (pkg.bin) {
            const bins = typeof pkg.bin === 'string' ? { default: pkg.bin } : pkg.bin;
            for (const [name, target] of Object.entries(bins)) {
                const resolved = this._resolveFile(target);
                if (resolved) this.entryFiles.push({ type: 'bin', name, file: resolved });
            }
        }

        // exports field
        if (pkg.exports) {
            if (typeof pkg.exports === 'string') {
                const resolved = this._resolveFile(pkg.exports);
                if (resolved) this.entryFiles.push({ type: 'exports', file: resolved });
            } else if (typeof pkg.exports === 'object') {
                for (const [key, val] of Object.entries(pkg.exports)) {
                    let target;
                    if (typeof val === 'string') target = val;
                    else if (val && val.import) target = val.import;
                    else if (val && val.require) target = val.require;
                    if (target) {
                        const resolved = this._resolveFile(target);
                        if (resolved) this.entryFiles.push({ type: 'exports', key, file: resolved });
                    }
                }
            }
        }

        // If no explicit entry points, use first JS file as default
        if (this.entryFiles.length === 0 && this.pg.files.size > 0) {
            const firstJs = [...this.pg.files.keys()].find(f => f.endsWith('.js'));
            if (firstJs) {
                this.entryFiles.push({ type: 'default', file: firstJs });
            }
        }
    }

    /**
     * Trace which files are reachable from entry points via the dependency graph.
     */
    _traceReachability() {
        const visited = new Set();
        const queue = this.entryFiles.map(e => e.file);

        while (queue.length > 0) {
            const file = queue.shift();
            if (visited.has(file)) continue;
            visited.add(file);
            this.reachable.add(file);

            // Follow dependencies
            const deps = this.pg.dependencies.get(file) || [];
            for (const dep of deps) {
                if (!visited.has(dep)) queue.push(dep);
            }
        }

        // Also follow reverse dependencies (files that import this file)
        // to catch indirect activation
        for (const [file, deps] of this.pg.dependencies) {
            if (this.reachable.has(file)) {
                for (const dep of deps) {
                    if (!this.reachable.has(dep)) {
                        this.reachable.add(dep);
                    }
                }
            }
        }
    }

    /**
     * Identify files activated by lifecycle scripts.
     */
    _identifyLifecycleTargets() {
        const lifecycle = this.pg.hasLifecycleExecution();
        if (lifecycle.length === 0) return;

        for (const script of lifecycle) {
            // Parse the command to find which files it executes
            const targets = this._parseLifecycleCommand(script.command);
            for (const target of targets) {
                const resolved = this._resolveFile(target);
                if (resolved) {
                    this.activated.add(resolved);
                    this.lifecycleTargets.push({ script: script.name, file: resolved });
                }
            }
        }
    }

    /**
     * Parse a lifecycle command to find executed files.
     */
    _parseLifecycleCommand(command) {
        const targets = [];

        // node <file>
        const nodeMatch = command.match(/node\s+([^\s;&|]+)/g);
        if (nodeMatch) {
            for (const m of nodeMatch) {
                const file = m.replace(/node\s+/, '').trim();
                if (file.startsWith('.') || file.startsWith('/')) {
                    targets.push(file);
                }
            }
        }

        // npm run <script> — would need to resolve, skip for now
        // ./<file> or <file>.js
        const fileMatch = command.match(/(?:\.\/|\.\.\/)([^\s;&|]+\.js)/g);
        if (fileMatch) {
            for (const m of fileMatch) {
                targets.push(m);
            }
        }

        return targets;
    }

    /**
     * Score each file by activation priority.
     * - Lifecycle-activated: 10
     * - Entry point: 8
     * - Reachable from entry: 5
     * - Not reachable: 2
     */
    _scoreFiles() {
        for (const [file] of this.pg.files) {
            let score = 2; // default: not reachable

            if (this.reachable.has(file)) {
                score = 5;
            }

            if (this.entryFiles.some(e => e.file === file)) {
                score = 8;
            }

            if (this.activated.has(file)) {
                score = 10;
            }

            this.activationScores.set(file, score);
        }
    }

    /**
     * Resolve a relative path to a file in the graph.
     */
    _resolveFile(relativePath) {
        // Try direct match
        if (this.pg.files.has(relativePath)) return relativePath;

        // Try with ./ prefix
        const withDot = './' + relativePath;
        if (this.pg.files.has(withDot)) return withDot;

        // Try resolving from root
        for (const [file] of this.pg.files) {
            if (file.endsWith('/' + relativePath) || file.endsWith('/' + relativePath + '.js')) {
                return file;
            }
        }

        return null;
    }

    /**
     * Get the activation score for a file.
     */
    getScore(file) {
        return this.activationScores.get(file) || 0;
    }

    /**
     * Check if a file is lifecycle-activated.
     */
    isLifecycleActivated(file) {
        return this.activated.has(file);
    }

    /**
     * Check if a file is reachable from entry points.
     */
    isReachable(file) {
        return this.reachable.has(file);
    }

    /**
     * Get files that are lifecycle-activated (highest priority).
     */
    getLifecycleActivatedFiles() {
        return [...this.activated];
    }

    /**
     * Get the activation summary.
     */
    getSummary() {
        return {
            entryPoints: this.entryFiles.map(e => ({ type: e.type, file: e.file })),
            reachableCount: this.reachable.size,
            activatedCount: this.activated.size,
            lifecycleTargets: this.lifecycleTargets,
            totalFiles: this.pg.files.size,
            activationDistribution: {
                lifecycle: [...this.activated].length,
                entryPoint: this.entryFiles.length,
                reachable: this.reachable.size - this.entryFiles.length - [...this.activated].length,
                unreachable: this.pg.files.size - this.reachable.size
            }
        };
    }
}

module.exports = ActivationGraph;
