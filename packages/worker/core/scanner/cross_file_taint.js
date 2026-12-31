/**
 * Sentinel: Cross-File Taint Analysis (Phase 2)
 * 
 * Traces data flow from sources to sinks across multiple files in a package.
 * Uses ProgramGraph's import/export resolution to follow taint paths.
 * 
 * Source → Export → Import → Sink = cross-file taint path
 */

'use strict';

const path = require('path');

class CrossFileTaint {
    constructor(programGraph) {
        this.pg = programGraph;
        this.taintPaths = [];
    }

    /**
     * Build cross-file taint analysis from a ProgramGraph.
     */
    build() {
        // For each file, find sources and sinks
        const fileSources = new Map(); // file -> [source info]
        const fileSinks = new Map();   // file -> [sink info]

        for (const [relPath, node] of this.pg.files) {
            const sources = this._findSources(node.content);
            const sinks = this._findSinks(node.content);
            if (sources.length > 0) fileSources.set(relPath, sources);
            if (sinks.length > 0) fileSinks.set(relPath, sinks);
        }

        // For each file with sources, check if the taint flows to a sink in another file
        for (const [srcFile, sources] of fileSources) {
            for (const [snkFile, sinks] of fileSinks) {
                if (srcFile === snkFile) continue; // single-file, handled by CapabilityGraph

                // Check if there's a path from srcFile to snkFile
                if (this._hasPath(srcFile, snkFile)) {
                    // Check if the taint actually flows through exports/imports
                    const taintFlow = this._traceTaintFlow(srcFile, snkFile, sources, sinks);
                    if (taintFlow) {
                        this.taintPaths.push(taintFlow);
                    }
                }
            }
        }

        return this;
    }

    /**
     * Find taint sources in code.
     */
    _findSources(content) {
        const sources = [];
        const patterns = [
            { type: 'SECRET', pattern: /process\.env\.\w+/g },
            { type: 'SECRET', pattern: /process\.env\s*\[/g },
            { type: 'SYSTEM', pattern: /os\.(?:hostname|userInfo|homedir)\s*\(/g },
            { type: 'BROWSER_DATA', pattern: /document\.cookie/g },
            { type: 'BROWSER_DATA', pattern: /localStorage\.\w+/g },
            { type: 'INPUT', pattern: /req\.(?:body|params|query|headers)\./g },
            { type: 'INPUT', pattern: /arguments\[/g },
        ];

        for (const { type, pattern } of patterns) {
            let m;
            while ((m = pattern.exec(content)) !== null) {
                sources.push({ type, match: m[0], index: m.index });
            }
        }

        return sources;
    }

    /**
     * Find taint sinks in code.
     */
    _findSinks(content) {
        const sinks = [];
        const patterns = [
            { type: 'NETWORK', pattern: /(?:https?\.(?:get|post|request)|fetch\s*\(|axios\.|request\s*\(|\.upload)\s*\(/g },
            { type: 'EXECUTION', pattern: /(?:child_process|exec|execSync|spawn|spawnSync)\s*\(/g },
            { type: 'EXECUTION', pattern: /eval\s*\(/g },
            { type: 'FS_WRITE', pattern: /(?:writeFile|writeFileSync|appendFile|appendFileSync)\s*\(/g },
            { type: 'NETWORK', pattern: /(?:http|https)\.(?:request|get|post)\s*\(/g },
            { type: 'NETWORK', pattern: /(?:net|dgram)\.(?:Socket|createConnection|createServer)\s*\(/g },
            { type: 'NETWORK', pattern: /\.write\s*\(\s*(?!['"])['"a-zA-Z_]/g },
            { type: 'NETWORK', pattern: /\.send\s*\(/g },
            { type: 'EXECUTION', pattern: /Process\s*[\.(]/g },
            { type: 'NETWORK', pattern: /WebSocket\s*\(/g },
        ];

        for (const { type, pattern } of patterns) {
            let m;
            while ((m = pattern.exec(content)) !== null) {
                sinks.push({ type, match: m[0], index: m.index });
            }
        }

        return sinks;
    }

    /**
     * Check if there's a dependency path from start to end.
     */
    _hasPath(start, end, visited = new Set()) {
        if (start === end) return true;
        if (visited.has(start)) return false;
        visited.add(start);

        // Forward: files that this file depends on
        const deps = this.pg.dependencies.get(start) || [];
        for (const dep of deps) {
            if (this._hasPath(dep, end, visited)) return true;
        }

        // Reverse: files that depend on this file
        for (const [file, fileDeps] of this.pg.dependencies) {
            if (fileDeps.includes(start)) {
                if (this._hasPath(file, end, visited)) return true;
            }
        }

        return false;
    }

    /**
     * Trace the actual taint flow from source file to sink file.
     * Follows transitive imports to build the full provenance path.
     */
    _traceTaintFlow(srcFile, snkFile, sources, sinks) {
        const srcNode = this.pg.files.get(srcFile);
        const snkNode = this.pg.files.get(snkFile);
        if (!srcNode || !snkNode) return null;

        // Build the transitive import chain from snkFile back to srcFile
        const chain = this._buildImportChain(snkFile, srcFile);
        if (!chain) return null;

        // Determine the severity based on source and sink types
        const srcTypes = [...new Set(sources.map(s => s.type))];
        const snkTypes = [...new Set(sinks.map(s => s.type))];

        let severity = 5; // default
        if (srcTypes.includes('SECRET') && snkTypes.includes('NETWORK')) severity = 10;
        else if (srcTypes.includes('SECRET') && snkTypes.includes('FS_WRITE')) severity = 8;
        else if (srcTypes.includes('SECRET') && snkTypes.includes('EXECUTION')) severity = 9;
        else if (srcTypes.includes('SYSTEM') && snkTypes.includes('NETWORK')) severity = 9;
        else if (srcTypes.includes('SYSTEM') && snkTypes.includes('FS_WRITE')) severity = 7;
        else if (srcTypes.includes('BROWSER_DATA') && snkTypes.includes('NETWORK')) severity = 9;
        else if (srcTypes.includes('INPUT') && snkTypes.includes('EXECUTION')) severity = 10;
        else if (snkTypes.includes('NETWORK')) severity = 7;
        else if (snkTypes.includes('EXECUTION')) severity = 8;

        // Reduce severity slightly for long chains (less direct)
        if (chain.length > 3) severity = Math.max(severity - 1, 5);

        const chainDisplay = chain.map(f => path.basename(f)).join(' -> ');

        return {
            sourceFile: srcFile,
            sinkFile: snkFile,
            chain,
            sourceTypes: srcTypes,
            sinkTypes: snkTypes,
            severity,
            sources: sources.map(s => s.match).slice(0, 3),
            sinks: sinks.map(s => s.match).slice(0, 3),
            evidence: [
                '[CROSS-FILE-TAINT]',
                `source (${srcTypes.join(',')}): ${path.basename(srcFile)}`,
                `sink (${snkTypes.join(',')}): ${path.basename(snkFile)}`,
                `chain: ${chainDisplay}`,
                `depth: ${chain.length} files`
            ]
        };
    }

    /**
     * Build a transitive import chain from start back to target.
     * Returns the chain array [target, ..., start] if found, null otherwise.
     */
    _buildImportChain(start, target, visited = new Set()) {
        if (start === target) return [target];
        if (visited.has(start)) return null;
        visited.add(start);

        const node = this.pg.files.get(start);
        if (!node) return null;

        // Check direct imports
        for (const imp of node.resolvedImports) {
            if (imp.resolvedPath === target && imp.found) {
                return [target, start];
            }
        }

        // Follow transitive imports
        for (const imp of node.resolvedImports) {
            if (!imp.found) continue;
            const subChain = this._buildImportChain(imp.resolvedPath, target, new Set(visited));
            if (subChain) {
                return [...subChain, start];
            }
        }

        return null;
    }

    /**
     * Get all cross-file taint paths.
     */
    getTaintPaths() {
        return this.taintPaths;
    }

    /**
     * Get taint paths involving specific source/sink types.
     */
    getTaintPathsByType(sourceType, sinkType) {
        return this.taintPaths.filter(p => 
            p.sourceTypes.includes(sourceType) && p.sinkTypes.includes(sinkType)
        );
    }

    /**
     * Get the cross-file taint summary.
     */
    getSummary() {
        return {
            totalPaths: this.taintPaths.length,
            paths: this.taintPaths.map(p => ({
                source: path.basename(p.sourceFile),
                sink: path.basename(p.sinkFile),
                severity: p.severity,
                sourceTypes: p.sourceTypes,
                sinkTypes: p.sinkTypes
            }))
        };
    }
}

module.exports = CrossFileTaint;
