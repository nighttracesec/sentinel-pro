'use strict';

/**
 * B4.17 + B4.18 Dependency Scanner
 * 
 * Scans transitive dependencies after npm install --ignore-scripts.
 * Reads package-lock.json, walks node_modules, and scans each dependency's files.
 * 
 * B4.18: Tracks resolution status to prevent PASS on incomplete analysis.
 *   RESOLVED — lockfile present, node_modules present, scan completed
 *   PARTIAL — lockfile present but node_modules incomplete
 *   NO_LOCKFILE — no package-lock.json found
 *   SCAN_FAILED — scan threw an error
 *
 * Architecture:
 *   rootDir
 *     ↓
 *   package-lock.json → dependency list
 *     ↓
 *   node_modules/* → scan each dependency
 *     ↓
 *   aggregate alerts → EvidenceLedger → EvidenceDecision
 */

const fs = require('fs');
const path = require('path');

const RESOLUTION_STATUS = {
    RESOLVED: 'RESOLVED',
    PARTIAL: 'PARTIAL',
    NO_LOCKFILE: 'NO_LOCKFILE',
    SCAN_FAILED: 'SCAN_FAILED'
};

class DependencyScanner {
    constructor(rootDir, options = {}) {
        this.rootDir = rootDir;
        this.maxDepth = options.maxDepth || 3;
        this.maxFilesPerPackage = options.maxFilesPerPackage || 10;
        this.maxTotalPackages = options.maxTotalPackages || 15;
        this.timeoutPerPackage = options.timeoutPerPackage || 2000;
        this.clock = options.clock || new Date();
    }

    /**
     * Read package-lock.json and return list of {name, version, path, resolved}
     * Also checks if node_modules is complete (B4.18: resolution status)
     */
    readLockfile() {
        const lockPath = path.join(this.rootDir, 'package-lock.json');
        if (!fs.existsSync(lockPath)) return null;

        let lock;
        try {
            lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        } catch (e) {
            return null;
        }

        const packages = lock.packages || {};
        const deps = [];

        for (const [pkgPath, pkgData] of Object.entries(packages)) {
            if (!pkgPath) continue; // Skip root entry

            const pkgName = pkgPath.replace(/^node_modules\//, '').split('/node_modules/').pop();
            const version = pkgData.version || 'unknown';
            const resolved = pkgData.resolved || '';

            // Resolve the actual path on disk
            const onDisk = path.join(this.rootDir, pkgPath);
            if (!fs.existsSync(onDisk)) continue;

            deps.push({
                name: pkgName,
                version: version,
                lockfilePath: pkgPath,
                resolved: resolved,
                onDiskPath: onDisk,
                depth: (pkgPath.match(/node_modules/g) || []).length
            });
        }

        return deps;
    }

    /**
     * B4.18: Check if node_modules is complete enough for analysis.
     * Returns RESOLUTION_STATUS.
     */
    checkResolutionStatus() {
        const lockPath = path.join(this.rootDir, 'package-lock.json');
        const nmDir = path.join(this.rootDir, 'node_modules');

        if (!fs.existsSync(lockPath)) return RESOLUTION_STATUS.NO_LOCKFILE;
        if (!fs.existsSync(nmDir)) return RESOLUTION_STATUS.PARTIAL;

        // Check if at least some packages are installed
        let installedCount = 0;
        try {
            const entries = fs.readdirSync(nmDir, { withFileTypes: true });
            installedCount = entries.filter(e => e.isDirectory() && !e.name.startsWith('.')).length;
        } catch { return RESOLUTION_STATUS.PARTIAL; }

        // If no packages installed, it's partial
        if (installedCount === 0) return RESOLUTION_STATUS.PARTIAL;

        // Count expected vs installed
        let lock;
        try {
            lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        } catch { return RESOLUTION_STATUS.PARTIAL; }

        const expectedCount = Object.keys(lock.packages || {}).length - 1; // Exclude root
        if (expectedCount > 0 && installedCount < expectedCount * 0.5) {
            return RESOLUTION_STATUS.PARTIAL; // Less than 50% installed
        }

        return RESOLUTION_STATUS.RESOLVED;
    }

    /**
     * Collect JS/TS files from a directory (non-recursive into node_modules)
     */
    collectFiles(dir) {
        const results = [];
        try {
            const entries = fs.readdirSync(dir, { withFileTypes: true });
            for (const e of entries) {
                const full = path.join(dir, e.name);
                if (e.isDirectory()) {
                    // B4.17: Don't recurse into nested node_modules or .git
                    if (e.name === 'node_modules' || e.name === '.git' || e.name === 'test' || e.name === 'tests') continue;
                    results.push(...this.collectFiles(full));
                } else if (/\.(js|mjs|ts)$/i.test(e.name)) {
                    try {
                        const stat = fs.statSync(full);
                        if (stat.size > 1024 * 100) continue; // Skip files > 100KB
                        const content = fs.readFileSync(full, 'utf8');
                        results.push({
                            path: path.relative(this.rootDir, full).replace(/\\/g, '/'),
                            content: content
                        });
                    } catch {}
                }
            }
        } catch {}
        return results;
    }

    /**
     * Scan a single transitive dependency
     */
    async scanDependency(dep, scanFile, finalizeVerdict) {
        const files = this.collectFiles(dep.onDiskPath);
        const fileResults = [];
        let worstVerdict = 'PASS';
        const startTime = Date.now();

        const VERDICT_RANK = { PASS: 0, REVIEW: 1, BLOCK: 2 };

        for (const f of files.slice(0, this.maxFilesPerPackage)) {
            // B4.17: Timeout per package
            if (Date.now() - startTime > this.timeoutPerPackage) break;
            
            const filename = f.path.split('/').pop();
            try {
                const scan = await scanFile(filename, f.content, null, { mode: 'local' });
                const final = finalizeVerdict(scan, [], 'balanced');
                fileResults.push({
                    file: f.path,
                    verdict: final.verdict,
                    alerts: (final.alerts || []).length
                });
                if (VERDICT_RANK[final.verdict] > VERDICT_RANK[worstVerdict]) {
                    worstVerdict = final.verdict;
                }
            } catch (err) {
                fileResults.push({ file: f.path, error: err.message });
            }
        }

        return {
            name: dep.name,
            version: dep.version,
            depth: dep.depth,
            resolved: dep.resolved,
            filesScanned: fileResults.length,
            filesTotal: files.length,
            verdict: worstVerdict,
            fileResults: fileResults
        };
    }

    /**
     * Scan all transitive dependencies
     */
    async scanAll(scanFile, finalizeVerdict) {
        const resolutionStatus = this.checkResolutionStatus();
        const deps = this.readLockfile();
        if (!deps) return { resolutionStatus: RESOLUTION_STATUS.NO_LOCKFILE, error: 'NO_LOCKFILE', deps: [], results: [] };

        // B4.17: Filter by depth and limit total packages
        // Sort by depth ascending (scan closest deps first)
        const filtered = deps
            .filter(d => d.depth <= this.maxDepth)
            .sort((a, b) => a.depth - b.depth)
            .slice(0, this.maxTotalPackages);
        
        const results = [];
        for (const dep of filtered) {
            try {
                const result = await this.scanDependency(dep, scanFile, finalizeVerdict);
                results.push(result);
            } catch (err) {
                // B4.18: Per-dep scan failure → mark as SCAN_FAILED, don't swallow
                results.push({
                    name: dep.name,
                    version: dep.version,
                    depth: dep.depth,
                    resolved: dep.resolved,
                    filesScanned: 0,
                    filesTotal: 0,
                    verdict: 'REVIEW',
                    error: err.message,
                    scanFailed: true
                });
            }
        }

        return {
            resolutionStatus: resolutionStatus,
            lockfileDeps: deps.length,
            scannedDeps: results.length,
            filteredByDepth: deps.length - filtered.length,
            results: results
        };
    }
}

DependencyScanner.RESOLUTION_STATUS = RESOLUTION_STATUS;
module.exports = DependencyScanner;
