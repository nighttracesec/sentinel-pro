/**
 * Sentinel: NPM Registry Client (C3.1 — Real Dependency Resolution)
 *
 * Fetches package metadata, resolves exact versions, downloads tarballs,
 * extracts contents, and reads files for analysis.
 *
 * CONSTRAINTS:
 * - Cache by integrity (SHA-512)
 * - Timeout per request
 * - Byte limit per package
 * - File count limit per package
 * - Never execute lifecycle scripts
 * - Never trust name alone
 */

'use strict';

const https = require('https');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execSync } = require('child_process');

const REGISTRY = 'https://registry.npmjs.org';
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024; // 10 MB
const DEFAULT_MAX_FILES = 200;

class NpmRegistryClient {
    constructor(options = {}) {
        this.timeout = options.timeout || DEFAULT_TIMEOUT_MS;
        this.maxBytes = options.maxBytes || DEFAULT_MAX_BYTES;
        this.maxFiles = options.maxFiles || DEFAULT_MAX_FILES;
        this.cacheDir = options.cacheDir || path.join(os.tmpdir(), 'sentinel-npm-cache');
        this.cache = new Map(); // integrity → package data
        this._mkdirp(this.cacheDir);
    }

    /**
     * Resolve a package: fetch metadata → resolve version → download → extract → read files.
     * Returns { name, version, integrity, files[], packageJson, error? } or null on failure.
     */
    async resolve(name, versionRange) {
        const cacheKey = `${name}@${versionRange}`;

        // Check in-memory cache
        if (this.cache.has(cacheKey)) {
            return this.cache.get(cacheKey);
        }

        try {
            // 1. Fetch package metadata
            const metadata = await this._fetchMetadata(name);
            if (!metadata) {
                return { name, version: versionRange, error: 'METADATA_FETCH_FAILED', files: [] };
            }

            // 2. Resolve exact version
            const resolvedVersion = this._resolveVersion(metadata, versionRange);
            if (!resolvedVersion) {
                return { name, version: versionRange, error: 'VERSION_NOT_FOUND', files: [] };
            }

            // 3. Get tarball URL and integrity
            const dist = metadata.versions[resolvedVersion] && metadata.versions[resolvedVersion].dist;
            if (!dist || !dist.tarball) {
                return { name, version: resolvedVersion, error: 'NO_TARBALL_URL', files: [] };
            }

            // 4. Download tarball
            const tgzBuffer = await this._downloadTarball(dist.tarball);
            if (!tgzBuffer) {
                return { name, version: resolvedVersion, error: 'DOWNLOAD_FAILED', files: [] };
            }

            // 5. Verify integrity if available
            if (dist.integrity) {
                const actualIntegrity = this._computeIntegrity(tgzBuffer);
                if (actualIntegrity !== dist.integrity) {
                    return { name, version: resolvedVersion, error: 'INTEGRITY_MISMATCH', files: [] };
                }
            }

            // 6. Extract and read files
            const files = await this._extractAndRead(tgzBuffer, name);
            if (!files) {
                return { name, version: resolvedVersion, error: 'EXTRACTION_FAILED', files: [] };
            }

            // 7. Parse package.json from extracted files
            let packageJson = null;
            const pkgJsonFile = files.find(f => f.path === 'package.json');
            if (pkgJsonFile) {
                try {
                    packageJson = JSON.parse(pkgJsonFile.content);
                } catch (e) { /* malformed */ }
            }

            const result = {
                name,
                version: resolvedVersion,
                integrity: dist.integrity || null,
                files,
                packageJson,
                tarballUrl: dist.tarball
            };

        // Cache by integrity
        if (dist.integrity) {
            this.cache.set(cacheKey, result);
            // Also cache extracted files by integrity for readFiles()
            if (files && files.length > 0) {
                this.cache.set(`files:${dist.integrity}`, files);
            }
        }

            return result;
        } catch (e) {
            return { name, version: versionRange, error: e.message, files: [] };
        }
    }

    /**
     * Get extracted files for a resolved package.
     * Returns cached files or [] if not available.
     */
    readFiles(name, versionRange) {
        const key = `${name}@${versionRange}`;
        const cached = this.cache.get(key);
        if (cached && cached.files && cached.files.length > 0) {
            return cached.files;
        }
        if (cached && cached.integrity) {
            const byIntegrity = this.cache.get(`files:${cached.integrity}`);
            if (byIntegrity) return byIntegrity;
        }
        return [];
    }

    /**
     * Get all dependencies from a resolved package's package.json.
     * Returns { name, version, depType }[] for dependencies + devDependencies.
     */
    getDependencies(name, versionRange) {
        const key = `${name}@${versionRange}`;
        const cached = this.cache.get(key);
        if (!cached || !cached.packageJson) return [];

        const deps = [];
        const pkg = cached.packageJson;
        for (const [depName, depVersion] of Object.entries(pkg.dependencies || {})) {
            deps.push({ name: depName, version: depVersion, depType: 'dependencies' });
        }
        return deps;
    }

    /**
     * Check if a package is resolved and cached.
     */
    isResolved(name, versionRange) {
        const key = `${name}@${versionRange}`;
        const cached = this.cache.get(key);
        return cached && !cached.error;
    }

    /**
     * Fetch package metadata from npm registry.
     */
    async _fetchMetadata(name) {
        const encodedName = name.startsWith('@')
            ? `@${encodeURIComponent(name.slice(1))}`
            : encodeURIComponent(name);
        const url = `${REGISTRY}/${encodedName}`;

        return new Promise((resolve) => {
            const req = https.get(url, { timeout: this.timeout }, (res) => {
                if (res.statusCode === 404) { resolve(null); return; }
                if (res.statusCode !== 200) { resolve(null); return; }

                const chunks = [];
                let totalBytes = 0;
                res.on('data', (chunk) => {
                    totalBytes += chunk.length;
                    if (totalBytes > this.maxBytes) {
                        res.destroy();
                        resolve(null);
                        return;
                    }
                    chunks.push(chunk);
                });
                res.on('end', () => {
                    try {
                        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
                    } catch (e) {
                        resolve(null);
                    }
                });
                res.on('error', () => resolve(null));
            });
            req.on('timeout', () => { req.destroy(); resolve(null); });
            req.on('error', () => resolve(null));
        });
    }

    /**
     * Resolve exact version from semver range.
     * Supports: exact, caret (^), tilde (~), >=, latest.
     */
    _resolveVersion(metadata, range) {
        if (!metadata.versions) return null;
        const versions = Object.keys(metadata.versions);
        if (versions.length === 0) return null;

        // Exact match
        if (metadata.versions[range]) return range;

        // Remove leading symbols
        const clean = range.replace(/^[\^~>=<]+/, '').trim();
        if (metadata.versions[clean]) return clean;

        // Caret range (^x.y.z): >=x.y.z <(x+1).0.0
        if (range.startsWith('^')) {
            const match = clean.match(/^(\d+)\.(\d+)\.(\d+)/);
            if (match) {
                const major = parseInt(match[1]);
                const candidates = versions.filter(v => {
                    const vm = v.match(/^(\d+)/);
                    return vm && parseInt(vm[1]) === major;
                });
                if (candidates.length > 0) return candidates[candidates.length - 1];
            }
        }

        // Tilde range (~x.y.z): >=x.y.z <(x).(y+1).0
        if (range.startsWith('~')) {
            const match = clean.match(/^(\d+)\.(\d+)\.(\d+)/);
            if (match) {
                const major = parseInt(match[1]);
                const minor = parseInt(match[2]);
                const candidates = versions.filter(v => {
                    const vm = v.match(/^(\d+)\.(\d+)/);
                    return vm && parseInt(vm[1]) === major && parseInt(vm[2]) === minor;
                });
                if (candidates.length > 0) return candidates[candidates.length - 1];
            }
        }

        // >= range
        if (range.startsWith('>=')) {
            const candidates = versions.filter(v => v >= clean);
            if (candidates.length > 0) return candidates[0];
        }

        // Partial version (x.y)
        const partial = clean.match(/^(\d+)\.(\d+)$/);
        if (partial) {
            const major = parseInt(partial[1]);
            const minor = parseInt(partial[2]);
            const candidates = versions.filter(v => {
                const vm = v.match(/^(\d+)\.(\d+)/);
                return vm && parseInt(vm[1]) === major && parseInt(vm[2]) === minor;
            });
            if (candidates.length > 0) return candidates[candidates.length - 1];
        }

        // Fallback: latest
        if (metadata['dist-tags'] && metadata['dist-tags'].latest) {
            return metadata['dist-tags'].latest;
        }

        return versions[versions.length - 1];
    }

    /**
     * Download tarball from URL.
     * Returns Buffer or null on failure.
     */
    async _downloadTarball(url) {
        return new Promise((resolve) => {
            const protocol = url.startsWith('https') ? https : http;
            const req = protocol.get(url, { timeout: this.timeout }, (res) => {
                if (res.statusCode !== 200) { resolve(null); return; }

                const chunks = [];
                let totalBytes = 0;
                res.on('data', (chunk) => {
                    totalBytes += chunk.length;
                    if (totalBytes > this.maxBytes) {
                        res.destroy();
                        resolve(null);
                        return;
                    }
                    chunks.push(chunk);
                });
                res.on('end', () => resolve(Buffer.concat(chunks)));
                res.on('error', () => resolve(null));
            });
            req.on('timeout', () => { req.destroy(); resolve(null); });
            req.on('error', () => resolve(null));
        });
    }

    /**
     * Compute SHA-512 integrity hash for a buffer.
     */
    _computeIntegrity(buffer) {
        const hash = crypto.createHash('sha512').update(buffer).digest('base64');
        return `sha512-${hash}`;
    }

    /**
     * Extract tarball and read files.
     * Uses tar command (available via Git for Windows / bsdtar).
     * Returns array of { path, content } or null on failure.
     */
    async _extractAndRead(tgzBuffer, packageName) {
        const tmpDir = path.join(this.cacheDir, `extract-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`);

        try {
            this._mkdirp(tmpDir);

            // Write tarball to temp file
            const tgzPath = path.join(tmpDir, 'package.tgz');
            fs.writeFileSync(tgzPath, tgzBuffer);

            // Extract with tar (bsdtar / GNU tar)
            try {
                execSync(`tar -xzf "${tgzPath}" -C "${tmpDir}" --strip-components=1`, {
                    timeout: this.timeout,
                    stdio: 'ignore',
                    windowsHide: true
                });
            } catch (e) {
                // Fallback: try without --strip-components
                try {
                    execSync(`tar -xzf "${tgzPath}" -C "${tmpDir}"`, {
                        timeout: this.timeout,
                        stdio: 'ignore',
                        windowsHide: true
                    });
                    // Move from package/ subdirectory if present
                    const pkgDir = path.join(tmpDir, 'package');
                    if (fs.existsSync(pkgDir)) {
                        this._moveDirContents(pkgDir, tmpDir);
                    }
                } catch (e2) {
                    return null;
                }
            }

            // Clean up tarball
            try { fs.unlinkSync(tgzPath); } catch (e) { /* ok */ }

            // Read all files (skip node_modules, .git, binaries)
            const files = [];
            this._readFilesRecursive(tmpDir, tmpDir, files, packageName);

            if (files.length === 0) return null;
            return files;
        } catch (e) {
            return null;
        } finally {
            // Cleanup temp directory
            this._rmdirRecursive(tmpDir);
        }
    }

    /**
     * Recursively read files from a directory.
     */
    _readFilesRecursive(dir, rootDir, files, packageName) {
        if (files.length >= this.maxFiles) return;

        let entries;
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch (e) { return; }

        for (const entry of entries) {
            if (files.length >= this.maxFiles) return;

            const fullPath = path.join(dir, entry.name);
            const relativePath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

            if (entry.isDirectory()) {
                if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.npm') continue;
                this._readFilesRecursive(fullPath, rootDir, files, packageName);
            } else if (entry.isFile()) {
                // Skip binary files and very large files
                const ext = path.extname(entry.name).toLowerCase();
                if (['.exe', '.dll', '.so', '.dylib', '.node', '.bin', '.png', '.jpg', '.gif', '.ico',
                     '.woff', '.woff2', '.ttf', '.eot', '.map'].includes(ext)) continue;

                try {
                    const stat = fs.statSync(fullPath);
                    if (stat.size > 500000) continue; // skip files > 500KB
                    if (stat.size === 0) continue;

                    const content = fs.readFileSync(fullPath, 'utf8');
                    files.push({
                        path: relativePath,
                        content,
                        size: stat.size,
                        package: packageName
                    });
                } catch (e) {
                    // Binary or unreadable — skip
                }
            }
        }
    }

    /**
     * Move contents from one directory to another.
     */
    _moveDirContents(src, dest) {
        const entries = fs.readdirSync(src, { withFileTypes: true });
        for (const entry of entries) {
            const srcPath = path.join(src, entry.name);
            const destPath = path.join(dest, entry.name);
            try {
                if (entry.isDirectory()) {
                    this._mkdirp(destPath);
                    this._moveDirContents(srcPath, destPath);
                } else {
                    fs.copyFileSync(srcPath, destPath);
                }
            } catch (e) { /* skip */ }
        }
    }

    _mkdirp(dir) {
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
    }

    _rmdirRecursive(dir) {
        try {
            if (fs.existsSync(dir)) {
                fs.rmSync(dir, { recursive: true, force: true });
            }
        } catch (e) { /* ok */ }
    }
}

module.exports = NpmRegistryClient;
