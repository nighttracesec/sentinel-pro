/* eslint-disable */
const crypto = require('crypto');

/**
 * Sentinel: Cache Engine (Serverless Edition)
 * 
 * In Vercel/serverless environments, the filesystem is read-only.
 * This version uses an in-memory cache only (per-request scope).
 */

class CacheEngine {
    constructor() {
        this.cache = {};
    }

    load() { /* no-op in serverless */ }
    save() { /* no-op in serverless */ }

    isValid(filePath, stats) {
        const key = crypto.createHash('md5').update(filePath).digest('hex');
        const entry = this.cache[key];
        if (entry && entry.size === stats.size && entry.mtime === stats.mtime.getTime()) {
            return entry.results;
        }
        return null;
    }

    update(filePath, stats, results) {
        const key = crypto.createHash('md5').update(filePath).digest('hex');
        this.cache[key] = { size: stats.size, mtime: stats.mtime.getTime(), results };
    }
}

module.exports = new CacheEngine();
