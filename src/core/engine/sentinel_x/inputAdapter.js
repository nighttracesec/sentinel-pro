'use strict';
/**
 * M1 INPUT ADAPTER.
 * Produces the normalized artifact that both the evidence feed and the
 * provenance graph consume. Reads package.json + JS source files. Truly
 * identical to what M0 sees at the file/string level (comparability lock).
 * DOES NOT parse semantics here — AST parsing happens in the evidence feed.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function shaStr(s) { return crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 24); }

/**
 * @param {object} opts
 * @param {string} [opts.dir] - package directory to scan
 * @param {Array<{name:string;content:string}>} [opts.files] - synthetic files
 * @param {string} [opts.id] - canonical <name>@<version>
 */
function ingest(opts = {}) {
  if (opts.__normalized) return opts;
  if (!opts.files && !opts.dir) throw new Error('input adapter: need files[] or dir');
  const MAX_ENTRY_BYTES = opts.maxEntryBytes || (512 * 1024); // 512KB strict policy cap
  let inputQuotaExceeded = false;
  const oversizedFiles = [];
  const files = [];

  if (opts.files) {
    for (const f of opts.files) {
      const filePath = f.path || f.name;
      const sizeBytes = Buffer.byteLength(f.content || '', 'utf8');
      if (sizeBytes > MAX_ENTRY_BYTES) {
        inputQuotaExceeded = true;
        oversizedFiles.push({ path: filePath, sizeBytes, limit: MAX_ENTRY_BYTES });
      } else {
        files.push({ path: filePath, content: f.content, sizeBytes, sha256: shaStr(f.content || '') });
      }
    }
  } else {
    if (!fs.existsSync(path.join(opts.dir, 'package.json'))) throw new Error(`input adapter: no package.json in ${opts.dir}`);
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) {
          if (['node_modules', '.git'].includes(e.name)) continue;
          walk(p);
        } else if (/\.(js|cjs|mjs)$/.test(e.name)) {
          let stat;
          try { stat = fs.statSync(p); } catch (_) {}
          const sizeBytes = stat ? stat.size : 0;
          const relPath = path.relative(opts.dir, p).replace(/\\/g, '/');

          if (sizeBytes > MAX_ENTRY_BYTES) {
            inputQuotaExceeded = true;
            oversizedFiles.push({ path: relPath, sizeBytes, limit: MAX_ENTRY_BYTES });
          } else {
            const content = fs.readFileSync(p, 'utf8');
            files.push({ path: relPath, content, sizeBytes, sha256: shaStr(content) });
          }
        }
      }
    };
    walk(opts.dir);
  }
  const manifestPath = opts.files ? null : path.join(opts.dir, 'package.json');
  const manifest = opts.files
    ? (opts.manifest || { name: opts.id ? opts.id.split('@')[0] : 'x', version: opts.id ? opts.id.split('@')[1] : '0.0.0' })
    : JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  return {
    id: opts.id || `${manifest.name || 'x'}@${manifest.version || '0.0.0'}`,
    manifest,
    files,
    inputQuotaExceeded,
    oversizedFiles,
    lifecycle: extractLifecycle(manifest),
    limits: { maxTimeMs: opts.maxTimeMs || 2000, maxMemoryBytes: opts.maxMemoryBytes || 256*1024*1024 },
    __normalized: true,
  };
}

function extractLifecycle(manifest) {
  const scripts = (manifest && manifest.scripts) || {};
  return {
    hasPreInstall: !!scripts.preinstall,
    hasPostInstall: !!scripts.postinstall,
    hasInstall: !!scripts.install,
    commands: Object.entries(scripts).filter(([n, v]) => /install|preinstall|postinstall|prepublish/i.test(n)).map(([n, v]) => v),
  };
}

module.exports = { ingest, extractLifecycle, shaStr };