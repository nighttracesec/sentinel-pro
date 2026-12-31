'use strict';

/**
 * B6-B EMBEDDED_BINARY — Primitive + Evidence layer.
 *
 * Detects binary artifacts embedded anywhere inside a package tarball/dir
 * (not just the primary entry file), reads them as Buffer (never UTF-8),
 * classifies them with NativeArtifact, and emits a STABLE, DEDUPLICATED
 * evidence structure for the Policy/Enforcement layers.
 *
 * Deliberately does NOT use detectors/binary.js `analyzeBinary` as the
 * signal source (measured: 2300+ "Embedded URL" alerts per 16MB binary —
 * unusable noise). NativeArtifact is the clean structured source.
 *
 * Contract layers touched here: PRIMITIVE (detection) + EVIDENCE (structure).
 * Policy/Enforcement live in finalizeVerdict; this module never sets a verdict.
 *
 * Safety: benign-native prebuild patterns (prebuilds/, build/Release/*.node,
 * bindings/, and `.node` addons shipped for native modules) are tagged as
 * BENIGN_NATIVE so Policy can de-weight them. They are still reported (not
 * dropped) so downstream can correlate.
 */

const fs = require('fs');
const path = require('path');
const { NativeArtifact } = require('./native_artifact');

// File extensions that are unambiguous native/binary assets.
const BINARY_EXT = new Set([
  '.node', '.dll', '.so', '.dylib', '.wasm', '.exe', '.bin', '.dat', '.sys'
]);

// Magic bytes for formats NativeArtifact understands.
const MAGIC = [
  { format: 'ELF', bytes: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
  { format: 'PE', bytes: Buffer.from([0x4d, 0x5a]) },
  { format: 'MACHO32', bytes: Buffer.from([0xfe, 0xed, 0xfa, 0xce]) },
  { format: 'MACHO64', bytes: Buffer.from([0xfe, 0xed, 0xfa, 0xcf]) },
  { format: 'MACHO_FAT', bytes: Buffer.from([0xca, 0xfe, 0xba, 0xbe]) },
  { format: 'WASM', bytes: Buffer.from([0x00, 0x61, 0x73, 0x6d]) },
];

// Independent high-confidence malicious signal types that guard B6 escalation (POLICY side).
// Dual-use helpers (building-block-obfuscation-helper, building-block-env-access) are excluded
// to prevent benign tool/wrapper false alarms.
const INDEPENDENT_SIGNAL_TYPES = new Set([
  'SEMANTIC_SECRET_ACCESS',
  'building-block-child-process',
  'building-block-network-import',
  'SEMANTIC_NETWORK_CAPABILITY',
  'SEMANTIC_DYNAMIC_EXECUTION',
  'generic-shell-execution',
  'suspicious-obfuscation-base64',
  'obfuscated-eval-reconstruction',
  'SEMANTIC_OBFUSCATION_CHAIN',
  'js-obfuscator-array-rotation',
  'KNOWN_C2_DOMAIN',
  'LIFECYCLE_DANGEROUS_SCRIPT',
  'suspicious-lifecycle-script',
  'dangerous-install-script',
  'network-egress',
]);

function detectFormat(buffer) {
  if (!buffer || buffer.length < 4) return null;
  for (const m of MAGIC) {
    let ok = true;
    for (let i = 0; i < m.bytes.length; i++) {
      if (buffer[i] !== m.bytes[i]) { ok = false; break; }
    }
    if (ok) return m.format;
  }
  return null;
}

function isBenignNative(pathRel) {
  const p = (pathRel || '').replace(/\\/g, '/').toLowerCase();
  if (p.includes('/prebuilds/')) return true;
  if (p.includes('/build/release/')) return true;
  if (p.includes('/build/obj/')) return true;
  if (p.includes('/bindings/')) return true;
  if (p.includes('/bin/gyp_') || p.includes('/node_modules/')) return true;
  if (p.includes('/vendor/7z/') || p.includes('/dist/libs/')) return true;
  if (p.includes('/target/lambda/') || p.includes('/target/release/')) return true;
  if (/\.node$/.test(p)) return true;
  if (/\.(dll|so|dylib)$/.test(p) && (p.includes('/binding') || p.includes('/sdk/'))) return true;
  return false;
}

/**
 * Walk a package directory (or an explicit file list) and produce structured
 * NativeArtifact evidence for every embedded binary artifact.
 *
 * @param {string} projectRoot   - package directory (with package.json)
 * @returns {Array<Object>} structured evidence, or [] if none / unavailable
 */
function analyzeEmbeddedBinaries(projectRoot) {
  if (!projectRoot || typeof projectRoot !== 'string') return [];
  if (!fs.existsSync(projectRoot)) return [];

  const artisan = new NativeArtifact();
  const scanned = [];
  const seen = new Set();
  const MAX_BINARIES = 20;

  // Collect candidate files (up to depth 4, skip node_modules/.git)
  const candidateFiles = [];
  (function walk(dir, depth) {
    if (depth > 4 || candidateFiles.length >= 200) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      const rel = path.relative(projectRoot, full).replace(/\\/g, '/');
      if (e.isDirectory()) {
        walk(full, depth + 1);
      } else if (e.isFile()) {
        candidateFiles.push({ full, rel });
      }
    }
  })(projectRoot, 0);

  for (const f of candidateFiles) {
    let ext = '';
    const idx = f.rel.lastIndexOf('.');
    if (idx !== -1) ext = f.rel.substring(idx).toLowerCase();

    let content;
    try { content = fs.readFileSync(f.full); } catch { continue; }
    // Skip text-looking blobs quickly (avoid holding huge buffers)
    if (content.length < 64) continue;
    const magicFormat = detectFormat(content);
    const isBinaryExt = BINARY_EXT.has(ext);

    if (!isBinaryExt && !magicFormat) continue;
    if (scanned.length >= MAX_BINARIES) break;

    const na = artisan.analyze(f.rel, content);
    const format = (na && na.format) || magicFormat || ext;
    const key = `${f.rel}|${format}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const isWasm = format === 'WASM' || ext === '.wasm';
    const isExec = format === 'ELF' || format === 'PE' || format.startsWith('MACHO');

    scanned.push({
      path: f.rel,
      size: content.length,
      format,
      binaryType: isWasm ? 'WASM_MODULE' : (isExec ? 'NATIVE_EXECUTABLE' : 'NATIVE_LIBRARY'),
      architecture: (na && na.architecture) || 'unknown',
      severity: (na && na.severity) || 'LOW',
      confidence: na ? na.confidence : 0,
      entropy: na ? na.entropy : null,
      netIndicators: na ? na.indicators.network.length : 0,
      execIndicators: na ? na.indicators.execution.length : 0,
      benignNative: isBenignNative(f.rel),
      disguisedExtension: isExec && (ext === '.ts' || ext === '.js' || ext === '.json' || ext === '.txt' || ext === '.png' || ext === '.jpg' || ext === '.svg' || ext === '.css' || ext === '.html'),
      source: 'NativeArtifact',
    });
  }

  return scanned;
}

/**
 * POLICY-layer helper: decide whether an embedded binary combines with an
 * independent malicious signal. Exported for tests; finalizeVerdict does the
 * enforcement. This is PURE — no verdict assigned here.
 */
function hasIndependentMaliciousSignal(alertList) {
  if (!Array.isArray(alertList)) return false;
  return alertList.some(a => {
    const t = (a && (a.type || a.alertType || a.name)) || '';
    if (INDEPENDENT_SIGNAL_TYPES.has(t)) return true;
    // CAPABILITY_CHAIN is only a valid co-signal when it carries explicit
    // danger factors or >= 7 risk (PRESENCE-only is too weak by itself).
    if (t === 'CAPABILITY_CHAIN') {
      return (a.riskLevel || 0) >= 7 || (Array.isArray(a.u5DangerFactors) && a.u5DangerFactors.length > 0);
    }
    return false;
  });
}

/**
 * POLICY gating: which embedded binaries may drive a REVIEW (A/B subset).
 * Excludes WASM modules from standalone escalation.
 * Requires genuine NATIVE_EXECUTABLE (ELF, PE, MACHO) with high confidence/severity
 * or disguised executable extension.
 */
function hasReviewableBinary(embeddedBinaries) {
  if (!Array.isArray(embeddedBinaries) || embeddedBinaries.length === 0) return false;
  return embeddedBinaries.some(b => {
    if (b.benignNative) return false;
    if (b.binaryType === 'WASM_MODULE') return false; // WASM excluded from dangerous standalone escalation
    
    // Disguised executable (PE/ELF masquerading as .ts/.js/.txt) -> ALWAYS reviewable
    if (b.disguisedExtension && (b.format === 'PE' || b.format === 'ELF')) return true;

    // High severity native executable (ELF/PE) with confirmed indicators
    if (b.binaryType === 'NATIVE_EXECUTABLE') {
      return b.severity === 'CRITICAL' || (b.severity === 'HIGH' && b.confidence >= 0.75);
    }
    return false;
  });
}

function hasDangerousInternalBinary(embeddedBinaries) {
  if (!Array.isArray(embeddedBinaries) || embeddedBinaries.length === 0) return false;
  return embeddedBinaries.some(b => {
    if (b.benignNative) return false;
    if (b.binaryType === 'WASM_MODULE') return false;
    // Disguised executable (PE/ELF masquerading as .ts/.js/.txt/.png) -> ALWAYS dangerous
    if (b.disguisedExtension && (b.format === 'PE' || b.format === 'ELF')) return true;
    // Self-contained malicious payload: CRITICAL native executable with massive
    // internal network+execution indicators (e.g. finalact with 250+ net, 450+ exec).
    // Legitimate SDK/tool binaries have 0-10 indicators. Threshold of 50 is safe.
    if (b.binaryType === 'NATIVE_EXECUTABLE' && b.severity === 'CRITICAL'
        && b.netIndicators >= 50 && b.execIndicators >= 50) return true;
    return false;
  });
}

module.exports = {
  analyzeEmbeddedBinaries,
  hasIndependentMaliciousSignal,
  hasReviewableBinary,
  hasDangerousInternalBinary,
  INDEPENDENT_SIGNAL_TYPES,
};
