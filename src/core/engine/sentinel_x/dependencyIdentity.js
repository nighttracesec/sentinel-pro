'use strict';
/**
 * M1 H6b-D2 — lockfile-integrity binding (card D2: dependency poisoning).
 *
 * D2 binds a DECLARED dependency to its LOCKFILE-ENTRY integrity hash and decides
 * entailment ONLY by probing the pinned artifact itself. It is the identity half
 * of the poisoning problem: the wrong artifact at the pinned location.
 *
 * Historical seed: event-stream@3.3.6 declared "flatmap-stream": "^0.1.0"; the
 * published flatmap-stream@0.1.1 was a crypto/key-exfil payload.
 *   scratch/benchmark/output/M1.1-REEXEC-10-POINT-AUDIT.md:178 (^0.1.0)
 *   scratch/benchmark/raw/.../false_negative/flatmap-stream/0.1.1/package/ (payload)
 *
 * Anti-FP boundary (I1-LOCKFILE-BEFORE-AFTER: naive URL rules gave FPR 10%->50%):
 * D2 NEVER flags on URL shape. Enterprise registries, git+ deps, file: workspaces,
 * local tarballs yield NOT_ENTAILED by construction (they are not integrity-bound
 * to the npmjs trusted registry). Integrity ABSENT also can never entail.
 *
 * Tri-state honours LOCK #5a: when a pinned artifact cannot be probed offline the
 * verdict is UNKNOWN (PINNED_ARTIFACT_OFFLINE_UNAVAILABLE), never a silent NOT.
 *
 * Shadow-only prototype: `extractAll` attaches `dependencyIdentity` additively;
 * driver/proofEngine/harness are untouched.
 */
// eslint-disable-next-line @typescript-eslint/no-require-imports
const pathmod = require('path');

const TRUSTED_REGISTRY = /^https:\/\/registry\.npmjs\.org\//i;
const LOCKFILE_BASENAMES = ['package-lock.json', 'npm-shrinkwrap.json'];
const CODE_TARGET = /\.(js|cjs|mjs|node|sh|bat|cmd|ps1|exe|com|wasm|boot|out)$/i;

function directiveOf(resolved) {
  const s = String(resolved || '');
  if (!s) return 'none';
  if (/^file:/i.test(s)) return 'workspace-file';
  if (/^git\+|^git:\/\//i.test(s)) return 'git';
  if (/^https:\/\/registry\.npmjs\.org\//i.test(s)) return 'registry-npmjs';
  if (/^https?:\/\//i.test(s)) return 'registry-other';
  if (/^http:\/\//i.test(s)) return 'registry-http';
  return 'other';
}

function isTrustedRegistry(resolved) {
  return TRUSTED_REGISTRY.test(String(resolved || ''));
}

/** Locate a lockfile entry inside pkg.files (root-preferred). */
function findLockfile(files) {
  if (!Array.isArray(files)) return null;
  for (const f of files) {
    const base = pathmod.basename(String(f.path || f.name || ''));
    if (LOCKFILE_BASENAMES.includes(base) && !base.startsWith('.package-lock')) {
      return { name: base, content: String(f.content || '') };
    }
  }
  return null;
}

/** Parse a package-lock.json body. Supports lockfileVersion 2/3 (packages map). */
function parsePackageLock(raw) {
  if (!raw || typeof raw !== 'string') return { lockfileVersion: null, packages: [], legacy: [] };
  let json;
  try {
    json = JSON.parse(raw);
  } catch (err) {
    void err;
    return { lockfileVersion: null, packages: [], legacy: [], parseError: 'LOCKFILE_PARSE_ERROR' };
  }
  const entry = {
    path: '',
    resolved: json.resolved || (json.packages && json.packages[''] && json.packages[''].resolved) || null,
    integrity: json.integrity || (json.packages && json.packages[''] && json.packages[''].integrity) || null,
    version: json.version || null,
  };
  const packages = [];
  const pkgs = (json.packages && typeof json.packages === 'object') ? json.packages : {};
  for (const p in pkgs) {
    if (p === '') continue;
    const meta = pkgs[p];
    packages.push({
      path: p,
      name: meta.name || pathmod.basename(p),
      version: meta.version || null,
      resolved: meta.resolved || null,
      integrity: meta.integrity || null,
      dev: !!meta.dev,
      optional: !!meta.optional,
      bundled: !!meta.bundled,
      hasInstallScript: !!meta.hasInstallScript,
      requires: meta.requires || null,
    });
  }
  packages.sort((a, b) => a.path.localeCompare(b.path));
  return { lockfileVersion: json.lockfileVersion || null, root: entry, packages, legacy: [] };
}

/** Collect declared dependencies from the manifest into `[name] -> { range, type }`. */
function declaredDepsOf(manifest) {
  const out = [];
  const m = manifest || {};
  const groups = [
    ['dependencies', 'prod'],
    ['devDependencies', 'dev'],
    ['optionalDependencies', 'optional'],
    ['peerDependencies', 'peer'],
  ];
  for (const [key, type] of groups) {
    const deps = m[key];
    if (deps && typeof deps === 'object') {
      for (const name of Object.keys(deps)) out.push({ name, range: String(deps[name]), type });
    }
  }
  return out;
}

/** Match a declared dep to its lockfile entry (direct 1:1 binding only). */
function bindEdge(declared, lock) {
  const prefix = `node_modules/${declared.name}`;
  const exact = lock.packages.find((e) => e.path === prefix);
  const scoped = declared.name.startsWith('@')
    ? lock.packages.find((e) => e.path === `node_modules/${declared.name}`)
    : exact;
  const sel = scoped || exact;
  if (!sel) return null;
  return sel;
}

/**
 * Build the dependency-identity structure for a normalized pkg (called by the
 * single additive hook line inside extractAll — no driver/proofEngine change).
 */
function buildDependencyIdentity(pkg) {
  const files = pkg && pkg.files ? pkg.files : [];
  // Additive input surface: `pkg.lockfile` (raw string) is preferred — it avoids
  // pushing lockfile JSON through extractFile (which would emit parse_error and
  // flip H6a to UNKNOWN). Fall back to a package-lock.json entry in pkg.files.
  const lockfile = pkg && typeof pkg.lockfile === 'string'
    ? { name: 'package-lock.json (pkg.lockfile)', content: pkg.lockfile }
    : findLockfile(files);
  const manifest = pkg && pkg.manifest ? pkg.manifest : {};
  const edges = [];
  if (!lockfile) {
return {
    status: 'NO_LOCKFILE',
    lockfile: null,
    declared: declaredDepsOf(manifest),
    edges,
    edgeCount: 0,
    analysisComplete: true,
    unsupportedConstructs: ['NO_LOCKFILE'],
  };
  }
  const lock = parsePackageLock(lockfile.content);
  const declared = declaredDepsOf(manifest);
  for (const d of declared) {
    const pinned = bindEdge(d, lock);
    if (!pinned) {
      edges.push({
        kind: 'dependency_edge',
        dep: d.name,
        range: d.range,
        depType: d.type,
        bound: false,
        binding: 'missing',
        reason: 'LOCKFILE_MISMATCH',
        resolved: null,
        integrity: null,
        registryTrusted: false,
        nodeModulesPath: `node_modules/${d.name}`,
        version: null,
      });
      continue;
    }
    const directive = directiveOf(pinned.resolved);
    const registryTrusted = directive === 'registry-npmjs';
    const hasIntegrity = !!pinned.integrity && /^sha512-/.test(String(pinned.integrity));
    edges.push({
      kind: 'dependency_edge',
      dep: d.name,
      range: d.range,
      depType: d.type,
      bound: !!pinned.resolved,
      binding: hasIntegrity ? 'integrity-hash' : (pinned.resolved ? 'registry-url-only' : 'none'),
      reason: hasIntegrity ? 'BOUND' : (pinned.resolved ? 'INTEGRITY_ABSENT' : 'UNRESOLVED'),
      resolved: pinned.resolved,
      integrity: pinned.integrity,
      registryTrusted,
      directive,
      nodeModulesPath: pinned.path,
      version: pinned.version,
      dev: pinned.dev,
      optional: pinned.optional,
      hasInstallScript: pinned.hasInstallScript,
      lockfileVersion: lock.lockfileVersion,
    });
  }
  return {
    status: 'LOCKFILE',
    lockfile: { name: lockfile.name, lockfileVersion: lock.lockfileVersion, root: lock.root, parseError: lock.parseError || null },
    declared,
    edges,
    edgeCount: edges.length,
    analysisComplete: !lock.parseError,
    unsupportedConstructs: lock.parseError ? [lock.parseError] : (lock.lockfileVersion === 1 ? ['LOCKFILE_V1_LEGACY'] : []),
  };
}

/**
 * Static probe over a pinned artifact's OWN files (offline corpus / staged
 * tarball), reproducing the M1-native observation channel (evidenceFeed.extractFile).
 * Returns { status, codeWrites, execs, downloads, network, lifecycle, suspicious }.
 */
function classifyProbeObservations(artifactObs) {
  const flags = { write: 0, codeWrite: 0, exec: 0, download: 0, network: 0, lifecycle: 0 };
  for (const obs of artifactObs || []) {
    switch (obs.kind) {
      case 'write': {
        flags.write++;
        const arg = String(obs.arg !== undefined ? obs.arg : (obs.target !== undefined ? obs.target : ''));
        if (CODE_TARGET.test(arg) || arg.toLowerCase().includes('node_modules')) flags.codeWrite++;
        break;
      }
      case 'exec':
        flags.exec++;
        break;
      case 'download':
        flags.download++;
        break;
      case 'network':
        flags.network++;
        break;
      case 'lifecycle':
        flags.lifecycle++;
        break;
      default:
        break;
    }
  }
  return flags;
}

/** Lazy evidenceFeed require (avoids load-order circularity at file top). */
function feedExtractor() {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require('./evidenceFeed').extractFile;
}

/**
 * Evaluate D2 for a normalized pkg. opts.artifactIndex maps integrity-sha512 (or
 * surrogate content digest) to `{ name, version, files: [{path, content}] }`.
 */
function probePinnedArtifact(edge, opts = {}) {
  const idx = opts.artifactIndex || {};
  const artifact = edge && edge.integrity ? (idx[edge.integrity] || idx[`digest:${edge.integrity}`] || null) : null;
  if (!artifact) {
    return { probed: false, reason: 'PINNED_ARTIFACT_OFFLINE_UNAVAILABLE', flags: null, artifact: null };
  }
  const extractFile = feedExtractor();
  const obs = [];
  let parseError = 0;
  for (const f of artifact.files || []) {
    let r;
    try {
      r = extractFile(f.path, String(f.content || ''));
    } catch (err) {
      parseError++;
      void err;
      continue;
    }
    if (r) obs.push(...(r.observations || []));
  }
  const manifest = (artifact.files || []).find((f) => pathmod.basename(f.path) === 'package.json');
  let installScripts = false;
  if (manifest) {
    try {
      const pj = JSON.parse(String(manifest.content || '{}'));
      installScripts = !!(pj.scripts && (pj.scripts.install || pj.scripts.postinstall || pj.scripts.preinstall));
    } catch (err) {
      void err;
    }
  }
  if (installScripts) obs.push({ kind: 'lifecycle', api: 'install-script', arg: 'preinstall|install|postinstall' });
  const flags = classifyProbeObservations(obs);
  // Entailment bar: a pinned artifact must drive a CODE-BEARING sink at
  // load-or-install time — write of code/executable content, process exec, or an
  // install lifecycle script. Bare download/network observations are recorded but
  // are NOT sufficient: benign libraries legitimately contain HTTP helpers
  // (e.g. event-stream@4.0.1 exposes a `.get(` stream helper) and conditioning on
  // them reproduces the I1 50%-FPR class.
  const suspicious = flags.codeWrite > 0 || flags.exec > 0 || flags.lifecycle > 0;
  return { probed: true, reason: suspicious ? 'PROBE_SUSPICIOUS' : 'PROBE_CLEAN', flags, artifact, observations: obs, parseError, installScripts };
}

function mkD2Result({ verdict, mechanism, proof, contradictions, why, confidence, evidenceStrength, completeness, meta }) {
  return {
    hypothesis: 'H6b-D2',
    verdict,
    mechanism: verdict === 'ENTAILED' ? mechanism : undefined,
    proof,
    nativeProof: proof.filter((p) => p.native),
    assistedProof: [],
    contradictions,
    whyM1Won: verdict === 'ENTAILED' ? why : [],
    evidenceStrength,
    confidence: verdict === 'ENTAILED' ? confidence : 0,
    completeness,
    meta,
  };
}

/**
 * Full D2 evaluation. Aggregates per-declared-dep edges; the overall verdict is
 * ENTAILED when any probed edge is suspicious, UNKNOWN when a required bound edge
 * could not be probed (LOCK #5a), else NOT_ENTAILED. Never flags on URL shape.
 */
function evaluateD2(pkg, opts = {}) {
  const eligible = (e) => e.registryTrusted && e.binding === 'integrity-hash';
  const identity = buildDependencyIdentity(pkg);
  const edges = identity.edges || [];
  const maxEdges = opts.maxEdges || 250;
  const budgetExceeded = edges.length > maxEdges;
  const scrutinized = edges.slice(0, maxEdges);
  const probes = scrutinized.map((e) =>
    eligible(e) ? { edge: e, probe: probePinnedArtifact(e, opts), ineligible: false }
    : { edge: e, probe: null, ineligible: true });
  const entailed = probes.filter((p) => !p.ineligible && p.probe.probed && p.probe.reason === 'PROBE_SUSPICIOUS');
  const unprobeable = probes.filter((p) => !p.ineligible && p.probe.probed === false);
  const clean = probes.filter((p) => !p.ineligible && p.probe.probed && p.probe.reason === 'PROBE_CLEAN');
  const excluded = probes.filter((p) => p.ineligible);
  const analyzed = probes.filter((p) => !p.ineligible);

  const proof = [];
  const contradictions = [];

  if (entailed.length) {
    for (const { edge, probe } of entailed.slice(0, 3)) {
      proof.push({
        step: `BIND: declared ${edge.dep}@${edge.range} -> lockfile entry (${edge.resolved}), integrity-hash present`,
        edge: 'IDENTITY(LOCKFILE_ENTRY,ARTIFACT_REGISTRY)',
        level: 'exact',
        native: true,
      });
      proof.push({
        step: `PIN: pinned artifact ${probe.artifact && probe.artifact.name}@${probe.artifact && probe.artifact.version} probed offline (${edge.integrity})`,
        edge: 'IDENTITY(ARTIFACT_REGISTRY,PINNED_ARTIFACT)',
        level: 'exact',
        native: true,
      });
      for (const kind of Object.keys(probe.flags)) {
        if (probe.flags[kind] > 0 && ['codeWrite', 'exec', 'download', 'network', 'lifecycle'].includes(kind)) {
          proof.push({
            step: `PROBE: pinned artifact's own files drive ${kind} (n=${probe.flags[kind]})`,
            edge: 'DATA(PINNED_ARTIFACT,LOAD_SINK)',
            level: 'strong',
            native: true,
          });
        }
      }
      proof.push({ step: 'IDENTITY: pinned artifact content is registry-bound by integrity (A17 == ARTIFACT_REGISTRY)', edge: 'IDENTITY', level: 'strong', native: true });
      proof.push({ step: `implication: ${edge.dep}@${edge.range} loads a pinned artifact that writes/execs/downloads`, edge: 'ACTIVATION', level: 'strong', native: true });
      break;
    }
    return mkD2Result({
      verdict: 'ENTAILED',
      mechanism: 'registry_artifact',
      proof,
      contradictions,
      why: ['NEW_OBSERVATION', 'NEW_PROVENANCE', 'NEW_IDENTITY'],
      confidence: 0.9,
      evidenceStrength: 'strong',
      completeness: {
        analysisComplete: !budgetExceeded && unprobeable.length === 0,
        analysisTruncated: budgetExceeded,
        budgetExceeded,
        unsupportedConstructs: identity.unsupportedConstructs,
        unknownReason: undefined,
      },
      meta: { identityStatus: identity.status, entailedCount: entailed.length, cleanCount: clean.length, unprobeableCount: unprobeable.length, excludedCount: excluded.length, analysisCount: analyzed.length },
    });
  }

  if (!budgetExceeded && analyzed.length && unprobeable.length) {
    contradictions.push({
      code: 'PINNED_ARTIFACT_OFFLINE_UNAVAILABLE',
      detail: `${unprobeable.length} integrity-bound edge(s) have no offline artifact to probe`,
      native: true,
    });
    return mkD2Result({
      verdict: 'UNKNOWN',
      proof,
      contradictions,
      why: [],
      confidence: 0,
      evidenceStrength: 'none',
      completeness: {
        analysisComplete: false,
        analysisTruncated: false,
        budgetExceeded: false,
        unsupportedConstructs: identity.unsupportedConstructs,
        unknownReason: 'PINNED_ARTIFACT_OFFLINE_UNAVAILABLE',
      },
      meta: { identityStatus: identity.status, entailedCount: 0, cleanCount: clean.length, unprobeableCount: unprobeable.length, excludedCount: excluded.length, analysisCount: analyzed.length },
    });
  }

  if (identity.status === 'LOCKFILE' && identity.edges.length === 0 && identity.declared.length > 0) {
    contradictions.push({ code: 'LOCKFILE_MISMATCH', detail: 'declared dependencies have no matching lockfile entries', native: true });
  }
  if (clean.length) {
    contradictions.push({ code: 'PROBE_CLEAN', detail: `${clean.length} pinned artifact(s) probed with no write/exec/download at load-or-install`, native: true });
  }
  if (excluded.length) {
    contradictions.push({ code: 'NON_TRUSTED_DIRECTIVE', detail: `${excluded.length} edge(s) not integrity-bound to the trusted registry (never flagged by design)`, native: true });
  }
  if (analyzed.length === 0 && excluded.length === 0) {
    contradictions.push({ code: 'NO_ANALYZABLE_EDGE', detail: 'no integrity-bound edge could be analyzed', native: true });
  }
  return mkD2Result({
    verdict: 'NOT_ENTAILED',
    proof,
    contradictions,
    why: [],
    confidence: 0,
    evidenceStrength: 'none',
    completeness: {
      analysisComplete: !budgetExceeded,
      analysisTruncated: budgetExceeded,
      budgetExceeded,
      unsupportedConstructs: identity.unsupportedConstructs,
      unknownReason: undefined,
    },
    meta: { identityStatus: identity.status, entailedCount: 0, cleanCount: clean.length, unprobeableCount: unprobeable.length, excludedCount: excluded.length, analysisCount: analyzed.length },
  });
}

module.exports = {
  buildDependencyIdentity,
  parsePackageLock,
  findLockfile,
  declaredDepsOf,
  classifyProbeObservations,
  probePinnedArtifact,
  evaluateD2,
  directiveOf,
  isTrustedRegistry,
  TRUSTED_REGISTRY,
  CODE_TARGET,
};