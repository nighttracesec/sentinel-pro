/**
 * Sentinel: Registry Manifest Intelligence + Package Evolution Analysis
 *
 * Detection-engine module for published-package manifests. Closes the blind
 * spot where a PR only adds `keyv@^6.0.0` to package.json — the lifecycle
 * payload lives inside the installed tarball and never appears in the diff.
 *
 * The npm registry publishes the full manifest (including `scripts`) at
 * `GET https://registry.npmjs.org/<pkg>/<version>` — no tarball download
 * required. This module:
 *   1. Runs `analyzeLifecycleScripts` over the PUBLISHED manifest.
 *   2. Rejects the manifest on suspicious metadata (bin, os/cpu lockdown,
 *      direct-URL bundled deps, obfuscated fields, engines).
 *   3. Compares against the previously published version (Package Evolution
 *      Analysis): a new lifecycle hook, changed hook, new bin, new direct-URL
 *      dependency, or anomalous size growth is a strong takeover signal.
 *
 * Pure by default: analysis functions never perform I/O. The registry fetch
 * takes an injectable `fetchImpl` so tests can serve fixtures offline.
 */

import { analyzeLifecycleScripts, type LifecycleAlert } from './lifecycle_filter';

export interface RegistryManifest {
  name?: string;
  version?: string;
  scripts?: Record<string, string>;
  bin?: string | Record<string, string>;
  os?: string[];
  cpu?: string[];
  engines?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  bundledDependencies?: string[] | Record<string, string>;
  dist?: { tarball?: string; integrity?: string; unpackedSize?: number };
  [key: string]: unknown;
}

export interface RegistryPackageDoc {
  name: string;
  'dist-tags'?: Record<string, string>;
  time?: Record<string, string>;
  versions?: Record<string, RegistryManifest>;
}

export interface RegistryManifestAlert {
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'WARNING' | 'INFO';
  riskLevel: number;
  message: string;
  evidence?: string;
  script?: string;
  category?: string;
}

export interface RegistryManifestDeltaAlert extends RegistryManifestAlert {
  field: string;
  prevVersion?: string;
  nextVersion?: string;
  publishedAt?: string;
}

export interface ResolvedVersion {
  version: string | null;
  previousVersion: string | null;
  publishedAt?: string;
  previousPublishedAt?: string;
}

const EVOLUTION_HOOKS = [
  'preinstall', 'install', 'postinstall',
  'prepare', 'prepublish', 'prepublishOnly', 'preprepare',
  'postpublish', 'postcheckout', 'postmerge', 'prepush',
];

const HIGH_RISK_HOOKS = ['preinstall', 'install', 'postinstall'];

const DANGEROUS_COMMANDS = [
  'curl', 'wget', 'eval', 'sh', 'bash', 'node -e', 'fetch',
  'python', 'perl', 'ruby', 'nc', 'netcat', 'powershell', 'pwsh',
  'cmd.exe', '/bin/sh', 'chmod +x', 'rm -rf /',
];

const MAX_UNPACKED_GROWTH_MULTIPLIER = 5;
const MIN_UNPACKED_GROWTH_BYTES = 2 * 1024 * 1024;

// ─── Registry transport (injectable) ────────────────────────────────────────

export function registryUrl(name: string): string {
  // Scoped packages must be percent-encoded in the URL path (registry.npmjs.org/@scope%2Fpkg)
  return `https://registry.npmjs.org/${encodeURIComponent(name)}`;
}

export async function fetchRegistryPackage(
  name: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RegistryPackageDoc | null> {
  try {
    const res = await fetchImpl(registryUrl(name), {
      headers: { 'User-Agent': 'Sentinel-Cloud/registry-intelligence', 'Accept': 'application/vnd.npm.install-v1+json' },
    });
    if (!res.ok) return null;
    const doc = (await res.json()) as RegistryPackageDoc;
    if (!doc || typeof doc.name !== 'string') return null;
    return doc;
  } catch {
    return null;
  }
}

// ─── Version resolution (minimal npm range subset, self-contained) ──────────

interface ParsedVersion {
  major: number;
  minor: number;
  patch: number;
  pre: string[];
}

function parseVersion(v: string): ParsedVersion | null {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    pre: m[4] ? m[4].split('.') : [],
  };
}

function isPrerelease(v: string): boolean {
  const p = parseVersion(v);
  return !!p && p.pre.length > 0;
}

function compareParsed(a: ParsedVersion, b: ParsedVersion): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.pre.length === 0 && b.pre.length > 0) return 1;
  if (a.pre.length > 0 && b.pre.length === 0) return -1;
  const len = Math.max(a.pre.length, b.pre.length);
  for (let i = 0; i < len; i++) {
    const pa = a.pre[i];
    const pb = b.pre[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    if (/^\d+$/.test(pa) && /^\d+$/.test(pb)) {
      const d = parseInt(pa, 10) - parseInt(pb, 10);
      if (d !== 0) return d;
    } else if (pa !== pb) {
      return pa < pb ? -1 : 1;
    }
  }
  return 0;
}

function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return 0;
  return compareParsed(pa, pb);
}

function matchesRange(spec: string, v: string): boolean {
  if (!parseVersion(v)) return false;
  const tokens = spec.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return false;
  return tokens.every((tok) => matchesComparator(tok, v));
}

function matchesComparator(tok: string, v: string): boolean {
  const vp = parseVersion(v);
  if (!vp) return false;

  if (tok === '*' || tok === '' || /^x$/i.test(tok)) return true;

  // Partial versions with x/*: 1.x → any 1.y.z, 1.2.x → any 1.2.z
  const partial = tok.match(/^(\d+)(?:\.([0-9]+|[xX*]))(?:\.([0-9]+|[xX*]))?$/);
  if (partial) {
    const major = Number(partial[1]);
    const minorTok = partial[2];
    const patchTok = partial[3];
    if (!minorTok || /^[xX*]$/.test(minorTok)) return vp.major === major;
    const minor = Number(minorTok);
    if (!patchTok || /^[xX*]$/.test(patchTok)) return vp.major === major && vp.minor === minor;
    return vp.major === major && vp.minor === minor && vp.patch === Number(patchTok);
  }

  const exact = tok.match(/^=?(?:\^|~)?(\d+)(?:\.(\d+))?(?:\.(\d+))?$/);
  if (!exact) {
    // >, >=, <, <= comparators
    const rel = tok.match(/^(>=|<=|>|<)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/);
    if (rel) {
      const op = rel[1] || '=';
      const major = Number(rel[2]);
      const minor = rel[3] !== undefined ? Number(rel[3]) : 0;
      const patch = rel[4] !== undefined ? Number(rel[4]) : 0;
      const pre = rel[5] ? rel[5].split('.') : [];
      const cmp = compareParsed(vp, { major, minor, patch, pre });
      if (op === '>') return cmp > 0;
      if (op === '>=') return cmp >= 0;
      if (op === '<') return cmp < 0;
      if (op === '<=') return cmp <= 0;
      return cmp === 0;
    }
    return false;
  }

  // Exact / caret / tilde / partial
  const specMajor = Number(exact[1]);
  const specMinor = exact[2] !== undefined ? Number(exact[2]) : undefined;
  const specPatch = exact[3] !== undefined ? Number(exact[3]) : undefined;

  if (tok.startsWith('^')) {
    if (specMinor === undefined || specMinor === 0) return vp.major === specMajor;
    if (specPatch === undefined) return vp.major === specMajor && vp.minor >= specMinor;
    return vp.major === specMajor && (vp.minor > specMinor || (vp.minor === specMinor && vp.patch >= specPatch));
  }

  if (tok.startsWith('~')) {
    if (specPatch === undefined) return vp.major === specMajor && vp.minor === specMinor;
    return vp.major === specMajor && vp.minor === specMinor && vp.patch >= specPatch;
  }

  if (specPatch === undefined) {
    if (specMinor === undefined) return vp.major === specMajor;
    return vp.major === specMajor && vp.minor === specMinor;
  }
  if (specMinor === undefined) return vp.major === specMajor && vp.patch === specPatch;
  return compareParsed(vp, { major: specMajor, minor: specMinor, patch: specPatch, pre: [] }) === 0;
}

/**
 * Resolve a dependency specifier against a published package document.
 * Returns the highest published version satisfying the range (prereleases are
 * excluded unless the spec itself is a prerelease), plus the version published
 * immediately before it in time (the Package Evolution baseline).
 */
export function resolveTargetVersion(
  spec: string,
  doc: RegistryPackageDoc,
): ResolvedVersion {
  const distTags = doc['dist-tags'] || {};
  const versions = doc.versions || {};
  const time = doc.time || {};
  const publishedVersions = Object.keys(versions).filter((v) => parseVersion(v) !== null);

  let candidates: string[] = [];
  const trimmed = spec.trim();

  if (trimmed === 'latest' || trimmed === '*' || trimmed === '') {
    const latestTag = distTags.latest;
    candidates = latestTag && versions[latestTag]
      ? [latestTag]
      : [...publishedVersions].sort(compareVersions).slice(-1);
  } else if (spec.startsWith('npm:') || spec.startsWith('file:') || spec.startsWith('link:')
    || spec.startsWith('http') || spec.startsWith('git') || spec.startsWith('workspace:')) {
    return { version: null, previousVersion: null };
  } else if (!/[^0-9.*xX\^~<>=\-\+ ]/.test(trimmed) && !/^\d+\.\d+\.\d+[0-9A-Za-z.\-+]*$/.test(trimmed)) {
    // Range or partial: match against published versions.
    const specPre = /-/.test(trimmed) && /-([0-9A-Za-z.]+)/.test(trimmed);
    candidates = publishedVersions
      .filter((v) => matchesRange(trimmed, v))
      .filter((v) => specPre || !isPrerelease(v))
      .sort(compareVersions);
  } else {
    // Exact version (including prerelease)
    if (versions[trimmed]) candidates = [trimmed];
    else candidates = publishedVersions.filter((v) => compareVersions(v, trimmed) === 0);
  }

  if (candidates.length === 0) return { version: null, previousVersion: null };

  const target = candidates[candidates.length - 1];

  // Previous version = the one published right before target in time, restricted
  // to releases at or below target in SEMVER order. Malicious floods publish
  // out-of-order versions (e.g. 8.0.0 then 11.1.5); a higher-versioned package
  // published earlier can never be the evolution baseline. Prereleases are only
  // considered as baselines when the target itself is a prerelease.
  const targetParsed = parseVersion(target);
  const targetIsPre = !!targetParsed && targetParsed.pre.length > 0;
  const targetTime = time[target];
  const timeOrdered = publishedVersions
    .filter((v) => v !== target)
    .filter((v) => !targetTime || !time[v] || time[v] <= targetTime)
    .filter((v) => {
      if (compareVersions(v, target) >= 0) return false;
      if (!targetIsPre && isPrerelease(v)) return false;
      return true;
    })
    .sort((a, b) => compareVersions(a, b));
  const previous = timeOrdered.length > 0 ? timeOrdered[timeOrdered.length - 1] : null;

  return {
    version: target,
    previousVersion: previous,
    publishedAt: time[target],
    previousPublishedAt: previous ? time[previous] : undefined,
  };
}

// ─── Manifest analysis ───────────────────────────────────────────────────────

function buildSyntheticPackageJson(manifest: RegistryManifest): string {
  return JSON.stringify({
    name: manifest.name,
    version: manifest.version,
    scripts: manifest.scripts,
    bin: manifest.bin,
    dependencies: manifest.dependencies,
    devDependencies: manifest.devDependencies,
    optionalDependencies: manifest.optionalDependencies,
  });
}

function binNames(manifest: RegistryManifest): string[] {
  const bin = manifest.bin;
  if (!bin) return [];
  if (typeof bin === 'string') return [bin];
  return Object.values(bin);
}

const OBFUSCATED_FILE_RE = /(^|[/.])(\.?min(?:ified)?\.js$)|(\.bundle\.js$)|(\.[a-f0-9]{8,}\.js$)/i;
const HIDDEN_BIN_RE = /(^|\/)\.[^/]+$/;

/**
 * Analyze a single published manifest. Reuses analyzeLifecycleScripts on the
 * synthetic manifest (so ALL existing lifecycle rules apply to the published
 * package, not just the diff) and layers on manifest-specific heuristics.
 */
export function analyzeRegistryManifest(manifest: RegistryManifest): RegistryManifestAlert[] {
  const alerts: RegistryManifestAlert[] = [];

  const lifecycleAlerts: LifecycleAlert[] = analyzeLifecycleScripts(buildSyntheticPackageJson(manifest));
  for (const a of lifecycleAlerts) {
    if (a.type === 'JSON_ERROR') continue;
    alerts.push({
      type: a.type,
      severity: a.severity,
      riskLevel: a.riskLevel,
      message: a.message,
      evidence: a.evidence,
      script: a.script,
      category: a.category,
    });
  }

  const scripts = manifest.scripts || {};
  const hasLifecycleHook = EVOLUTION_HOOKS.some((h) => typeof scripts[h] === 'string');

  // bin pointing at minified/obfuscated or hidden files (dropper disguise)
  for (const binPath of binNames(manifest)) {
    if (OBFUSCATED_FILE_RE.test(binPath) || HIDDEN_BIN_RE.test(binPath)) {
      alerts.push({
        type: 'MANIFEST_SUSPICIOUS_BIN',
        severity: 'MEDIUM',
        riskLevel: 5,
        message: `Package bin '${binPath}' points at an obfuscated or hidden file.`,
        evidence: `bin: ${binPath}`,
        category: 'supply_chain',
      });
    }
  }

  // os/cpu lockdown restricts who installs the payload (targeted-evasion signal
  // only meaningful alongside lifecycle execution).
  if (hasLifecycleHook && Array.isArray(manifest.os) && manifest.os.length > 0) {
    alerts.push({
      type: 'MANIFEST_OS_LOCKDOWN',
      severity: 'WARNING',
      riskLevel: 4,
      message: 'Manifest restricts installation to specific operating systems while defining a lifecycle hook.',
      evidence: `os: [${manifest.os.join(', ')}]`,
      category: 'supply_chain',
    });
  }
  if (hasLifecycleHook && Array.isArray(manifest.cpu) && manifest.cpu.length > 0) {
    alerts.push({
      type: 'MANIFEST_CPU_LOCKDOWN',
      severity: 'WARNING',
      riskLevel: 4,
      message: 'Manifest restricts installation to specific CPU architectures while defining a lifecycle hook.',
      evidence: `cpu: [${manifest.cpu.join(', ')}]`,
      category: 'supply_chain',
    });
  }

  // engines with implausible constraints
  const engines = manifest.engines || {};
  for (const [runtime, range] of Object.entries(engines)) {
    if (typeof range === 'string' && /^\s*(>=|>)?\s*(0|0\.0|0\.0\.0)\s*$/.test(range)) {
      alerts.push({
        type: 'MANIFEST_SUSPICIOUS_ENGINES',
        severity: 'WARNING',
        riskLevel: 3,
        message: `Manifest declares an unusually permissive ${runtime} constraint '${range}'.`,
        evidence: `engines: { ${runtime}: "${range}" }`,
        category: 'supply_chain',
      });
    }
  }

  // bundled/optional deps pointing at direct URLs — analyzed by
  // analyzeLifecycleScripts for deps/dev/optional, but bundled deps are not.
  const bundled = manifest.bundledDependencies;
  if (Array.isArray(bundled) || (bundled && typeof bundled === 'object')) {
    const names = Array.isArray(bundled) ? bundled : Object.keys(bundled);
    for (const dep of names) {
      const spec = !Array.isArray(bundled) ? (bundled as Record<string, string>)[dep] : undefined;
      if (typeof spec === 'string' && (spec.startsWith('http') || spec.startsWith('git'))) {
        alerts.push({
          type: 'DIRECT_URL_DEPENDENCY',
          severity: 'CRITICAL',
          riskLevel: 8,
          message: `Bundled package '${dep}' is loaded from a direct URL instead of the registry.`,
          evidence: `${dep}: ${spec}`,
          script: 'bundledDependencies',
          category: 'supply_chain',
        });
      }
    }
  }

  return alerts;
}

// ─── Package Evolution Analysis ─────────────────────────────────────────────

/**
 * Compare the previously published manifest to the new one. The take-over
 * pattern (jaredwray → ChainDrop) is: a brand new lifecycle hook in the new
 * release. A hook that did not exist before can never be a routine project
 * addition at that granularity — package maintainers do not ship `preinstall`
 * out of nowhere without it appearing in previous releases' git history.
 */
export function compareRegistryManifests(
  prev: RegistryManifest | null | undefined,
  next: RegistryManifest,
  resolved?: ResolvedVersion,
): RegistryManifestDeltaAlert[] {
  const deltas: RegistryManifestDeltaAlert[] = [];
  const nextScripts = next.scripts || {};
  const prevScripts = prev?.scripts || {};

  const commonMeta = (field: string): Omit<RegistryManifestDeltaAlert, 'type' | 'severity' | 'riskLevel' | 'message' | 'field'> => ({
    evidence: undefined,
    prevVersion: resolved?.previousVersion || prev?.version,
    nextVersion: resolved?.version || next.version,
    publishedAt: resolved?.publishedAt,
    category: 'supply_chain',
  });

  const base = (field: string): Omit<RegistryManifestDeltaAlert, 'type' | 'severity' | 'riskLevel' | 'message'> => ({
    ...commonMeta(field),
    field,
  });

  for (const hook of EVOLUTION_HOOKS) {
    const nextScript = nextScripts[hook];
    if (typeof nextScript !== 'string') continue;
    const prevScript = prevScripts[hook];

    if (prevScript === undefined) {
      const isHighRisk = HIGH_RISK_HOOKS.includes(hook);
      deltas.push({
        ...base('scripts'),
        type: 'EVOLUTION_NEW_LIFECYCLE_HOOK',
        severity: isHighRisk ? 'CRITICAL' : 'HIGH',
        riskLevel: isHighRisk ? 10 : 8,
        script: hook,
        message: `Lifecycle hook '${hook}' was NOT present in the previous release (${resolved?.previousVersion || 'n/a'}) and appears in the new one${resolved?.publishedAt ? ` published ${resolved.publishedAt.slice(0, 10)}` : ''}. Strong package-takeover signal.`,
        evidence: `${hook}: ${nextScript}`,
      });
    } else if (prevScript !== nextScript) {
      const dangerous = DANGEROUS_COMMANDS.some((c) => nextScript.toLowerCase().includes(c));
      deltas.push({
        ...base('scripts'),
        type: 'EVOLUTION_LIFECYCLE_HOOK_CHANGED',
        severity: dangerous ? 'HIGH' : 'MEDIUM',
        riskLevel: dangerous ? 8 : 5,
        script: hook,
        message: `Existing lifecycle hook '${hook}' changed its command between releases.`,
        evidence: `previous: ${prevScript}\nnew: ${nextScript}`,
      });
    }
  }

  // bin additions
  const prevBins = binNames(prev || {});
  const nextBins = binNames(next);
  for (const binPath of nextBins) {
    if (!prevBins.includes(binPath)) {
      deltas.push({
        ...base('bin'),
        type: 'EVOLUTION_NEW_BIN',
        severity: 'MEDIUM',
        riskLevel: 5,
        message: `New executable '${binPath}' added in this release.`,
        evidence: `bin: ${binPath}`,
      });
    }
  }

  // direct-URL dependency additions across all dep fields
  const depFields: string[] = ['dependencies', 'devDependencies', 'optionalDependencies', 'bundledDependencies'];
  for (const field of depFields) {
    const nextDeps = (next[field] || {}) as Record<string, string>;
    const prevDeps = ((prev || {})[field] || {}) as Record<string, string>;
    for (const [dep, spec] of Object.entries(nextDeps)) {
      if (typeof spec !== 'string') continue;
      const isDirectUrl = spec.startsWith('http') || spec.startsWith('git');
      if (!isDirectUrl) continue;
      if (prevDeps[dep] === undefined) {
        deltas.push({
          ...base(field),
          type: 'EVOLUTION_NEW_DIRECT_URL_DEPENDENCY',
          severity: 'HIGH',
          riskLevel: 8,
          message: `New direct-URL dependency '${dep}: ${spec}' introduced in this release.`,
          evidence: `${dep}: ${spec}`,
        });
      }
    }
  }

  // anomalous size growth (dropper bloat)
  const prevSize = prev?.dist?.unpackedSize;
  const nextSize = next.dist?.unpackedSize;
  if (typeof prevSize === 'number' && typeof nextSize === 'number' && prevSize > 0
    && nextSize > Math.max(prevSize * MAX_UNPACKED_GROWTH_MULTIPLIER, MIN_UNPACKED_GROWTH_BYTES)) {
    deltas.push({
      ...base('dist'),
      type: 'EVOLUTION_SIGNIFICANT_GROWTH',
      severity: 'WARNING',
      riskLevel: 4,
      message: `Package unpacked size grew ${(nextSize / prevSize).toFixed(1)}x between releases (${(prevSize / 1024).toFixed(0)} KB → ${(nextSize / 1024 / 1024).toFixed(2)} MB).`,
      evidence: `unpackedSize: ${prevSize} → ${nextSize}`,
    });
  }

  // deployment-target change (os/cpu/engines)
  const nextEngines = JSON.stringify(next.engines || null);
  const prevEngines = JSON.stringify(prev?.engines || null);
  const nextOs = JSON.stringify(next.os || null);
  const prevOs = JSON.stringify(prev?.os || null);
  if (nextEngines !== prevEngines || nextOs !== prevOs) {
    deltas.push({
      ...base('engines'),
      type: 'EVOLUTION_DEPLOYMENT_TARGET_CHANGED',
      severity: 'WARNING',
      riskLevel: 3,
      message: 'Deployment constraints (engines/os) changed between releases.',
      evidence: `engines: ${prevEngines} → ${nextEngines}; os: ${prevOs} → ${nextOs}`,
    });
  }

  return deltas;
}

// ─── Orchestration helper ────────────────────────────────────────────────────

export interface RegistryIntelResult {
  name: string;
  version: string | null;
  previousVersion: string | null;
  alerts: RegistryManifestAlert[];
  deltas: RegistryManifestDeltaAlert[];
  fetched: boolean;
  cached: boolean;
  /** The resolved version's `dist.integrity` SRI (content identity source). */
  integrity?: string;
}

/**
 * Fetch a package doc, resolve the target version, and run both manifest
 * intelligence and package evolution analysis. Returns an empty result on any
 * registry failure (additive — a registry outage must never fail a scan).
 */
export async function inspectRegistryDependency(
  name: string,
  spec: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RegistryIntelResult> {
  const empty: RegistryIntelResult = { name, version: null, previousVersion: null, alerts: [], deltas: [], fetched: false, cached: false };

  const doc = await fetchRegistryPackage(name, fetchImpl);
  if (!doc) return empty;

  const resolved = resolveTargetVersion(spec, doc);
  if (!resolved.version || !doc.versions) return { ...empty, fetched: true };

  const next = doc.versions[resolved.version];
  if (!next) return { ...empty, fetched: true, version: resolved.version };

  const prev = resolved.previousVersion ? doc.versions[resolved.previousVersion] : null;

  return {
    name,
    version: resolved.version,
    previousVersion: resolved.previousVersion,
    alerts: analyzeRegistryManifest(next),
    deltas: compareRegistryManifests(prev, next, resolved),
    fetched: true,
    cached: false,
    integrity: next.dist?.integrity,
  };
}
