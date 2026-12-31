import { ExecutiveReportBuilder } from './report_builder';
import { buildEvidencePack } from './evidence_pack';
import { SENTINEL_ENGINE_VERSION } from './version';
import { ScanProfiler } from './scan_profiler';
// eslint-disable-next-line @typescript-eslint/no-require-imports
const RiskOrchestrator = require('./risk_orchestrator');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const ScoringEngine = require('./scoring_engine');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const ConfidenceScorer = require('./confidence_scorer');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const TriggerLevels = require('./trigger_levels');
import { KillChainBuilder } from './kill_chain_builder';
import { AuthorBaselineAnalyzer } from './author_baseline';
import { buildEngineCoverage } from './engine_coverage';
import { analyzeLockfile, analyzePnpmLockfile } from '@/lib/scanner/lockfile_filter';
import { analyzeNpmrc, analyzeYarnrcYml } from '@/lib/scanner/config_integrity';
import { analyzeLifecycleScripts } from '@/lib/scanner/lifecycle_filter';
import { ReputationLayer } from '@/lib/scanner/reputation_layer';
import {
  fetchRegistryPackage,
  resolveTargetVersion,
  analyzeRegistryManifest,
  compareRegistryManifests,
  type RegistryIntelResult,
  type RegistryManifestAlert,
  type RegistryManifestDeltaAlert,
} from '@/lib/scanner/registry_manifest';
import {
  getCachedPackageReputation,
  storePackageReputation,
  reputationManifestHash,
} from '@/lib/scanner/reputation_cache';
import {
  normalizeIntegrity,
  isContentIntelEnabled,
  lookupContentIntel,
  recordContentIntel,
  touchContentIntel,
  riskFromRegistryEvidence,
  stateFromRisk,
  isContentIntelHit,
  isDecisiveState,
  CONTENT_INTEL_SCANNER_VERSION,
  DEFAULT_CONTENT_INTEL_TTL_MS,
  type RevalidationTrigger,
  type ContentIntelVerdict,
} from '@/lib/scanner/content_intel';
import { emit as emitTelemetry, observeFetchDuration, observeAnalysisDuration } from '@/lib/scanner/content_intel_telemetry';
import { checkTyposquatting, PIP_ADAPTER, NPM_ADAPTER, getDockerSignals } from '@/lib/scanner/supply_chain_shield';
import { classifyCriticalComponents, computeCriticalRiskMultiplier } from '@/lib/scanner/critical_components';
import { buildEvidenceGraph } from '@/lib/scanner/evidence_graph';
import { analyze as analyzeAST } from '@/lib/scanner/ast_inspector';
import { analyze as normalizeIntent } from '@/lib/scanner/semantic_normalizer';
import { trace as traceCapabilityGraph } from '@/lib/scanner/capability_graph';
import { detectHighEntropy } from '@/lib/scanner/entropy_detector';
import { detectInvisibleChars } from '@/lib/scanner/unicode_detector';
import { buildExploitationPaths, buildHybridExploitationPath } from '@/lib/scanner/exploitation_path';
import { computeDistributedRisk } from '@/lib/scanner/distributed_risk';
import { analyzeUncertainty } from '@/lib/scanner/uncertainty_engine';
import type { ForensicFinding } from '@/types';
import { M1ShadowAdapter, type M1ShadowRun } from './m1_shadow_adapter';
import { evaluateP0 } from './cloud_v2_p0';

export interface PRFile {
    filename: string;
    patch?: string;
    status: string;
}

export interface Finding {
    type: string;
    _file: string;
    _fullPath: string;
    line_number: number;
    riskLevel: number;
    severity: string;
    description: string;
    snippet: string;
    origin: string;
    analysis_type: string;
    category?: string;
    metadata?: Record<string, unknown>;
    causalChain?: string[];
    causalHypothesis?: { hypothesis?: string; verdict?: 'ENTAILED' | 'NOT_ENTAILED' | 'UNKNOWN'; reason?: string };
}

export class PRScannerService {
    static async fetchGitHub(endpoint: string, userToken?: string) {
        // Require per-user token — never fall back to shared global tokens
        const token = userToken || '';
        const headers: Record<string, string> = {
            'User-Agent': 'Sentinel-Cloud-API',
            'Accept': 'application/vnd.github.v3+json'
        };
        if (token) {
            headers['Authorization'] = `Bearer ${token}`;
        }
        
        const res = await fetch(`https://api.github.com${endpoint}`, { headers });
        if (!res.ok) {
            const errBody = await res.text();
            const safeSnippet = errBody ? ` - ${errBody.slice(0, 120).replace(/[\r\n]+/g, ' ').trim()}` : '';
            throw new Error(`GitHub API Error: ${res.status} ${res.statusText}${safeSnippet}`);
        }
        return res.json();
    }

    /**
     * Scans PR files for supply chain threats: lockfile poisoning, config integrity,
     * lifecycle scripts, and dependency typosquatting.
     *
     * @param fileFindings Findings from the per-file static analysis (analyzeFilePatch)
     *   — used to correlate lifecycle hooks with the files they execute.
     */
    static async scanSupplyChain(
      repoFullName: string,
      prNumber: number,
      files: PRFile[],
      providerToken?: string,
      fileFindings: Finding[] = [],
      profiler?: ScanProfiler,
    ): Promise<Finding[]> {
      const findings: Finding[] = [];
      const supplyChainFiles = files.filter(f =>
        /package(?:-lock)?\.json$|pnpm-lock\.yaml$|\.npmrc$|\.yarnrc(?:\.yml)?$|yarn\.lock$|(^|\/)Dockerfile[^/]*$|\.dockerfile$|(^|\/)Pipfile$|requirements.*\.txt$|setup\.py$|pyproject\.toml$|(^|\/)\.github\/(workflows|actions)\/[^\/]+\.ya?ml$/.test(f.filename)
      );
      if (supplyChainFiles.length === 0) return findings;

      const baseUrl = `https://api.github.com/repos/${repoFullName}/contents`;
      const headers: Record<string, string> = {
        'User-Agent': 'Sentinel-Cloud-API',
        'Accept': 'application/vnd.github.v3.raw',
      };
      if (providerToken) headers['Authorization'] = `Bearer ${providerToken}`;

      let lockfileContent: string | null = null;
      let pnpmLockfileContent: string | null = null;
      let packageJsonContent: string | null = null;
      let npmrcContent: string | null = null;
      let yarnrcContent: string | null = null;

      profiler?.start('supply_chain.fetch');
      // Resolve all FULL file contents in parallel — a diff patch is not valid
      // JSON, so feeding patches to the parsers produced JSON_ERROR/LOCKFILE_PARSE_ERROR
      // on perfectly valid manifests (parse errors are diagnostic, not threats).
      // Added files skip the network entirely: for a new manifest the unified diff
      // IS the full content, so the fetch (the dominant scan cost) is avoided.
      const fetched = await Promise.all(
        supplyChainFiles.map(async (file) => {
          // Added files: the diff is the full content — no round-trip needed.
          if (file.status === 'added') {
            return PRScannerService.patchToContent(file.patch);
          }
          // Removed files: nothing exists at the PR head to analyze.
          if (file.status === 'removed') {
            return null;
          }
          try {
            const res = await fetch(`${baseUrl}/${file.filename}?ref=pull/${prNumber}/head`, { headers });
            if (res.ok) return await res.text();
          } catch {
            // Best-effort fetch
          }
          // Fallback only when GitHub is unreachable. Recovery: if the patch is a
          // unified diff, keep added lines; if it is already raw content, use it
          // verbatim. Never feed a raw diff to the JSON parsers.
          return PRScannerService.patchToContent(file.patch);
        }),
      );

      for (let i = 0; i < supplyChainFiles.length; i++) {
        const raw = fetched[i];
        const filename = supplyChainFiles[i].filename;
        if (!raw) continue;
        if (filename === 'package-lock.json') lockfileContent = raw;
        else if (filename === 'pnpm-lock.yaml') pnpmLockfileContent = raw;
        else if (filename === 'package.json') packageJsonContent = raw;
        else if (filename === '.npmrc') npmrcContent = raw;
        else if (filename === '.yarnrc.yml' || filename === '.yarnrc') yarnrcContent = raw;
      }
      profiler?.end('supply_chain.fetch');
      profiler?.start('supply_chain.analyze');

      // 1. Lockfile analysis
      if (lockfileContent) {
        const lockAlerts = analyzeLockfile(lockfileContent, packageJsonContent);
        for (const a of lockAlerts) {
          findings.push({
            type: a.type,
            _file: 'package-lock.json',
            _fullPath: 'package-lock.json',
            line_number: 0,
            riskLevel: a.riskLevel,
            severity: a.severity,
            description: a.message,
            snippet: a.evidence.substring(0, 150),
            origin: 'supply_chain',
            analysis_type: 'static',
            category: a.category,
            metadata: { package: a.package, supplyChainType: 'lockfile' },
          });
        }
      }

      if (pnpmLockfileContent) {
        const pnpmAlerts = analyzePnpmLockfile(pnpmLockfileContent);
        for (const a of pnpmAlerts) {
          findings.push({
            type: a.type,
            _file: 'pnpm-lock.yaml',
            _fullPath: 'pnpm-lock.yaml',
            line_number: 0,
            riskLevel: a.riskLevel,
            severity: a.severity,
            description: a.message,
            snippet: a.evidence.substring(0, 150),
            origin: 'supply_chain',
            analysis_type: 'static',
            metadata: { supplyChainType: 'pnpm-lockfile' },
          });
        }
      }

      // 2. Config integrity (.npmrc)
      if (npmrcContent) {
        const configAlerts = analyzeNpmrc(npmrcContent);
        for (const a of configAlerts) {
          findings.push({
            type: a.type,
            _file: '.npmrc',
            _fullPath: '.npmrc',
            line_number: parseInt(a.message.match(/:(\d+)/)?.[1] || '0'),
            riskLevel: a.riskLevel,
            severity: a.severity,
            description: a.message,
            snippet: a.evidence.substring(0, 150),
            origin: 'supply_chain',
            analysis_type: 'static',
            metadata: { supplyChainType: 'npmrc', recommendation: a.recommendation },
          });
        }
      }

      // 3. Yarn config integrity
      if (yarnrcContent) {
        const yarnAlerts = analyzeYarnrcYml(yarnrcContent);
        for (const a of yarnAlerts) {
          findings.push({
            type: a.type,
            _file: '.yarnrc.yml',
            _fullPath: '.yarnrc.yml',
            line_number: parseInt(a.message.match(/:(\d+)/)?.[1] || '0'),
            riskLevel: a.riskLevel,
            severity: a.severity,
            description: a.message,
            snippet: a.evidence.substring(0, 150),
            origin: 'supply_chain',
            analysis_type: 'static',
            metadata: { supplyChainType: 'yarnrc' },
          });
        }
      }

      // 4. Lifecycle script analysis
      if (packageJsonContent) {
        const lifecycleAlerts = analyzeLifecycleScripts(packageJsonContent);
        for (const a of lifecycleAlerts) {
          findings.push({
            type: a.type,
            _file: 'package.json',
            _fullPath: 'package.json',
            line_number: 0,
            riskLevel: a.riskLevel,
            severity: a.severity === 'WARNING' ? 'MEDIUM' : a.severity,
            description: a.message,
            snippet: (a.evidence || '').substring(0, 150),
            origin: 'supply_chain',
            analysis_type: 'heuristic',
            category: a.category,
            metadata: { script: a.script, supplyChainType: 'lifecycle', impact: a.impact, remediation: a.remediation },
          });
        }
      }

      // 4.5. PACKAGE_LIFECYCLE_SCRIPT — lifecycle hooks that execute a file flagged
      // in the same PR. A hook is not a threat by itself, but a hook that runs a
      // file with capability findings (exfil, secret access, command injection) is
      // the real supply-chain execution surface (e.g. postinstall → /etc/shadow exfil).
      if (packageJsonContent && fileFindings.length > 0) {
        try {
          const pkg = JSON.parse(packageJsonContent);
          const scripts = (pkg.scripts || {}) as Record<string, string>;
          const HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'preprepare', 'prestart', 'poststart', 'pretest', 'posttest'];
          for (const hook of HOOKS) {
            const script = scripts[hook];
            if (!script) continue;
            const target = PRScannerService.extractLocalScriptTarget(script);
            if (!target) continue;
            const targetNorm = PRScannerService.normalizeScriptPath(target);
            const correlated = fileFindings.filter(f =>
                PRScannerService.normalizeScriptPath(f._file) === targetNorm
            );
            if (correlated.length === 0) continue;
            const already = findings.some(f => f.type === 'PACKAGE_LIFECYCLE_SCRIPT' && f.metadata?.script === hook);
            if (already) continue;
            const worst = correlated.reduce((m, f) => (f.riskLevel > m.riskLevel ? f : m), correlated[0]);
            const types = [...new Set(correlated.map(f => f.type))];
            // Evidence-proportional, never inflated: a hook that runs a CRITICAL
            // file is BLOCK-worthy; a hook that runs a MEDIUM file is a REVIEW
            // signal, not a block. The floor (5) marks the lifecycle hook as an
            // execution surface, but it never exceeds the evidence it cites.
            findings.push({
              type: 'PACKAGE_LIFECYCLE_SCRIPT',
              _file: 'package.json',
              _fullPath: 'package.json',
              line_number: 0,
              riskLevel: Math.max(5, Math.min(10, worst.riskLevel)),
              severity: worst.severity,
              description: `Lifecycle hook '${hook}' executes '${target}', a file flagged with ${correlated.length} capability finding(s) (${types.join(', ')}). Supply-chain execution surface.`,
              snippet: script.substring(0, 150),
              origin: 'supply_chain',
              analysis_type: 'heuristic',
              metadata: {
                script: hook,
                targetFile: target,
                correlatedFindings: types,
                maxCorrelatedRisk: worst.riskLevel,
                supplyChainType: 'lifecycle',
                lifecycleCorrelation: true,
              },
            });
          }
        } catch {
          // Best-effort lifecycle correlation
        }
      }

      // 5. Typosquatting detection on dependencies in package.json
      if (packageJsonContent) {
        try {
          const pkg = JSON.parse(packageJsonContent);
          const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
          const reputation = new ReputationLayer();
          for (const [depName, depVersion] of Object.entries(allDeps)) {
            // Direct git/GitHub dependencies bypass the registry — the tarball content
            // is not vetted by npm, and the package name can diverge from the repo.
            const depSpec = typeof depVersion === 'string' ? depVersion : '';
            if (/^github:/i.test(depSpec) || /^https?:\/\/(?:www\.)?github\.com\//i.test(depSpec)) {
              findings.push({
                type: 'SUSPICIOUS_DEPENDENCY',
                _file: 'package.json',
                _fullPath: 'package.json',
                line_number: 0,
                riskLevel: 8,
                severity: 'HIGH',
                description: `Dependency '${depName}' installs directly from a git repository (${depSpec}). Package name and repository can diverge — supply-chain risk.`,
                snippet: `${depName} → ${depSpec}`,
                origin: 'supply_chain',
                analysis_type: 'static',
                metadata: { package: depName, dependencySpec: depSpec, supplyChainType: 'direct_git', explainability: { reason: 'Direct git/github dependencies bypass the registry; the installed content is not vetted by npm.' } },
              });
              continue;
            }
            const result = reputation.checkTyposquatting(depName as string);
            if (result.score > 0) {
              findings.push({
                type: `TYPOSQUATTING_${result.type}`,
                _file: 'package.json',
                _fullPath: 'package.json',
                line_number: 0,
                riskLevel: Math.min(Math.round(result.score * 10), 10),
                severity: result.score > 0.7 ? 'CRITICAL' : result.score > 0.4 ? 'HIGH' : 'MEDIUM',
                description: result.reason || `Package '${depName}' resembles '${result.target}'`,
                snippet: `${depName} → ${result.target} (${result.type})`,
                origin: 'supply_chain',
                analysis_type: 'static',
                metadata: { package: depName, target: result.target, typosquatType: result.type, supplyChainType: 'typosquatting' },
              });
              continue;
            }

            // Levenshtein-based typosquatting (worker supply chain shield heuristics)
            const shieldHit = checkTyposquatting(NPM_ADAPTER, depName as string);
            if (shieldHit && !findings.some(f => f.metadata?.package === depName && f.type.startsWith('TYPOSQUATTING'))) {
              findings.push({
                type: `TYPOSQUATTING_${shieldHit.type}`,
                _file: 'package.json',
                _fullPath: 'package.json',
                line_number: 0,
                riskLevel: 9,
                severity: 'CRITICAL',
                description: `Package '${depName}' resembles '${shieldHit.target}' (${shieldHit.type}).`,
                snippet: `${depName} → ${shieldHit.target} (${shieldHit.type})`,
                origin: 'supply_chain',
                analysis_type: 'static',
                metadata: { package: depName, target: shieldHit.target, typosquatType: shieldHit.type, supplyChainType: 'typosquatting' },
              });
            }
          }
        } catch {
          // Best-effort typosquatting
        }
      }

      // 5.5. Registry Manifest Intelligence + Package Evolution Analysis
      //
      // Closes the blind spot where a PR only adds `keyv@^6.0.0` to package.json:
      // the lifecycle payload ships inside the installed tarball and never appears
      // in the diff. The registry publishes the full manifest (incl. `scripts`) at
      // `GET registry.npmjs.org/<pkg>` — fetched here and run through
      // analyzeLifecycleScripts plus the previous-version delta (a brand-new
      // preinstall/install/postinstall hook is a strong takeover signal).
      //
      // Additive: disabled with SENTINEL_REGISTRY_INTEL=0; a registry outage or
      // fetch failure degrades to today's behavior (no findings, no scan failure).
      if (packageJsonContent && process.env.SENTINEL_REGISTRY_INTEL !== '0') {
        try {
          const pkg = JSON.parse(packageJsonContent);
          const allDeps = {
            ...(pkg.dependencies || {}),
            ...(pkg.devDependencies || {}),
            ...(pkg.optionalDependencies || {}),
          };
          const depEntries = Object.entries(allDeps).filter(([, spec]) => typeof spec === 'string');
          // Bound registry cost: direct deps only, capped, concurrent.
          const capped = depEntries.slice(0, 30);
          if (capped.length > 0) {
            profiler?.start('supply_chain.registry_intel');
            const results = await Promise.all(capped.map(([name, spec]) =>
              PRScannerService.inspectRegistryDependencyWithCache(name as string, spec as string, lockfileContent, repoFullName),
            ));
            for (const res of results) {
              for (const f of PRScannerService.registryIntelToFindings(res)) {
                findings.push(f);
              }
            }
            profiler?.end('supply_chain.registry_intel');
          }
        } catch {
          // Best-effort registry intelligence
        }
      }

      // 6. Dockerfile image trust analysis
      const dockerFiles = supplyChainFiles.filter(f => /(^|\/)Dockerfile[^/]*$|\.dockerfile$/i.test(f.filename));
      for (const file of dockerFiles) {
        try {
          const dockerContent = file.patch && file.patch.length >= 50
            ? file.patch
            : await (async () => {
                const res = await fetch(`${baseUrl}/${file.filename}?ref=pull/${prNumber}/head`, { headers });
                return res.ok ? await res.text() : '';
              })();
          if (!dockerContent) continue;

          const fromLines = dockerContent.split('\n')
            .map((line, i) => ({ line: line.trim(), index: i + 1 }))
            .filter(({ line }) => /^FROM\s+/i.test(line));

          for (const { line, index } of fromLines) {
            const imageRef = line.replace(/^FROM\s+/i, '').split(/\s+as\s+/i)[0].split(/\s+/)[0].trim();
            if (!imageRef) continue;
            for (const signal of getDockerSignals(imageRef)) {
              const isHighRisk = signal.riskLevel >= 0.85;
              findings.push({
                type: signal.type === 'INTENT_MALICIOUS' ? `DOCKER_${signal.category.toUpperCase()}_INTENT` : `DOCKER_${signal.category.toUpperCase()}`,
                _file: file.filename,
                _fullPath: file.filename,
                line_number: index,
                riskLevel: Math.min(Math.round(signal.riskLevel * 10), 10),
                severity: isHighRisk ? 'CRITICAL' : signal.riskLevel >= 0.4 ? 'HIGH' : 'MEDIUM',
                description: signal.description,
                snippet: line.substring(0, 150),
                origin: 'supply_chain',
                analysis_type: 'heuristic',
                metadata: { supplyChainType: 'dockerfile', image: imageRef, category: signal.category },
              });
            }
          }
        } catch {
          // Best-effort Dockerfile analysis
        }
      }

      // 7. Python dependency typosquatting (Pipfile, requirements.txt)
      const pythonManifests = supplyChainFiles.filter(f =>
        /(^|\/)Pipfile$|requirements.*\.txt$|setup\.py$|pyproject\.toml$/.test(f.filename)
      );
      for (const file of pythonManifests) {
        try {
          const pyContent = file.patch && file.patch.length >= 30 ? file.patch : '';
          if (!pyContent) continue;

          const depNames: string[] = [];
          if (/Pipfile$/.test(file.filename)) {
            const matches = pyContent.matchAll(/^\s*"?([a-zA-Z0-9_.-]+)"?\s*=\s*["'*]/gm);
            for (const m of matches) depNames.push(m[1]);
          } else {
            const matches = pyContent.matchAll(/^([a-zA-Z0-9_.\-\[\]]+)(==|>=|<=|~=|!=|===|\s*)\S*/gm);
            for (const m of matches) {
              const name = m[1].replace(/[\[\]]/g, '').split(';')[0].split('#')[0].trim();
              if (name && !name.startsWith('-') && !name.includes(' ')) depNames.push(name);
            }
          }

          for (const depName of [...new Set(depNames)]) {
            if (!depName || /^[A-Z_]/.test(depName)) continue;
            const shieldHit = checkTyposquatting(PIP_ADAPTER, depName);
            if (shieldHit && !findings.some(f => f.metadata?.package === depName && f.type.startsWith('TYPOSQUATTING'))) {
              findings.push({
                type: `TYPOSQUATTING_${shieldHit.type}`,
                _file: file.filename,
                _fullPath: file.filename,
                line_number: 0,
                riskLevel: 9,
                severity: 'CRITICAL',
                description: `Package '${depName}' resembles '${shieldHit.target}' (${shieldHit.type}).`,
                snippet: `${depName} → ${shieldHit.target} (${shieldHit.type})`,
                origin: 'supply_chain',
                analysis_type: 'static',
                metadata: { package: depName, target: shieldHit.target, typosquatType: shieldHit.type, supplyChainType: 'typosquatting' },
              });
            }
          }
        } catch {
          // Best-effort Python dependency analysis
        }
      }

      profiler?.end('supply_chain.analyze');

      return findings;
    }

    /**
     * Resolve the exact installed version of a direct dependency from a
     * package-lock.json (v2/v3 `packages` map, with v1 `dependencies` fallback).
     * Returns null when the lockfile does not mention the package.
     */
    static extractVersionFromLockfile(lockfileContent: string | null, name: string): string | null {
      if (!lockfileContent) return null;
      try {
        const lock = JSON.parse(lockfileContent);
        const packages = lock.packages;
        if (packages && typeof packages === 'object') {
          const direct = packages[`node_modules/${name}`];
          if (direct && typeof direct.version === 'string') return direct.version;
          const nested = Object.keys(packages)
            .filter((k) => k.endsWith(`/node_modules/${name}`) && typeof packages[k]?.version === 'string')
            .sort((a, b) => b.length - a.length);
          if (nested.length > 0) return String(packages[nested[0]].version);
        }
        const deps = lock.dependencies;
        if (deps && typeof deps === 'object' && deps[name] && typeof deps[name].version === 'string') {
          return deps[name].version;
        }
        return null;
      } catch {
        return null;
      }
    }

    /**
     * Registry intelligence with reputation-cache read/write, plus the
     * identity-based content-intel layer.
     *
     * Cache order:
     *   1. Reputation cache keyed by `name@version` (exact versions only; range
     *      specs without a lockfile skip the read but still populate on write,
     *      so the next lockfile-bearing PR hits). A hit avoids the registry
     *      fetch entirely. npm forbids republishing different content under the
     *      same version, so the cached analysis stays valid.
     *   2. Content-intel keyed by content identity (sha512 of the tarball bytes,
     *      derived from `dist.integrity`): a SAME-artifact verdict recorded
     *      under any other package name is replayed instead of re-analyzing —
     *      the publish→depublish→republish pattern is caught by identity even
     *      when the name is new. Hits are signed and only honored when the
     *      scanner version and TTL are current; a hit still seeds the
     *      `name@version` reputation entry so the next identical-name scan is a
     *      fetch-free hit.
     *   3. Fresh analysis, then both caches are populated.
     *
     * Both caches never decide: a miss only means "analyze again".
     */
    static async inspectRegistryDependencyWithCache(
      name: string,
      spec: string,
      lockfileContent: string | null,
      repoKey?: string,
    ): Promise<RegistryIntelResult> {
      const resolvedSpec = PRScannerService.extractVersionFromLockfile(lockfileContent, name) || spec;

      const cached = getCachedPackageReputation(name, resolvedSpec);
      if (cached) {
        emitTelemetry('reputation_hit');
        emitTelemetry('download_skipped');
        return {
          name,
          version: cached.version,
          previousVersion: cached.previousVersion,
          alerts: cached.alerts,
          deltas: cached.deltas,
          fetched: true,
          cached: true,
        };
      }

      // Fetch + resolve (pure registry_manifest functions; mirrors
      // inspectRegistryDependency so the content-intel layer can short-circuit
      // BEFORE the expensive analysis).
      const fetchStart = Date.now();
      const doc = await fetchRegistryPackage(name);
      observeFetchDuration(Date.now() - fetchStart);
      if (!doc) {
        return { name, version: null, previousVersion: null, alerts: [], deltas: [], fetched: false, cached: false };
      }
      const resolved = resolveTargetVersion(resolvedSpec, doc);
      if (!resolved.version || !doc.versions) {
        return { name, version: null, previousVersion: null, alerts: [], deltas: [], fetched: true, cached: false };
      }
      const next = doc.versions[resolved.version];
      if (!next) {
        return { name, version: resolved.version, previousVersion: null, alerts: [], deltas: [], fetched: true, cached: false };
      }

      // Content-intel hit: same artifact already analyzed under another name.
      const contentId = normalizeIntegrity(next.dist?.integrity);
      if (contentId && isContentIntelEnabled()) {
        const hit = lookupContentIntel(contentId);
        if (isContentIntelHit(hit, CONTENT_INTEL_SCANNER_VERSION, DEFAULT_CONTENT_INTEL_TTL_MS)) {
          storePackageReputation({
            name,
            version: resolved.version,
            manifestHash: hit!.evidence.manifestHash,
            alerts: hit!.evidence.alerts,
            deltas: hit!.evidence.deltas,
            previousVersion: resolved.previousVersion,
            checkedAt: new Date().toISOString(),
          });
          touchContentIntel(contentId, repoKey);
          emitTelemetry('cache_hit', { bytesSaved: next.dist?.unpackedSize, verdict: hit!.state as ContentIntelVerdict });
          return {
            name,
            version: resolved.version,
            previousVersion: resolved.previousVersion,
            alerts: hit!.evidence.alerts,
            deltas: hit!.evidence.deltas,
            fetched: true,
            cached: true,
            integrity: next.dist?.integrity,
          };
        } else if (hit) {
          // A record existed but could not be served — attribute the re-analysis
          // to the most salient miss reason (complements the `cache_miss` count).
          if (hit.state === 'REVOKED') emitTelemetry('cache_revoked');
          else if (hit.scannerVersion !== CONTENT_INTEL_SCANNER_VERSION) emitTelemetry('cache_scanner_upgrade');
          else if (Date.now() - hit.stateSince > DEFAULT_CONTENT_INTEL_TTL_MS) emitTelemetry('cache_expired');
          else emitTelemetry('cache_false_hit');
        }
      }

      const prev = resolved.previousVersion ? doc.versions[resolved.previousVersion] : null;
      const analysisStart = Date.now();
      const alerts = analyzeRegistryManifest(next);
      const deltas = compareRegistryManifests(prev, next, resolved);
      const analysisMs = Date.now() - analysisStart;
      observeAnalysisDuration(analysisMs);
      emitTelemetry('cache_miss', { analysisMs });

      storePackageReputation({
        name,
        version: resolved.version,
        manifestHash: reputationManifestHash(alerts, deltas),
        alerts,
        deltas,
        previousVersion: resolved.previousVersion,
        checkedAt: new Date().toISOString(),
      });

      if (contentId && isContentIntelEnabled()) {
        const hit = lookupContentIntel(contentId);
        const trigger: RevalidationTrigger | undefined =
          hit && isDecisiveState(hit.state)
            ? hit.scannerVersion !== CONTENT_INTEL_SCANNER_VERSION
              ? 'scanner_upgrade'
              : 'ttl_expiry'
            : 'reanalysis';
        const evidence = {
          risk: riskFromRegistryEvidence(alerts, deltas),
          manifestHash: reputationManifestHash(alerts, deltas),
          alerts,
          deltas,
        };
        recordContentIntel({
          contentId,
          state: stateFromRisk(evidence.risk),
          evidence,
          // Decision Integrity: a single registry-manifest analysis is UNTRUSTED
          // evidence — the manifest is attacker-publishable and the analysis can
          // be triggered by an unauthenticated fork PR. It must not be minted
          // verified:true, otherwise one observation becomes globally usable /
          // cache-replayed for every consumer (the OLD P0-C chain). Verification
          // is reserved for the corroboration path (≥ MIN_CORROBORATION distinct
          // contributors) or explicit admin/abuse feeds.
          verified: false,
          repoKey,
          trigger,
        });
      }

      return {
        name,
        version: resolved.version,
        previousVersion: resolved.previousVersion,
        alerts,
        deltas,
        fetched: true,
        cached: false,
        integrity: next.dist?.integrity,
      };
    }

    /** Map registry-manifest alerts + evolution deltas to uniform Findings. */
    static registryIntelToFindings(res: RegistryIntelResult): Finding[] {
      const out: Finding[] = [];
      const emit = (alert: RegistryManifestAlert | RegistryManifestDeltaAlert) => {
        out.push({
          type: alert.type,
          _file: 'package.json',
          _fullPath: 'package.json',
          line_number: 0,
          riskLevel: alert.riskLevel,
          severity: alert.severity === 'WARNING' ? 'MEDIUM' : alert.severity,
          description: alert.message,
          snippet: (alert.evidence || alert.message).substring(0, 150),
          origin: 'registry_intelligence',
          analysis_type: alert.type.startsWith('EVOLUTION_') ? 'delta' : 'heuristic',
          category: alert.category || 'supply_chain',
          metadata: {
            package: res.name,
            version: res.version,
            previousVersion: res.previousVersion,
            script: alert.script,
            publishedAt: res.deltas.find((d) => d.publishedAt)?.publishedAt,
            supplyChainType: 'registry_manifest',
            registryCached: res.cached,
          },
        });
      };
      for (const a of res.alerts) emit(a);
      for (const d of res.deltas) emit(d);
      return out;
    }

    /**
     * Applies the full Sentinel engine (ConfidenceScorer + TriggerLevels + ScoringEngine)
     * against a patch string for a given file.
     */
    /**
     * Contextual DOM_XSS classifier: determines if an innerHTML assignment
     * uses dynamic user input (HIGH/CRITICAL) or a static literal (LOW/INFO).
     */
    static classifyDomXss(code: string): { riskLevel: number; severity: string; description: string; reason: string } {
        const trimmed = code.trim();

        // Dynamic indicators: variables, function calls, user input, API data
        const dynamicPatterns = [
            /innerHTML\s*=\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*[;+]/,       // variable assignment
            /innerHTML\s*=\s*.*\$\{/,                                  // template literal with interpolation
            /innerHTML\s*=\s*.*\+\s*[a-zA-Z_$]/,                      // string concatenation with variable
            /innerHTML\s*=\s*.*\.(?:value|textContent|innerText|response|data|result|body|text)\b/, // user/API data
            /innerHTML\s*=\s*(?:await\s+)?(?:fetch|axios|get|post)\b/, // direct network response
            /innerHTML\s*=\s*.*(?:document\.(?:getElementById|querySelector)|window\.|location\.)/, // DOM reads
            /outerHTML\s*=/,                                            // outerHTML is almost always dangerous
            /document\.write/,                                          // document.write is always dangerous
        ];

        for (const pattern of dynamicPatterns) {
            if (pattern.test(trimmed)) {
                return {
                    riskLevel: 8,
                    severity: 'HIGH',
                    description: 'Dynamic DOM injection with external/variable data — high XSS exploitability.',
                    reason: 'Dynamic data source detected in innerHTML assignment. User input, API response, or variable interpolation present.'
                };
            }
        }

        // Static literal indicators: hardcoded HTML strings, UI loaders, templates
        const staticPatterns = [
            /innerHTML\s*=\s*['"`]<[^$]*['"`]\s*;?\s*$/,              // simple quoted HTML literal
            /innerHTML\s*=\s*`[^$]*`\s*;?\s*$/,                       // template literal WITHOUT interpolation
        ];

        for (const pattern of staticPatterns) {
            if (pattern.test(trimmed)) {
                return {
                    riskLevel: 2,
                    severity: 'INFO',
                    description: 'Static literal DOM assignment — minimal XSS risk.',
                    reason: 'Static literal assignment detected — low exploitability. No user input or dynamic data flows into innerHTML.'
                };
            }
        }

        // Ambiguous: can't determine context, default to medium
        return {
            riskLevel: 5,
            severity: 'MEDIUM',
            description: 'DOM injection detected — context unclear. Manual review recommended.',
            reason: 'Unable to determine data source statically. Could be safe or exploitable depending on runtime context.'
        };
    }

    /**
     * Contextual analysis for OS command execution.
     * Distinguishes between benign capabilities and malicious abuse.
     */
    static classifyOsCommand(code: string): { type: string; riskLevel: number; severity: string; description: string; reason: string } {
        // High risk: dynamic concatenation, user input, shell: true
        if (code.includes('+') || code.includes('`${') || code.match(/req\.|res\.|input|body|query|params/i) || code.includes('shell: true')) {
            return {
                type: 'OS_COMMAND_EXECUTION',
                riskLevel: 9,
                severity: 'HIGH',
                description: 'OS command execution call detected in diff.',
                reason: 'Dynamic concatenation or unsafe input interpolation detected in system call.'
            };
        }
        
        // Low risk: static execution with benign arguments (e.g., spawn('node', ['-v']))
        return {
            type: 'OS_PROCESS_INVOCATION',
            riskLevel: 2,
            severity: 'LOW',
            description: 'Static OS command execution (capability only).',
            reason: 'Static system call execution. No unsafe input interpolation detected. Likely benign.'
        };
    }

    /**
     * Extracts the local file a lifecycle script executes, e.g. `node scripts/x.js`.
     * Returns null for inline commands (node -e, npm run, curl|bash handled elsewhere).
     */
    static extractLocalScriptTarget(script: string): string | null {
        const m = script.match(/(?:^|[;&\s])(?:node|nodejs)(?:\s+--[\w-]+)*\s+([\w./\\-]+\.(?:js|ts|mjs|cjs))\b/);
        return m ? m[1].replace(/^\.\//, '') : null;
    }

    /** Path normalization for cross-file correlation (backslash → slash, strip ./). */
    static normalizeScriptPath(p: string): string {
        return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    }

    /**
     * Recovers file content from a GitHub patch field.
     * - Unified diff (--- / +++ / @@ headers): keep added lines (exact for added files).
     * - Already-raw content (test fixtures, single-line files): return verbatim.
     * Returns null when nothing usable can be recovered.
     */
    static patchToContent(patch?: string): string | null {
        if (!patch) return null;
        const trimmed = patch.replace(/^\s+|\s+$/g, '');
        if (!trimmed) return null;
        const isUnifiedDiff = (/^---\s/m.test(patch) && /^\+\+\+\s/m.test(patch)) || /^@@\s/m.test(patch);
        if (!isUnifiedDiff) return patch;
        const lines = patch.split('\n')
            .filter(l => l.startsWith('+') && !l.startsWith('+++'))
            .map(l => l.substring(1));
        return lines.length > 0 ? lines.join('\n') : null;
    }

    /**
     * Contextual analysis for Environment Variable access.
     * Distinguishes between configuration reads and secret extraction.
     */
    static classifyEnvAccess(code: string): { riskLevel: number; severity: string; description: string; reason: string } {
        // Known safe framework config patterns — never secrets
        const safePatterns = [
            /NEXT_PUBLIC_/i, /PUBLIC_URL/i, /NODE_ENV/i, /PORT/i, /HOST/i,
            /GEMINI_KEY/i, /OPENAI_KEY/i, /ANTHROPIC_KEY/i, // API provider keys = config, not secrets
            /DATABASE_URL/i, /REDIS_URL/i, /MONGODB_URI/i,   // connection strings = infra config
            /STRIPE_(PUBLIC|SECRET)_KEY/i,                    // Stripe has both, but public is safe
            /JWT_SECRET/i, /SESSION_SECRET/i,                 // Framework secrets, not hardcoded
        ];
        for (const p of safePatterns) {
            if (p.test(code)) {
                return {
                    riskLevel: 2,
                    severity: 'LOW',
                    description: 'Framework configuration variable access — benign.',
                    reason: 'Variable matches known framework/infrastructure config pattern. Not a leaked secret.'
                };
            }
        }

        // High risk: known secret patterns or dynamic indexing
        if (code.match(/TOKEN|SECRET|PASSWORD|CREDENTIALS|AUTH/i) || code.includes('process.env[')) {
            return {
                riskLevel: 5,
                severity: 'MEDIUM',
                description: 'Access to environment variables with secret-like names.',
                reason: 'Environment variable name matches secret nomenclature. Flagged for review but likely framework config.'
            };
        }

        // Low risk: typical framework configuration reads
        return {
            riskLevel: 2,
            severity: 'LOW',
            description: 'Benign environment variable access.',
            reason: 'Accesses common configuration variable. Unlikely to be a secret.'
        };
    }

    /**
     * Checks if a potential hardcoded secret match is actually a false positive
     * (CSS class names, HTML attributes, file paths, common base64 non-secrets).
     */
    static isLikelyFalsePositiveSecret(code: string, match: string): boolean {
        // Common non-secret patterns that trigger base64-like regex
        const falsePositivePatterns = [
            /^[a-zA-Z0-9_-]+$/,                    // simple identifiers
            /className|class=|style=|id=|data-/i,   // HTML/CSS attributes
            /loader|spinner|container|wrapper|section|header|footer|sidebar|modal/i, // UI component names
            /function|return|const|let|var|import|export|require/i, // JS keywords
            /node_modules|dist\/|build\/|src\//,     // file paths
            /sha256|sha512|md5|hmac|hash/i,          // hash function names (not secrets)
            /test|spec|mock|fixture|example|sample/i, // test identifiers
        ];

        for (const pattern of falsePositivePatterns) {
            if (pattern.test(match) || pattern.test(code)) {
                return true;
            }
        }

        // Check entropy: real secrets have high Shannon entropy
        const entropy = PRScannerService.calculateEntropy(match);
        if (entropy < 3.5) return true; // Low entropy = not a secret

        return false;
    }

    /**
     * Shannon entropy calculator for string randomness assessment.
     */
    static calculateEntropy(str: string): number {
        const freq: Record<string, number> = {};
        for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
        let entropy = 0;
        const len = str.length;
        for (const ch in freq) {
            const p = freq[ch] / len;
            entropy -= p * Math.log2(p);
        }
        return entropy;
    }

    static analyzeFilePatch(filename: string, patch: string): Finding[] {
        const findings: Finding[] = [];
        const lines = patch.split('\n');
        let currentLine = 0;

        const isCIFlow = /(^|\/)\.github\/(workflows|actions)\//.test(filename);
        let ciRemoteDownload = false;
        let ciRemoteConfigExec = false;

        // --- Phase 1: Line-level rule matching (fast regex pass) ---
        // DOM_XSS and HARDCODED_SECRET are handled separately with contextual classification
        // OS_COMMAND: require('child_process') is a capability signal, exec/spawn are abuse signals
        const FAST_RULES: Array<{ regex: RegExp; type: string; description: string; riskLevel: number; severity: string }> = [
            { regex: /eval\s*\(|new\s+Function\s*\(/,               type: 'UNSAFE_EVAL',               description: 'Dynamic code execution via eval/Function constructor.',        riskLevel: 9,  severity: 'CRITICAL' },
            { regex: /require\s*\(['"]child_process['"]\)/,          type: 'OS_CAPABILITY_IMPORT',      description: 'child_process module imported — capability signal, not abuse.', riskLevel: 4,  severity: 'MEDIUM'   },
            { regex: /fetch\s*\(|https?\.request|axios\.|got\./,     type: 'OUTBOUND_NETWORK',          description: 'Outbound network call introduced in diff.',                   riskLevel: 5,  severity: 'MEDIUM'   },
            { regex: /require\s*\([^)]*\+/,                          type: 'DYNAMIC_REQUIRE',           description: 'Dynamic require() - potential injection vector.',              riskLevel: 7,  severity: 'HIGH'     },
            { regex: /prototype\s*\[|__proto__|constructor\s*\[/,    type: 'PROTOTYPE_POLLUTION',       description: 'Potential prototype pollution attack vector.',                riskLevel: 8,  severity: 'CRITICAL' },
            { regex: /rm\s+-rf|DROP\s+TABLE|DELETE\s+FROM/i,         type: 'DESTRUCTIVE_COMMAND',       description: 'Potentially destructive command detected.',                   riskLevel: 8,  severity: 'CRITICAL' },
            { regex: /curl\s+[^|]*\|\s*(?:bash|sh)|wget\s+[^|]*\|\s*(?:bash|sh|zsh|node)/i, type: 'SHELL_PIVOT', description: 'Download-and-execute shell pivot pattern detected.',          riskLevel: 10, severity: 'CRITICAL' },
        ];

        // Separate regex for contextual detectors
        const DOM_XSS_REGEX = /innerHTML\s*=|outerHTML\s*=|document\.write/;
        const SECRET_REGEX = /([A-Za-z0-9+/]{40,}={0,2})/;

        lines.forEach((line: string) => {
            if (line.startsWith('@@')) {
                const match = line.match(/\+(\d+)/);
                if (match) currentLine = parseInt(match[1]);
                return;
            }
            if (line.startsWith('+') && !line.startsWith('+++')) {
                const code = line.substring(1);

                // Standard rules (non-contextual)
                FAST_RULES.forEach(rule => {
                    if (rule.regex.test(code)) {
                        findings.push({
                            type: rule.type,
                            _file: filename,
                            _fullPath: filename,
                            line_number: currentLine,
                            riskLevel: rule.riskLevel,
                            severity: rule.severity,
                            description: rule.description,
                            snippet: code.trim().substring(0, 150),
                            origin: 'pr',
                            analysis_type: 'static',
                            metadata: { explainability: { reason: `Pattern match: ${rule.type} detected via static regex analysis.` } },
                        });
                    }
                });

                // Contextual DOM_XSS detection
                if (DOM_XSS_REGEX.test(code)) {
                    const classification = PRScannerService.classifyDomXss(code);
                    findings.push({
                        type: 'DOM_XSS',
                        _file: filename,
                        _fullPath: filename,
                        line_number: currentLine,
                        riskLevel: classification.riskLevel,
                        severity: classification.severity,
                        description: classification.description,
                        snippet: code.trim().substring(0, 150),
                        origin: 'pr',
                        analysis_type: 'contextual',
                        metadata: { explainability: { reason: classification.reason } },
                    });
                }

                // Contextual OS Command detection
                const OS_COMMAND_REGEX = /exec\s*\(|execSync\s*\(|spawn\s*\(|spawnSync\s*\(/;
                if (OS_COMMAND_REGEX.test(code)) {
                    const classification = PRScannerService.classifyOsCommand(code);
                    findings.push({
                        type: classification.type,
                        _file: filename,
                        _fullPath: filename,
                        line_number: currentLine,
                        riskLevel: classification.riskLevel,
                        severity: classification.severity,
                        description: classification.description,
                        snippet: code.trim().substring(0, 150),
                        origin: 'pr',
                        analysis_type: 'contextual',
                        metadata: { explainability: { reason: classification.reason } },
                    });
                }

                // Contextual Env Secret detection
                const ENV_ACCESS_REGEX = /process\.env\.[A-Z_]{4,}/;
                if (ENV_ACCESS_REGEX.test(code)) {
                    const classification = PRScannerService.classifyEnvAccess(code);
                    findings.push({
                        type: 'ENV_SECRET_ACCESS',
                        _file: filename,
                        _fullPath: filename,
                        line_number: currentLine,
                        riskLevel: classification.riskLevel,
                        severity: classification.severity,
                        description: classification.description,
                        snippet: code.trim().substring(0, 150),
                        origin: 'pr',
                        analysis_type: 'contextual',
                        metadata: { explainability: { reason: classification.reason } },
                    });
                }

                // Contextual env secret COLLECTION: Object.entries(process.env).filter(secretNames)
                const ENV_COLLECTION_REGEX = /Object\.(?:entries|values|keys|fromEntries)\s*\(\s*process\.env\s*\)|for\s*\([^)]*in\s*process\.env\s*\)/;
                if (ENV_COLLECTION_REGEX.test(code) && /TOKEN|SECRET|AWS_|GITHUB_|NODE_AUTH|CREDENTIALS|PASSWORD|PRIVATE_KEY|API_KEY/i.test(code)) {
                    findings.push({
                        type: 'ENV_SECRET_ACCESS',
                        _file: filename,
                        _fullPath: filename,
                        line_number: currentLine,
                        riskLevel: 7,
                        severity: 'HIGH',
                        description: 'Environment variable collection filtering for secret-like names (credential harvesting preparation).',
                        snippet: code.trim().substring(0, 150),
                        origin: 'pr',
                        analysis_type: 'contextual',
                        metadata: { explainability: { reason: 'process.env enumeration combined with secret-named keys (AWS/GITHUB/TOKEN) indicates credential harvesting.' } },
                    });
                }

                // CI supply-chain signals: remote download writing a file + config read→exec
                if (isCIFlow) {
                    if (/curl\s+[^|]*\s+-o\b|wget\s+[^|]*\s+-O\b|Invoke-WebRequest|readFileSync\s*\(/.test(code)) ciRemoteDownload = true;
                    if (/readFileSync\s*\([^)]*\)[^;]*(?:forEach|split)[^;]*(?:execSync|exec\s*\()|JSON\.parse\s*\([^)]*\)\s*\.forEach[^;]*(?:execSync|exec\s*\()|execSync\s*\([^)]*readFileSync/.test(code)) ciRemoteConfigExec = true;
                }

                // Contextual hardcoded secret detection (with false-positive filtering)
                const secretMatch = code.match(SECRET_REGEX);
                if (secretMatch) {
                    const candidate = secretMatch[1];
                    if (!PRScannerService.isLikelyFalsePositiveSecret(code, candidate)) {
                        findings.push({
                            type: 'POTENTIAL_HARDCODED_SECRET',
                            _file: filename,
                            _fullPath: filename,
                            line_number: currentLine,
                            riskLevel: 7,
                            severity: 'HIGH',
                            description: 'High-entropy string that may be a hardcoded secret/token.',
                            snippet: code.trim().substring(0, 150),
                            origin: 'pr',
                            analysis_type: 'contextual',
                            metadata: { 
                                explainability: { reason: `Shannon entropy: ${PRScannerService.calculateEntropy(candidate).toFixed(2)} bits/char. String length: ${candidate.length}. Exceeds secret threshold.` },
                                entropy: PRScannerService.calculateEntropy(candidate),
                            },
                        });
                    }
                }

                currentLine++;
            } else if (!line.startsWith('-')) {
                currentLine++;
            }
        });

        // CI remote-config supply-chain correlation: download a remote config, then execute its lines
        if (ciRemoteDownload && ciRemoteConfigExec) {
            findings.push({
                type: 'CI_SUPPLY_CHAIN_EXEC',
                _file: filename,
                _fullPath: filename,
                line_number: 0,
                riskLevel: 9,
                severity: 'CRITICAL',
                description: 'CI workflow downloads a remote configuration and executes its contents (remote-config supply-chain execution).',
                snippet: '',
                origin: 'pr',
                analysis_type: 'contextual',
                metadata: { explainability: { reason: 'A remote fetch writing a file is combined with executing lines read from that file in the same workflow.' } },
            });
        }

        // --- Phase 1.5: AST-level structural analysis for JS/TS files ---
        if (/\.(js|ts|jsx|tsx|mjs|cjs)$/.test(filename)) {
            const addedCode = lines.filter((l: string) => l.startsWith('+') && !l.startsWith('+++')).map((l: string) => l.substring(1)).join('\n');
            try {
                if (addedCode.trim()) {
                    // Build line number mapping: addedCode line N → PR diff line number
                    const prLineNumbers: number[] = [];
                    let scanLine = 0;
                    for (const l of lines) {
                        if (l.startsWith('@@')) {
                            const m = l.match(/\+(\d+)/);
                            if (m) scanLine = parseInt(m[1]);
                            continue;
                        }
                        if (l.startsWith('+') && !l.startsWith('+++')) {
                            prLineNumbers.push(scanLine);
                            scanLine++;
                        } else if (!l.startsWith('-')) {
                            scanLine++;
                        }
                    }
                    const astFindings = analyzeAST(addedCode, filename);
                    for (const af of astFindings) {
                        const prLine = af.line_number !== undefined && af.line_number > 0 && af.line_number <= prLineNumbers.length
                            ? prLineNumbers[af.line_number - 1]
                            : 0;
                        // Skip if Phase 1 already found the same issue on the same line
                        const isDuplicate = findings.some(f => f.type === af.type && f.line_number === prLine && f._file === filename);
                        if (isDuplicate) continue;
                        findings.push({
                            type: af.type,
                            _file: filename,
                            _fullPath: filename,
                            line_number: prLine,
                            riskLevel: af.riskLevel ?? 5,
                            severity: af.severity,
                            description: af.message,
                            snippet: (af.evidence || '').substring(0, 150),
                            origin: 'pr',
                            analysis_type: af.source_engine?.toLowerCase() || 'ast',
                            category: af.context,
                            metadata: af.metadata as Record<string, unknown>,
                        });
                    }
                }
            } catch {
                // AST analysis is best-effort; continue without it
            }

            // --- Phase 1.6: Semantic Normalizer (Intent Classification) ---
            try {
                const intents = normalizeIntent(addedCode);
                for (const intent of intents) {
                    // Dedup: skip if another finding already covers this intent on this file
                    const isDuplicate = findings.some(f =>
                        f.type === 'SEMANTIC_INTENT' &&
                        f._file === filename &&
                        f.metadata?.intentCategory === intent
                    );
                    if (isDuplicate) continue;
                    const severityMap: Record<string, { severity: string; riskLevel: number }> = {
                        DYNAMIC_EXECUTION: { severity: 'HIGH', riskLevel: 8 },
                        NETWORK_CAPABILITY: { severity: 'MEDIUM', riskLevel: 5 },
                        SECRET_ACCESS: { severity: 'CRITICAL', riskLevel: 9 },
                        SYSTEM_TAMPERING: { severity: 'HIGH', riskLevel: 7 },
                        OBFUSCATION_CHAIN: { severity: 'MEDIUM', riskLevel: 5 },
                    };
                    findings.push({
                        type: 'SEMANTIC_INTENT',
                        _file: filename,
                        _fullPath: filename,
                        line_number: 0,
                        riskLevel: 1,
                        severity: 'INFO',
                        description: `Code exhibits ${intent.replace(/_/g, ' ').toLowerCase()} behavior pattern`,
                        snippet: '',
                        origin: 'pr',
                        analysis_type: 'semantic',
                        category: 'internal_signal',
                        metadata: { intentCategory: intent },
                    });
                }
            } catch {
                // Semantic normalization is best-effort; continue without it
            }

            // --- Phase 1.7: Capability Graph (Taint Flow Analysis) ---
            try {
                const capResult = traceCapabilityGraph(addedCode);
                for (const path of capResult.paths) {
                    // Only surface genuinely dangerous chains (SECRET/CREDENTIALS→NETWORK,
                    // SYSTEM/PROTOTYPE→EXECUTION). IMPLICIT→sink chains are too noisy
                    // for legitimate code (fetch calls, etc.) and are internal signals.
                    if (path.severity < 8) continue;
                    const chainId = `${path.origin}→${path.destination}`;
                    const isDuplicate = findings.some(f =>
                        f.type === 'CAPABILITY_CHAIN' &&
                        f._file === filename &&
                        f.metadata?.chainId === chainId
                    );
                    if (isDuplicate) continue;
                    const sev = path.severity >= 10 ? 'CRITICAL' :
                                path.severity >= 7 ? 'HIGH' :
                                path.severity >= 4 ? 'MEDIUM' : 'LOW';
                    const chainLabel = [path.origin, ...path.intermediate, path.destination].join(' → ');
                    findings.push({
                        type: 'CAPABILITY_CHAIN',
                        _file: filename,
                        _fullPath: filename,
                        line_number: 0,
                        riskLevel: path.severity,
                        severity: sev,
                        description: `Capability chain detected: ${chainLabel}`,
                        snippet: path.isHeuristic && path.heuristicReasons
                            ? path.heuristicReasons.map(r => r.signal).join('; ').substring(0, 150)
                            : '',
                        origin: 'pr',
                        analysis_type: 'capability_graph',
                        category: 'capability_chain',
                        metadata: {
                            chainId,
                            origin: path.origin,
                            intermediate: path.intermediate,
                            destination: path.destination,
                            chainSeverity: path.severity,
                            isHeuristic: path.isHeuristic || false,
                        },
                    });
                }
            } catch {
                // Capability graph analysis is best-effort; continue without it
            }

            // --- Phase 1.9: Entropy Detector (Obfuscation Detection) ---
            try {
                const entropyAlerts = detectHighEntropy(addedCode);
                for (const ea of entropyAlerts) {
                    const isDuplicate = findings.some(f =>
                        f.type === 'ENTROPY_CRITICAL' && f._file === filename
                    );
                    if (isDuplicate) continue;
                    findings.push({
                        type: 'ENTROPY_CRITICAL',
                        _file: filename,
                        _fullPath: filename,
                        line_number: 0,
                        riskLevel: 10,
                        severity: 'CRITICAL',
                        description: ea.message,
                        snippet: '',
                        origin: 'pr',
                        analysis_type: 'entropy',
                        category: 'obfuscation',
                        metadata: { entropyType: 'high_entropy' },
                    });
                }
            } catch {
                // Entropy detection is best-effort; continue without it
            }

            // --- Phase 1.10: Unicode Invisible Character Detector ---
            try {
                const unicodeAlerts = detectInvisibleChars(addedCode);
                for (const ua of unicodeAlerts) {
                    const isDuplicate = findings.some(f =>
                        f.type === ua.type && f._file === filename && f.line_number === ua.line
                    );
                    if (isDuplicate) continue;
                    const severity = ua.severity === 'CRITICAL' ? 'CRITICAL' : 'MEDIUM';
                    findings.push({
                        type: ua.type,
                        _file: filename,
                        _fullPath: filename,
                        line_number: ua.line,
                        riskLevel: ua.severity === 'CRITICAL' ? 10 : 4,
                        severity,
                        description: ua.message,
                        snippet: '',
                        origin: 'pr',
                        analysis_type: 'unicode',
                        category: 'obfuscation',
                        metadata: { unicodeType: ua.type },
                    });
                }
            } catch {
                // Unicode detection is best-effort; continue without it
            }
        }

        // --- Phase 2: ConfidenceScorer (Adaptive Behavior Graph) for JS/TS files ---
        const isCode = /\.(js|ts|jsx|tsx|mjs|cjs)$/.test(filename);
        if (isCode) {
            try {
                const scorer = new ConfidenceScorer();
                const orchestrator = new TriggerLevels(scorer);
                const addedCode = lines.filter((l: string) => l.startsWith('+') && !l.startsWith('+++')).map((l: string) => l.substring(1)).join('\n');
                orchestrator.analyze(addedCode, filename);
                const behaviorThreats = scorer.evaluateAll();
                behaviorThreats.forEach((threat: Record<string, unknown>) => {
                    findings.push({
                        type: (threat.ruleName as string) || 'BEHAVIOR_GRAPH',
                        _file: filename,
                        _fullPath: filename,
                        line_number: 0,
                        riskLevel: (threat.riskLevel as number) || 5,
                        severity: (threat.severity as string) || 'MEDIUM',
                        description: (threat.description as string) || 'Behavioral analysis flagged this file.',
                        snippet: (threat.evidence as string || '').substring(0, 150),
                        origin: 'pr',
                        analysis_type: 'heuristic',
                        metadata: threat.intentFingerprint as Record<string, unknown>,
                    });
                });
            } catch {
                // Behavioral analysis is best-effort; continue without it
            }
        }

        // --- Phase 1.8: Coordination Analysis ---
        // Correlates SECRET_ACCESS + NETWORK_CAPABILITY → COORDINATED_NETWORK_EXFIL
        try {
            const hasSecretAccess = findings.some(f =>
                f._file === filename && (
                    f.type === 'SEMANTIC_INTENT' && f.metadata?.intentCategory === 'SECRET_ACCESS'
                )
            ) || findings.some(f =>
                f._file === filename && (
                    f.type?.includes('SECRET') || f.type === 'SECRET_ACCESS' || f.type === 'ENV_ACCESS'
                )
            );
            const hasNetworkCapability = findings.some(f =>
                f._file === filename && (
                    f.type === 'SEMANTIC_INTENT' && f.metadata?.intentCategory === 'NETWORK_CAPABILITY'
                )
            ) || findings.some(f =>
                f._file === filename && (
                    f.type === 'OUTBOUND_NETWORK' || f.type?.includes('NETWORK') || f.type?.includes('FETCH')
                )
            );
            if (hasSecretAccess && hasNetworkCapability) {
                const isDuplicate = findings.some(f => f.type === 'COORDINATED_NETWORK_EXFIL' && f._file === filename);
                if (!isDuplicate) {
                    findings.push({
                        type: 'COORDINATED_NETWORK_EXFIL',
                        _file: filename,
                        _fullPath: filename,
                        line_number: 0,
                        riskLevel: 10,
                        severity: 'CRITICAL',
                        description: 'Detected suspicious coordination between sensitive data access and network exfiltration capabilities.',
                        snippet: '',
                        origin: 'pr',
                        analysis_type: 'correlation',
                        category: 'coordination',
                        metadata: {
                            correlatedIntents: ['SECRET_ACCESS', 'NETWORK_CAPABILITY'],
                        },
                    });
                }
            }
        } catch {
            // Coordination analysis is best-effort; continue without it
        }

        // --- Phase 3: Semantic Deduplication ---
        // Collapse findings with identical rule+file+line+snippet into a single entry
        const deduped: Finding[] = [];
        const seen = new Set<string>();
        for (const f of findings) {
            const key = `${f.type}::${f._file}::${f.line_number}::${f.snippet.substring(0, 60)}`;
            if (!seen.has(key)) {
                seen.add(key);
                deduped.push(f);
            }
        }

        // --- Phase 4: Internal Signal Filter ---
        // Building-block rules (severity 1) and semantic intent signals are
        // internal correlation inputs, not findings to surface. They still fed
        // Phase 1.8 Coordination Analysis and the ConfidenceScorer above.
        const filtered = deduped.filter(f =>
            !f.type.startsWith('building-block-') &&
            f.category !== 'internal_signal'
        );

        return filtered;
    }

    static async scanPR(repoFullName: string, prNumber: number, providerToken?: string) {
        // Performance observability (debug data only — never influences decisions).
        const profiler = new ScanProfiler();

        // 1. Fetch PR metadata
        profiler.start('fetch');
        // The PR object and its file list are independent responses — resolve them
        // in one network round-trip. This is the dominant per-PR cost (~50% wall
        // time when cold), so it is intentionally batched.
        const [prMeta, files]: [{ head?: { sha?: string }; user?: { login?: string }; additions?: number }, PRFile[]] = await Promise.all([
            this.fetchGitHub(`/repos/${repoFullName}/pulls/${prNumber}`, providerToken),
            this.fetchGitHub(`/repos/${repoFullName}/pulls/${prNumber}/files`, providerToken),
        ]);
        if (!prMeta?.head?.sha) {
            throw new Error(`Could not extract head SHA for PR #${prNumber} on ${repoFullName}`);
        }
        const headSha = prMeta.head.sha;
        const authorLogin = prMeta.user?.login || 'unknown';
        const totalAdditions = prMeta.additions || 0;

        // 2. Analyze changed files
        console.log(`[SENTINEL] Scanning PR #${prNumber} on ${repoFullName} @ ${headSha} by ${authorLogin}`);
        
        if (!files || files.length === 0) {
            throw new Error(`No files found in PR #${prNumber}.`);
        }

        console.log(`[SENTINEL] Analyzing ${files.length} changed files...`);
        const engineCoverage = buildEngineCoverage(files);
        profiler.end('fetch');

        // 3. Analyze each file with the full engine
        profiler.start('static_analysis');
        const allFindings: Finding[] = [];
        const fileRisks: number[] = [];

        // Fail-closed bookkeeping: count files that were actually analyzed and
        // mark the scan as DEGRADED when nothing could be analyzed (e.g. a PR
        // whose files carry no unified-diff patches). A degraded scan must never
        // be reported as PASS.
        const analyzedFiles = files.filter(f => f.patch).length;
        const scanDegraded = files.length > 0 && analyzedFiles === 0;

        for (const file of files) {
            if (!file.patch) continue;
            const fileFindings = this.analyzeFilePatch(file.filename, file.patch);
            if (fileFindings.length > 0) {
                allFindings.push(...fileFindings);
                fileRisks.push(ScoringEngine.calculateFileRisk(fileFindings, file.filename));
            }
        }
        profiler.end('static_analysis');

        // 4. Global score via ScoringEngine 
        let globalScore = fileRisks.length > 0 ? ScoringEngine.calculateGlobalScore(fileRisks) : 0;
        
        // CAP: Prevent excessive score inflation for benign utility PRs
        const hasHighOrCritical = allFindings.some(f => f.severity === 'HIGH' || f.severity === 'CRITICAL');
        const hasKillChain = allFindings.some(f => f.type === 'STAGED_KILL_CHAIN');
        
        if (!hasHighOrCritical && !hasKillChain) {
            // Purely LOW/MEDIUM PRs should never exceed a score of 30
            globalScore = Math.min(globalScore, 0.28);
        }

        console.log(`[SENTINEL] Global Risk Score: ${(globalScore * 100).toFixed(1)}`);

        // 5. Final verdict via RiskOrchestrator
        profiler.start('scoring');
        const orchestratorResult = RiskOrchestrator.arbitrate(allFindings, 'balanced', {
            repoId: repoFullName,
            prId: prNumber,
            commitSha: headSha,
            isAuthorized: true,
            fingerprint: `${repoFullName}:${prNumber}`,
            user: 'sentinel-cloud',
            degraded: scanDegraded
        });
        profiler.end('scoring');

        // 6. Semantic deduplication across all files
        const dedupedFindings: Finding[] = [];
        const globalSeen = new Set<string>();
        for (const f of allFindings) {
            const key = `${f.type}::${f._file}::${f.line_number}::${f.snippet.substring(0, 60)}`;
            if (!globalSeen.has(key)) {
                globalSeen.add(key);
                dedupedFindings.push(f);
            }
        }

        // 6.5. Author Behavior Intelligence (Level 3)
        profiler.start('author_baseline');
        const fileNames = files.map(f => f.filename);
        const baseline = await AuthorBaselineAnalyzer.analyze(repoFullName, authorLogin, totalAdditions, fileNames, providerToken);
        if (baseline.isAnomaly) {
            dedupedFindings.push({
                type: 'CONTRIBUTOR_ANOMALY',
                _file: 'AUTHOR_BASELINE',
                _fullPath: 'AUTHOR_BASELINE',
                line_number: 0,
                riskLevel: 7,
                severity: 'HIGH',
                description: 'Author behavioral anomaly detected based on historical PR patterns.',
                snippet: `Anomaly signals: ${baseline.signals.join(', ')}`,
                origin: 'pr',
                analysis_type: 'behavioral',
                category: 'Author Intelligence',
                metadata: {
                    explainability: { reason: 'Significant deviation from author\'s historical baseline (file territory, technology, or PR size).' },
                    ...baseline.details
                }
            });
            // Inflate global orchestrator score if author is anomalous
            orchestratorResult.score = Math.min(1.0, orchestratorResult.score * 1.15);
        }
        profiler.end('author_baseline');

        // 6.6. Multi-file Attack Graph / Kill Chains (Level 4)
        profiler.start('kill_chain');
        const chainFindings = KillChainBuilder.analyze(dedupedFindings);
        if (chainFindings.length > 0) {
            dedupedFindings.push(...chainFindings);
            // Drastically inflate score if a kill chain is assembled
            orchestratorResult.score = Math.min(1.0, orchestratorResult.score * 1.5);
            orchestratorResult.decision = 'BLOCK';
        }
        profiler.end('kill_chain');

        // 6.7. Canonical Score Capping (Unify Orchestrator Output)
        // If no high/critical signals were found and no kill chain was assembled,
        // force the final canonical score down to reflect a BENIGN/LOW risk state.
        const finalHasHighCritical = dedupedFindings.some(f => f.severity === 'HIGH' || f.severity === 'CRITICAL');
        const finalHasKillChain = dedupedFindings.some(f => f.type === 'STAGED_KILL_CHAIN');
        
        if (!finalHasHighCritical && !finalHasKillChain) {
            orchestratorResult.score = Math.min(orchestratorResult.score, 0.28);
            // Fail-closed: never downgrade an UNKNOWN (degraded) verdict to PASS.
            // A clean scan stays PASS; a scan with only LOW/MEDIUM findings is
            // surfaced as REVIEW so it cannot be mistaken for a green check.
            if (orchestratorResult.decision !== 'UNKNOWN') {
                orchestratorResult.decision = dedupedFindings.length > 0 ? 'REVIEW' : 'PASS';
            }
            orchestratorResult.riskBand = RiskOrchestrator.getRiskBand(orchestratorResult.score);
        }

        // 6.8. Supply Chain Analysis (lockfile, .npmrc, lifecycle scripts, typosquatting)
        // Sub-stages (supply_chain.fetch / supply_chain.analyze) are recorded by
        // scanSupplyChain on the shared profiler.
        const supplyChainFindings = await PRScannerService.scanSupplyChain(repoFullName, prNumber, files, providerToken, dedupedFindings, profiler);
        if (supplyChainFindings.length > 0) {
          dedupedFindings.push(...supplyChainFindings);
          const hasCriticalSupplyChain = supplyChainFindings.some(f => f.severity === 'CRITICAL');
          if (hasCriticalSupplyChain) {
            orchestratorResult.score = Math.min(1.0, orchestratorResult.score * 1.35);
            orchestratorResult.decision = 'BLOCK';
          }
        }

        // 6.9. Critical Components Analysis
        profiler.start('analytics');
        const filenames = files.map(f => f.filename);
        const findingTypes = [...new Set(dedupedFindings.map(f => f.type))];
        const codeContents = new Map<string, string>();
        for (const f of files) {
          if (f.patch) codeContents.set(f.filename, f.patch);
        }
        const criticalComponents = classifyCriticalComponents(filenames, findingTypes, codeContents);
        const riskMultiplier = computeCriticalRiskMultiplier(criticalComponents.affected);
        if (criticalComponents.primaryTarget) {
          dedupedFindings.push({
            type: 'CRITICAL_COMPONENT_TARGET',
            _file: criticalComponents.primaryTarget,
            _fullPath: criticalComponents.primaryTarget,
            line_number: 0,
            riskLevel: Math.min(Math.round(riskMultiplier * 4), 10),
            severity: riskMultiplier >= 3 ? 'HIGH' : 'MEDIUM',
            description: `PR modifies sensitive components: ${criticalComponents.affected.map(c => c.name).join(', ')}. Risk multiplier: ${riskMultiplier.toFixed(1)}x.`,
            snippet: `Primary target: ${criticalComponents.primaryTarget}`,
            origin: 'pr',
            analysis_type: 'static',
            metadata: { criticalComponents: criticalComponents.affected, riskMultiplier, explainability: { reason: `Critical component classification matched ${criticalComponents.affected.length} high-risk areas.` } },
          });
        }

        // 6.10. Evidence Graph
        const forensicFindings: ForensicFinding[] = dedupedFindings.map(f => ({
          type: f.type,
          severity: f.severity as ForensicFinding['severity'],
          riskLevel: f.riskLevel,
          message: f.description,
          _file: f._file,
          description: f.description,
          snippet: f.snippet,
          metadata: f.metadata as ForensicFinding['metadata'],
        }));
        const evidenceGraph = buildEvidenceGraph(forensicFindings, filenames, authorLogin);
        const criticalPath = evidenceGraph.findCriticalPath();

        // 6.11. Exploitation Paths
        const exploitationPaths = buildExploitationPaths(forensicFindings);
        if (exploitationPaths.confidence > 0.5) {
          for (const path of exploitationPaths.paths.filter(p => p.feasible)) {
            dedupedFindings.push({
              type: 'EXPLOITATION_PATH',
              _file: 'ANALYSIS',
              _fullPath: 'ANALYSIS',
              line_number: 0,
              riskLevel: path.riskScore,
              severity: path.riskScore >= 8 ? 'CRITICAL' : path.riskScore >= 5 ? 'HIGH' : 'MEDIUM',
              description: `Exploitation path detected: ${path.name} (${path.steps.length} phases, risk ${path.riskScore})`,
              snippet: path.steps.map(s => `${s.phase}: ${s.supportingFindings.join(', ')}`).join(' → '),
              origin: 'pr',
              analysis_type: 'heuristic',
              metadata: { exploitationPath: path, explainability: { reason: `Matched ${path.steps.filter(s => s.supportingFindings.length > 0).length}/${path.steps.length} attack phases.` } },
            });
          }
        }

        for (const hybridPath of exploitationPaths.hybridPaths.filter(h => h.feasible)) {
          dedupedFindings.push({
            type: 'HYBRID_EXPLOITATION_CHAIN',
            _file: 'ANALYSIS',
            _fullPath: 'ANALYSIS',
            line_number: 0,
            riskLevel: hybridPath.riskScore,
            severity: hybridPath.riskScore >= 8 ? 'CRITICAL' : hybridPath.riskScore >= 5 ? 'HIGH' : 'MEDIUM',
            description: `Emergent attack chain: ${hybridPath.name} (risk ${hybridPath.riskScore})`,
            snippet: hybridPath.steps.map(s => `${s.phase}: ${s.supportingFindings.join(', ')}`).join(' → '),
            origin: 'pr',
            analysis_type: 'heuristic',
            metadata: { hybridPath, explainability: { reason: `Discovered emergent chain: ${hybridPath.name}` } },
          });
        }

        const customPath = buildHybridExploitationPath(forensicFindings, evidenceGraph);
        if (customPath.feasible) {
          dedupedFindings.push({
            type: 'CUSTOM_EXPLOITATION_CHAIN',
            _file: 'ANALYSIS',
            _fullPath: 'ANALYSIS',
            line_number: 0,
            riskLevel: customPath.riskScore,
            severity: customPath.riskScore >= 8 ? 'CRITICAL' : customPath.riskScore >= 5 ? 'HIGH' : 'MEDIUM',
            description: `Custom exploitation chain assembled: ${customPath.steps.length} phases`,
            snippet: customPath.steps.map(s => s.phase).join(' → '),
            origin: 'pr',
            analysis_type: 'heuristic',
            metadata: { customPath, explainability: { reason: `Auto-categorized findings into ${customPath.steps.length} execution phases.` } },
          });
        }

        // 6.12. Distributed Risk
        const distributedRisk = computeDistributedRisk(forensicFindings, filenames);
        const giniThreshold = distributedRisk.weightedGiniCoefficient > 0
          ? distributedRisk.weightedGiniCoefficient
          : distributedRisk.giniCoefficient;
        if (distributedRisk.weightedPrimaryTarget && giniThreshold > 0.3) {
          dedupedFindings.push({
            type: 'DISTRIBUTED_RISK_CONCENTRATION',
            _file: 'ANALYSIS',
            _fullPath: 'ANALYSIS',
            line_number: 0,
            riskLevel: Math.min(Math.round(giniThreshold * 10), 10),
            severity: giniThreshold > 0.6 ? 'HIGH' : 'MEDIUM',
            description: `Risk concentrated on ${distributedRisk.weightedPrimaryTarget} (raw Gini: ${distributedRisk.giniCoefficient.toFixed(2)}, weighted Gini: ${distributedRisk.weightedGiniCoefficient.toFixed(2)})`,
            snippet: distributedRisk.weightedConcentration.map(c => `${c.name}: ${c.percentage}%`).join(', '),
            origin: 'pr',
            analysis_type: 'heuristic',
            metadata: { distributedRisk: { giniCoefficient: distributedRisk.giniCoefficient, weightedGiniCoefficient: distributedRisk.weightedGiniCoefficient, primaryTarget: distributedRisk.weightedPrimaryTarget, concentration: distributedRisk.concentration, weightedConcentration: distributedRisk.weightedConcentration }, explainability: { reason: `Weighted Gini ${distributedRisk.weightedGiniCoefficient.toFixed(2)} indicates ${distributedRisk.weightedGiniCoefficient > 0.5 ? 'high' : 'moderate'} risk concentration by severity.` } },
          });
        }

        // 6.13. Uncertainty Analysis
        const uncertainty = analyzeUncertainty([], forensicFindings, findingTypes);
        dedupedFindings.push({
          type: 'UNCERTAINTY_ASSESSMENT',
          _file: 'ANALYSIS',
          _fullPath: 'ANALYSIS',
          line_number: 0,
          riskLevel: uncertainty.entropy > 0.5 ? 5 : 3,
          severity: uncertainty.entropy > 0.6 ? 'MEDIUM' : 'LOW',
          description: `Primary explanation: ${uncertainty.primary.name} (${uncertainty.confidenceLabel} confidence, entropy: ${uncertainty.entropy.toFixed(2)})`,
          snippet: `${uncertainty.primary.name}: ${uncertainty.primary.evidence.join('; ')}`,
          origin: 'pr',
          analysis_type: 'heuristic',
            metadata: { uncertainty, negativeHypotheses: uncertainty.negativeHypotheses, explainability: { reason: `Entropy ${uncertainty.entropy.toFixed(2)} indicates ${uncertainty.entropy > 0.5 ? 'multiple competing explanations' : 'strong consensus'}. Benign alternatives: ${uncertainty.negativeHypotheses.map(h => `${h.name} (${Math.round(h.likelihood * 100)}%)`).join(', ')}.` } },
        });

        // 6.14. Score adjustment from new analytics
        if (riskMultiplier > 1.5) {
          orchestratorResult.score = Math.min(1.0, orchestratorResult.score * (1 + (riskMultiplier - 1) * 0.1));
        }
        if (criticalPath && criticalPath.riskScore >= 8) {
          orchestratorResult.score = Math.min(1.0, orchestratorResult.score * 1.3);
          orchestratorResult.decision = 'BLOCK';
        }
        profiler.end('analytics');

        // Compute content-addressed hash from all patches (for legal reproducibility)
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const crypto = require('crypto');
        const allPatches = files.map(f => f.patch || '').join('\n');
        const contentHash = crypto.createHash('sha256').update(allPatches, 'utf8').digest('hex');

        // 6.15. Sentinel-X shadow run (M1, contract sentinel-x/m1-shadow/v1).
        // M0 remains the sole decision authority. M1 observes the SAME artifact
        // M0 consumed and enriches PRESENTATION-ONLY causal evidence. Its output
        // never feeds scoring/arbitration; failures degrade to SKIPPED.
        profiler.start('m1_shadow');
        const m1ShadowRun: M1ShadowRun = M1ShadowAdapter.run(files, `${repoFullName}#${prNumber}`);
        const m1ShadowEnriched = M1ShadowAdapter.enrich(dedupedFindings, m1ShadowRun);
        profiler.end('m1_shadow');

        // 7. Build the Executive Report for the frontend
        profiler.start('report');
        const report = ExecutiveReportBuilder.build(repoFullName, prNumber, {
            impactScore: orchestratorResult.score * 100,
            reasoningTrace: JSON.stringify(orchestratorResult.rationale),
            provenance: m1ShadowEnriched.findings,
            decision_hash: orchestratorResult.traceId,
            riskBand: orchestratorResult.riskBand,
            decision: orchestratorResult.decision,
            filesAnalyzed: analyzedFiles,
            contentHash,
            engineCoverage,
            m1Shadow: m1ShadowRun,
        });
        profiler.end('report');

        // Evidence Pack (contract: evidence-pack/schema/v1) — stable sealed
        // evidence derived from the observable report. PRESENTATION ONLY.
        const evidencePack = buildEvidencePack({
            repo: repoFullName,
            prNumber,
            engineVersion: SENTINEL_ENGINE_VERSION,
            report,
            m1Shadow: m1ShadowRun,
        });

        // Cloud-V2 P0 (contract: cloud-v2/p0/v1) — closed, verifiable
        // exfiltration evaluation over the SAME artifact. PRESENTATION ONLY:
        // it never feeds scoring, risk bands, arbitration or the decision
        // badge; M0 remains the sole decision authority.
        const cloudV2P0 = evaluateP0({ files });

        // Attach performance profile (debug data — never used for decisions).
        return {
            ...report,
            evidencePack,
            cloudV2: cloudV2P0,
            profile: profiler.result(files.length, dedupedFindings.length),
            m1Shadow: {
                mode: m1ShadowRun.mode,
                skippedReason: m1ShadowRun.skippedReason,
                filesSha256: m1ShadowRun.filesSha256,
                artifactSha256: m1ShadowRun.artifactSha256,
                sourceFiles: m1ShadowRun.sourceFiles,
                verdict: m1ShadowRun.verdict,
                exfilEvidence: m1ShadowRun.exfilEvidence,
                driver: m1ShadowRun.driver,
                input: m1ShadowRun.input,
                attached: m1ShadowEnriched.attached,
            },
        };
    }
}
