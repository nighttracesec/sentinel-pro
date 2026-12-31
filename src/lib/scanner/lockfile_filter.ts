export type AlertSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'WARNING' | 'INFO';

export interface LockfileAlert {
  type: string;
  severity: AlertSeverity;
  riskLevel: number;
  message: string;
  evidence: string;
  /** 'scanner_error' for parse failures — diagnostic, not a security finding. */
  category?: string;
  package?: string;
  score?: number;
}

interface SentinelSpec {
  dependency_risk?: {
    versioning?: {
      unpinned?: { patterns: string[]; weight: number; severity: string };
      floating?: { patterns: string[]; weight: number; severity: string };
    };
    typosquatting?: {
      common_anomalies: string[];
      heuristics: string[];
      weight: number;
      severity: string;
    };
  };
}

const TRUSTED_REGISTRIES = [
  'registry.npmjs.org',
  'registry.yarnpkg.com',
];

const SUSPICIOUS_URL_PATTERNS = [
  /^git\+https?:\/\//i,
  /^git:\/\//i,
  /^file:/i,
  /^github:/i,
  /^bitbucket:/i,
  /^gitlab:/i,
  /^https?:\/\/(?!registry\.npmjs\.org|registry\.yarnpkg\.com)/i,
];

function isTrustedResolved(url: string): boolean {
  if (!url || typeof url !== 'string') return true;
  return TRUSTED_REGISTRIES.some(trusted => url.includes(trusted));
}

function isSuspiciousUrl(url: string): boolean {
  if (!url || typeof url !== 'string') return false;
  return SUSPICIOUS_URL_PATTERNS.some(p => p.test(url));
}

export function analyzeLockfile(
  lockfileContent: string,
  packageJsonContent: string | null = null,
  spec: SentinelSpec = {
    dependency_risk: {
      versioning: {
        unpinned: { patterns: ['latest', '*'], weight: 60, severity: 'HIGH' },
        floating: { patterns: ['^', '~'], weight: 20, severity: 'WARNING' },
      },
      typosquatting: {
        common_anomalies: ['lodasb', 'reaact', 'exprss', 'jquey', 'nodemoon'],
        heuristics: ['contains_space', 'double_underscore'],
        weight: 90,
        severity: 'CRITICAL',
      },
    },
  }
): LockfileAlert[] {
  const alerts: LockfileAlert[] = [];
  let lock: Record<string, unknown>;

  try {
    lock = JSON.parse(lockfileContent) as Record<string, unknown>;
  } catch (e) {
    return [{
      type: 'LOCKFILE_PARSE_ERROR',
      severity: 'MEDIUM',
      riskLevel: 3,
      category: 'scanner_error',
      message: 'No se pudo parsear package-lock.json — posible archivo corrompido o alterado.',
      evidence: (e as Error).message,
    }];
  }

  let declaredDeps = new Set<string>();

  if (packageJsonContent) {
    try {
      const pkg = JSON.parse(packageJsonContent) as Record<string, Record<string, string>>;
      const allDeps: Record<string, string> = {
        ...(pkg.dependencies || {}),
        ...(pkg.devDependencies || {}),
        ...(pkg.optionalDependencies || {}),
        ...(pkg.peerDependencies || {}),
      };
      declaredDeps = new Set(Object.keys(allDeps));

      for (const [depName, depVersion] of Object.entries(allDeps)) {
        let score = 0;
        const reasons: string[] = [];
        let severity: AlertSeverity = 'INFO';

        const versConfig = spec.dependency_risk?.versioning || {};
        const unpinnedConfig = versConfig.unpinned || { patterns: ['latest', '*'], weight: 60, severity: 'HIGH' as const };
        const floatingConfig = versConfig.floating || { patterns: ['^', '~'], weight: 20, severity: 'WARNING' as const };

        if (unpinnedConfig.patterns.some((p: string) => depVersion === p || (depVersion.startsWith(p) && p !== '*'))) {
          score += unpinnedConfig.weight;
          reasons.push('versioning: used unpinned explicit version');
          severity = unpinnedConfig.severity as AlertSeverity;
        } else if (floatingConfig.patterns.some((p: string) => depVersion.startsWith(p))) {
          score += floatingConfig.weight;
          reasons.push('versioning: floating version');
          severity = floatingConfig.severity as AlertSeverity;
        }

        const typoConfig = spec.dependency_risk?.typosquatting || { common_anomalies: [], heuristics: [], weight: 90, severity: 'CRITICAL' };
        const commonTypos: string[] = typoConfig.common_anomalies || [];
        let hasTypo = commonTypos.includes(depName.toLowerCase());

        if (typoConfig.heuristics?.includes('contains_space') && depName.includes(' ')) hasTypo = true;
        if (typoConfig.heuristics?.includes('double_underscore') && depName.includes('__')) hasTypo = true;

        if (hasTypo) {
          score += typoConfig.weight;
          reasons.push('typosquatting: suspicious package name');
          severity = typoConfig.severity as AlertSeverity;
        }

        if (score > 0) {
          alerts.push({
            type: 'DEPENDENCY_RISK_SCORE',
            severity,
            riskLevel: Math.min(Math.round(score / 10), 10),
            message: `Dependency Risk Matrix: ${depName} scored ${score}/100.`,
            evidence: reasons.join(', '),
            package: depName,
            score,
          });
        }
      }
    } catch {
      // ignore package.json parse errors
    }
  }

  const packages = (lock.packages || {}) as Record<string, Record<string, string>>;

  for (const [pkgPath, pkgData] of Object.entries(packages)) {
    const pkgName = pkgPath.replace(/^node_modules\//, '').split('/node_modules/').pop();
    if (!pkgName || pkgPath === '') continue;

    const resolved = pkgData.resolved || '';
    const integrity = pkgData.integrity || '';
    const version = pkgData.version || '';

    if (resolved && !isTrustedResolved(resolved) && !isSuspiciousUrl(resolved)) {
      alerts.push({
        type: 'REGISTRY_POISONING',
        severity: 'CRITICAL',
        riskLevel: 9,
        message: `'${pkgName}@${version}' resuelve desde un registro no oficial.`,
        evidence: `resolved: ${resolved}`,
        package: pkgName,
      });
    }

    if (isSuspiciousUrl(resolved)) {
      alerts.push({
        type: 'DIRECT_URL_IN_LOCKFILE',
        severity: 'CRITICAL',
        riskLevel: 10,
        message: `'${pkgName}@${version}' se carga desde una URL externa directa (vector de dropper).`,
        evidence: `resolved: ${resolved}`,
        package: pkgName,
      });
    }

    if (resolved && resolved.includes('registry.npmjs.org') && !integrity) {
      alerts.push({
        type: 'MISSING_INTEGRITY_HASH',
        severity: 'HIGH',
        riskLevel: 7,
        message: `'${pkgName}@${version}' no tiene hash de integridad (integrity field vacío). Posible manifest swap.`,
        evidence: `Package: ${pkgPath}`,
        package: pkgName,
      });
    }

    const isDirectDep = !pkgPath.includes('/node_modules/', 1) &&
                        pkgPath.startsWith('node_modules/') &&
                        !pkgName.startsWith('@');

    if (isDirectDep && declaredDeps.size > 0 && !declaredDeps.has(pkgName)) {
      alerts.push({
        type: 'PHANTOM_DEPENDENCY',
        severity: 'HIGH',
        riskLevel: 7,
        message: `'${pkgName}@${version}' está en el lockfile pero NO está declarado en package.json. Posible inyección silenciosa.`,
        evidence: `Path en lockfile: ${pkgPath}`,
        package: pkgName,
      });
    }
  }

  const legacyDeps = (lock.dependencies || {}) as Record<string, { resolved?: string }>;
  for (const [name, data] of Object.entries(legacyDeps)) {
    const resolved = data.resolved || '';
    if (isSuspiciousUrl(resolved)) {
      alerts.push({
        type: 'DIRECT_URL_IN_LOCKFILE',
        severity: 'CRITICAL',
        riskLevel: 10,
        message: `(Legacy lock v1) '${name}' se carga desde URL externa directa.`,
        evidence: `resolved: ${resolved}`,
        package: name,
      });
    }
  }

  return alerts;
}

export function analyzePnpmLockfile(content: string): LockfileAlert[] {
  const alerts: LockfileAlert[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();

    if (trimmed.startsWith('tarball:') || trimmed.startsWith('resolution:')) {
      if (SUSPICIOUS_URL_PATTERNS.some(p => p.test(trimmed))) {
        alerts.push({
          type: 'DIRECT_URL_IN_PNPM_LOCKFILE',
          severity: 'CRITICAL',
          riskLevel: 10,
          message: `pnpm-lock.yaml contiene una resolución desde URL externa en línea ${i + 1}.`,
          evidence: trimmed.substring(0, 300),
        });
      }
    }

    if (trimmed.includes('registry:') && !TRUSTED_REGISTRIES.some(r => trimmed.includes(r))) {
      alerts.push({
        type: 'PNPM_REGISTRY_OVERRIDE',
        severity: 'HIGH',
        riskLevel: 8,
        message: 'pnpm-lock.yaml define un registro externo no oficial.',
        evidence: trimmed.substring(0, 300),
      });
    }
  }

  return alerts;
}
