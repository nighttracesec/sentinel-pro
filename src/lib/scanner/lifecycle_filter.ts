export interface LifecycleAlert {
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'WARNING' | 'INFO';
  riskLevel: number;
  message: string;
  evidence?: string;
  /** 'scanner_error' for parse failures — diagnostic, not a security finding. */
  category?: string;
  script?: string;
  package?: string;
  author?: string;
  impact?: string;
  remediation?: string;
  depth?: number;
}

interface AuthorMeta {
  username?: string;
  ageDays?: number;
  isNew?: boolean;
}

export const DANGEROUS_COMMANDS = [
  'curl', 'wget', 'eval', 'sh', 'bash', 'node -e', 'fetch',
  'python', 'perl', 'ruby', 'nc', 'netcat', 'powershell', 'pwsh',
  'cmd.exe', '/bin/sh', 'chmod +x', 'rm -rf /',
];

const SENSITIVE_SCRIPTS = [
  'preinstall', 'postinstall', 'install',
  'prepublish', 'postpublish', 'preprepare', 'prepare',
  'postcheckout', 'postmerge', 'prepush',
];

function base64Decode(str: string): string {
  if (typeof atob !== 'undefined') {
    return atob(str);
  }
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(str, 'base64').toString('utf8');
  }
  return str;
}

export function normalizeScript(script: string): { normalized: string; detectionEvidence: string[] } {
  if (typeof script !== 'string') return { normalized: '', detectionEvidence: [] };
  let normalized = script;
  const detectionEvidence: string[] = [];

  const b64Regex = /([A-Za-z0-9+/]{20,}=*)/g;
  normalized = normalized.replace(b64Regex, (match) => {
    try {
      const decoded = base64Decode(match);
      if (/^[\x20-\x7E\s]+$/.test(decoded) && decoded.length > 5) {
        detectionEvidence.push(`Base64_Detected: ${decoded}`);
        return decoded;
      }
    } catch {}
    return match;
  });

  const hexRegex = /\\x([0-9a-fA-F]{2})/g;
  if (hexRegex.test(normalized)) {
    detectionEvidence.push('Hex_Encoding_Detected');
    normalized = normalized.replace(hexRegex, (_match, hex: string) => {
      return String.fromCharCode(parseInt(hex, 16));
    });
  }

  if (normalized.includes('.reverse().join(') || normalized.includes('split("").reverse()')) {
    detectionEvidence.push('String_Inversion_Logic_Detected');
  }

  return { normalized, detectionEvidence };
}

function calculateRisk(script: string, evidence: string[], authorReputation: AuthorMeta | null = null): number {
  let score = 2;
  const cmd = script.toLowerCase();

  if (DANGEROUS_COMMANDS.some(d => cmd.includes(d))) score += 5;
  if (evidence.length > 0) score += 3;
  if (authorReputation && authorReputation.ageDays !== undefined && authorReputation.ageDays < 30) score += 2;
  if (authorReputation && authorReputation.isNew) score += 2;

  return Math.min(10, score);
}

export function analyzeLifecycleScripts(
  packageJsonContent: string,
  authorMeta: AuthorMeta | null = null
): LifecycleAlert[] {
  let pkg: Record<string, unknown>;

  try {
    pkg = JSON.parse(packageJsonContent) as Record<string, unknown>;
  } catch {
    // Parse failures are diagnostic signals, not threats — a Parser Warning must
    // never outrank real findings (e.g. a dangerous lifecycle script). Capped low.
    return [{ type: 'JSON_ERROR', message: 'Invalid package.json format.', severity: 'MEDIUM', riskLevel: 3, category: 'scanner_error' } as LifecycleAlert];
  }

  const scripts = (pkg.scripts || {}) as Record<string, string>;
  const alerts: LifecycleAlert[] = [];

  SENSITIVE_SCRIPTS.forEach(scriptName => {
    if (scripts[scriptName]) {
      const original = scripts[scriptName];
      const { normalized, detectionEvidence } = normalizeScript(original);
      const risk = calculateRisk(normalized, detectionEvidence, authorMeta);
      const foundDangerous = DANGEROUS_COMMANDS.filter(cmd => normalized.toLowerCase().includes(cmd));

      if (risk >= 7 || foundDangerous.length > 0) {
        alerts.push({
          script: scriptName,
          type: 'MALICIOUS_LIFECYCLE_SCRIPT',
          message: `High-risk script detected in '${scriptName}'.`,
          evidence: `Original: ${original}\nNormalized: ${normalized}\nIndicators: ${detectionEvidence.join(', ') || 'Direct execution'}`,
          riskLevel: risk,
          severity: 'CRITICAL',
          author: authorMeta?.username || 'Unknown',
          impact: 'Remote Code Execution (RCE) automático al instalar dependencias. Puede inyectar malware en los desarrolladores o servidores CI.',
          remediation: 'Auditar o remover el paquete. Si es propio, eliminar el script de lifecycle que descarga código o usar firmas criptográficas.',
        });
      } else if (risk >= 4) {
        alerts.push({
          script: scriptName,
          type: 'SUSPICIOUS_LIFECYCLE_SCRIPT',
          message: `Suspicious lifecycle script '${scriptName}' detected.`,
          evidence: `Normalized: ${normalized}`,
          riskLevel: risk,
          severity: 'WARNING',
          author: authorMeta?.username || 'Unknown',
        });
      }
    }
  });

  const depFields = ['dependencies', 'devDependencies', 'optionalDependencies'];
  depFields.forEach(field => {
    const deps = (pkg[field] || {}) as Record<string, string>;
    Object.entries(deps).forEach(([name, version]) => {
      if (typeof version === 'string' && (version.startsWith('http') || version.startsWith('git'))) {
        alerts.push({
          script: 'dependency',
          type: 'DIRECT_URL_DEPENDENCY',
          message: `Package '${name}' is loaded from a direct URL instead of registry.`,
          evidence: `${name}: ${version}`,
          riskLevel: 8,
          severity: 'CRITICAL',
          author: authorMeta?.username || 'Unknown',
        });
      }
    });
  });

  return alerts;
}

export function analyzeTransitiveDeps(
  lockfileContent: string,
  authorMeta: AuthorMeta | null = null
): LifecycleAlert[] {
  const alerts: LifecycleAlert[] = [];
  let lock: Record<string, unknown>;

  try {
    lock = JSON.parse(lockfileContent) as Record<string, unknown>;
  } catch {
    return [{ type: 'LOCKFILE_PARSE_ERROR', message: 'Could not parse lockfile for transitive analysis.', severity: 'MEDIUM', riskLevel: 3, category: 'scanner_error' } as LifecycleAlert];
  }

  const packages = (lock.packages || {}) as Record<string, Record<string, unknown>>;

  for (const [pkgPath, pkgData] of Object.entries(packages)) {
    if (!pkgPath) continue;

    const pkgName = pkgPath.replace(/^node_modules\//, '').split('/node_modules/').pop();
    const version = (pkgData.version as string) || 'unknown';
    const resolved = (pkgData.resolved as string) || '';

    if (pkgData.scripts) {
      const scriptAlerts = analyzeLifecycleScripts(
        JSON.stringify({ scripts: pkgData.scripts }),
        authorMeta
      );
      scriptAlerts.forEach(a => {
        alerts.push({
          ...a,
          type: `TRANSITIVE_${a.type}` as LifecycleAlert['type'],
          message: `[Dep transitivo] ${pkgName}@${version}: ${a.message}`,
          package: pkgName,
          depth: (pkgPath.match(/node_modules/g) || []).length,
        });
      });
    }

    const GIT_OR_HTTP = /^(git\+https?:\/\/|git:\/\/|file:|github:|bitbucket:|gitlab:|https?:\/\/(?!registry\.npmjs\.org|registry\.yarnpkg\.com))/i;

    if (resolved && GIT_OR_HTTP.test(resolved)) {
      alerts.push({
        type: 'TRANSITIVE_DIRECT_URL_DEP',
        severity: 'CRITICAL',
        riskLevel: 10,
        message: `[Dep transitivo] '${pkgName}@${version}' se resuelve desde URL externa directa (posible dropper en sub-dependencia).`,
        evidence: `resolved: ${resolved}`,
        package: pkgName,
        depth: (pkgPath.match(/node_modules/g) || []).length,
        author: authorMeta?.username || 'Unknown',
      });
    }

    if (!pkgData.integrity && resolved && resolved.includes('registry.npmjs.org')) {
      alerts.push({
        type: 'TRANSITIVE_MISSING_INTEGRITY',
        severity: 'HIGH',
        riskLevel: 7,
        message: `[Dep transitivo] '${pkgName}@${version}' no tiene campo de integridad en el lockfile (posible manifest-swap en sub-dependencia).`,
        evidence: `Package path: ${pkgPath}`,
        package: pkgName,
        depth: (pkgPath.match(/node_modules/g) || []).length,
        impact: 'Pérdida de la garantía de inmutabilidad. Un atacante podría interceptar la red o el registry para entregar un payload malicioso diferente al revisado.',
        remediation: "Ejecutar 'npm install' nuevamente para regenerar el package-lock.json con los hashes de integridad correctos y bloquear las versiones.",
      });
    }
  }

  return alerts;
}
