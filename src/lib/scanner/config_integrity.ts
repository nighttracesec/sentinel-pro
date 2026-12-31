export interface ConfigAlert {
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'WARNING' | 'INFO';
  riskLevel: number;
  message: string;
  evidence: string;
  recommendation?: string;
}

const TRUSTED_REGISTRIES = [
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'npm.pkg.github.com',
];

function isTrustedRegistry(value: string): boolean {
  if (!value) return true;
  return TRUSTED_REGISTRIES.some(trusted => value.includes(trusted));
}

export function analyzeNpmrc(content: string, filename = '.npmrc'): ConfigAlert[] {
  const alerts: ConfigAlert[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    const lineNum = i + 1;

    if (/^registry\s*=/i.test(trimmed)) {
      const val = trimmed.split('=').slice(1).join('=').trim();
      if (!isTrustedRegistry(val)) {
        alerts.push({
          type: 'REGISTRY_OVERRIDE',
          severity: 'CRITICAL',
          riskLevel: 10,
          message: `${filename}:${lineNum} — El registry ha sido redirigido a un servidor externo no oficial.`,
          evidence: trimmed,
          recommendation: 'Verifica si este cambio fue autorizado. Si no, remuévelo y ejecuta npm config set registry https://registry.npmjs.org',
        });
      }
    }

    if (/^(https?-)?proxy\s*=/i.test(trimmed)) {
      alerts.push({
        type: 'PROXY_INJECTION',
        severity: 'HIGH',
        riskLevel: 8,
        message: `${filename}:${lineNum} — Configuración de proxy detectada. Un atacante puede usarlo para interceptar tokens y paquetes.`,
        evidence: trimmed,
        recommendation: 'Solo permite proxies corporativos verificados. Reporta al equipo de seguridad si no lo reconoces.',
      });
    }

    if (/^always-auth\s*=\s*false/i.test(trimmed)) {
      alerts.push({
        type: 'AUTH_BYPASS',
        severity: 'HIGH',
        riskLevel: 7,
        message: `${filename}:${lineNum} — 'always-auth' está desactivado. Esto expone tu cliente a ataques MITM durante la instalación de paquetes.`,
        evidence: trimmed,
        recommendation: 'Establece always-auth=true o elimina esta línea.',
      });
    }

    if (trimmed.includes(':_authToken=') || trimmed.includes(':_password=') || trimmed.includes(':_auth=')) {
      alerts.push({
        type: 'HARDCODED_AUTH_TOKEN',
        severity: 'CRITICAL',
        riskLevel: 9,
        message: `${filename}:${lineNum} — Token de autenticación hardcodeado encontrado. Si este archivo está en el repo, el token está expuesto.`,
        evidence: trimmed.replace(/=.+/, '=***REDACTED***'),
        recommendation: 'Usa variables de entorno (NPM_TOKEN) en lugar de tokens hardcodeados. Agrega .npmrc a .gitignore.',
      });
    }

    if (/^(pre|post)(install|pack|publish|prepare)\s*=/i.test(trimmed)) {
      alerts.push({
        type: 'NPMRC_SCRIPT_HOOK',
        severity: 'CRITICAL',
        riskLevel: 9,
        message: `${filename}:${lineNum} — Script hook detectado en ${filename}. Puede ejecutar código arbitrario en la instalación.`,
        evidence: trimmed,
        recommendation: 'Revisa manualmente si este hook es legítimo. Elimínalo si no reconoces su origen.',
      });
    }

    if (/^@\w+:registry\s*=/i.test(trimmed)) {
      const val = trimmed.split('=').slice(1).join('=').trim();
      if (!isTrustedRegistry(val)) {
        alerts.push({
          type: 'SCOPED_REGISTRY_OVERRIDE',
          severity: 'HIGH',
          riskLevel: 8,
          message: `${filename}:${lineNum} — Un scope de paquete está siendo redirigido a un registro externo no oficial.`,
          evidence: trimmed,
          recommendation: 'Solo acepta registros corporativos conocidos (GitHub Packages, Artifactory). Reporta cualquier dominio desconocido.',
        });
      }
    }
  }

  return alerts;
}

export function analyzeYarnrcYml(content: string, filename = '.yarnrc.yml'): ConfigAlert[] {
  const alerts: ConfigAlert[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const lineNum = i + 1;

    if (/^npmRegistryServer\s*:/i.test(trimmed)) {
      const val = trimmed.split(':').slice(1).join(':').trim();
      if (val && !isTrustedRegistry(val)) {
        alerts.push({
          type: 'YARN_REGISTRY_OVERRIDE',
          severity: 'CRITICAL',
          riskLevel: 10,
          message: `${filename}:${lineNum} — Yarn Berry está configurado para usar un registro externo no oficial.`,
          evidence: trimmed,
          recommendation: 'Verifica el origen de este cambio. Remueve si no está autorizado.',
        });
      }
    }

    if (/^https?Proxy\s*:/i.test(trimmed)) {
      alerts.push({
        type: 'YARN_PROXY_INJECTION',
        severity: 'HIGH',
        riskLevel: 8,
        message: `${filename}:${lineNum} — Configuración de proxy detectada en Yarn Berry.`,
        evidence: trimmed,
      });
    }

    if (/^enableScripts\s*:\s*true/i.test(trimmed)) {
      alerts.push({
        type: 'YARN_SCRIPTS_ENABLED',
        severity: 'MEDIUM',
        riskLevel: 5,
        message: `${filename}:${lineNum} — Los scripts de lifecycle están habilitados explícitamente en Yarn Berry. Verifica que sea intencional.`,
        evidence: trimmed,
      });
    }
  }

  return alerts;
}
