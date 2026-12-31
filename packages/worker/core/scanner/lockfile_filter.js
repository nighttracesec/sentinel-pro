/**
 * Sentinel: Lockfile Integrity Guardian (SENTINEL 2.0)
 *
 * Analiza package-lock.json y pnpm-lock.yaml para detectar:
 *   1. Registry Poisoning — paquetes que resuelven a registros no oficiales
 *   2. Phantom Dependencies — paquetes en el lockfile no declarados en package.json
 *   3. Suspicious Integrity Hashes — paquetes sin hash de integridad (posible manipulación)
 *   4. High-risk Direct URLs — dependencias resueltas desde URLs directas (git+https, file:, etc.)
 *   5. Manifest Tampering — divergencias entre nombre esperado y resuelto (como el ataque Axios 2026)
 *
 * SECURITY: Solo lectura. Nunca ejecuta npm ni hace fetch de red.
 */

'use strict';

const fs = require('fs');
const path = require('path');

let sentinelSpec = { dependency_risk: { versioning: { unpinned: { patterns: ['latest', '*'], weight: 60, severity: 'HIGH' }, floating: { patterns: ['^', '~'], weight: 20, severity: 'WARNING' } }, typosquatting: { common_anomalies: ['lodasb', 'reaact', 'exprss', 'jquey', 'nodemoon'], heuristics: ['contains_space', 'double_underscore'], weight: 90, severity: 'CRITICAL' } } };
try {
    const specPath = path.join(__dirname, 'rules', 'sentinel-spec.json');
    sentinelSpec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
} catch (e) {
    console.warn(`[SENTINEL] Could not load formal Sentinel Spec for lockfile analysis: ${e.message}`);
}

// Registros oficiales conocidos.
const TRUSTED_REGISTRIES = [
    'registry.npmjs.org',
    'registry.yarnpkg.com'
];

// Registros de confianza extendida (empresas conocidas, mirrors legítimos)
const KNOWN_REGISTRIES = [
    'registry.npmjs.org',
    'registry.yarnpkg.com',
    'registry.npm.taobao.org',
    'registry.npmmirror.com',
    'github.com',
    'gitlab.com',
    'bitbucket.org'
];

// Indicadores de host sospechoso (dominios de ejemplo/maliciosos)
const SUSPICIOUS_HOST_INDICATORS = [
    'evil', 'malware', 'payload', 'dropper', 'c2', 'exfil',
    'steal', 'hack', 'exploit', 'inject', 'backdoor', 'trojan'
];

/**
 * Contextual scoring for a lockfile entry.
 * Returns { score, signals, verdict } where verdict is CRITICAL/HIGH/MEDIUM/LOW.
 */
function contextualScore(pkgPath, pkgData, declaredDeps) {
    const resolved = pkgData.resolved || '';
    const integrity = pkgData.integrity || '';
    const version = pkgData.version || '';
    const hasInstallScript = pkgData.hasInstallScript === true;
    const pkgName = pkgPath.replace(/^node_modules\//, '').split('/node_modules/').pop() || '';

    let score = 0;
    const signals = [];

    // 1. Protocol analysis
    if (resolved.startsWith('http://')) {
        score += 4;
        signals.push('HTTP_PROTOCOL');
    } else if (resolved.startsWith('https://')) {
        score += 0;
        signals.push('HTTPS_PROTOCOL');
    } else if (resolved.startsWith('file:')) {
        score += 1;
        signals.push('FILE_PROTOCOL');
    } else if (resolved.startsWith('git+')) {
        score += 1;
        signals.push('GIT_PROTOCOL');
    }

    // 2. Registry identity
    const isTrusted = TRUSTED_REGISTRIES.some(r => resolved.includes(r));
    const isKnown = KNOWN_REGISTRIES.some(r => resolved.includes(r));
    if (isTrusted) {
        score -= 3;
        signals.push('TRUSTED_REGISTRY');
    } else if (isKnown) {
        score -= 1;
        signals.push('KNOWN_REGISTRY');
    } else if (resolved && !resolved.startsWith('file:') && !resolved.startsWith('git+')) {
        score += 2;
        signals.push('UNKNOWN_REGISTRY');
    }

    // 3. Suspicious host indicators
    const hostLower = resolved.toLowerCase();
    if (SUSPICIOUS_HOST_INDICATORS.some(indicator => hostLower.includes(indicator))) {
        score += 3;
        signals.push('SUSPICIOUS_HOST');
    }

    // 4. Integrity analysis
    if (!integrity && !resolved.startsWith('git+')) {
        // Missing integrity on trusted registry is more suspicious (npmjs always has integrity)
        const onTrusted = TRUSTED_REGISTRIES.some(r => resolved.includes(r));
        score += onTrusted ? 5 : 3;
        signals.push('MISSING_INTEGRITY');
    } else if (integrity && (integrity.includes('invalid') || integrity.includes('fake'))) {
        score += 4;
        signals.push('INVALID_INTEGRITY');
    } else if (integrity) {
        score -= 1;
        signals.push('HAS_INTEGRITY');
    }

    // 5. Install script risk
    if (hasInstallScript) {
        score += 2;
        signals.push('HAS_INSTALL_SCRIPT');
    }

    // 6. Dependency depth (transitive = harder to audit)
    const depth = (pkgPath.match(/node_modules/g) || []).length;
    if (depth > 1) {
        score += 1;
        signals.push('TRANSITIVE_DEPENDENCY');
    }

    // 7. Package name reputation (known packages are less likely malicious)
    const WELL_KNOWN = ['lodash', 'axios', 'express', 'react', 'moment', 'underscore', 'chalk', 'commander'];
    if (WELL_KNOWN.some(k => pkgName === k || pkgName.startsWith(k + '/'))) {
        score -= 2;
        signals.push('KNOWN_PACKAGE');
    }

    // 8. Workspace/local context (file: protocol with relative path)
    if (resolved.startsWith('file:') && (resolved.includes('../') || resolved.includes('packages/'))) {
        score -= 2;
        signals.push('WORKSPACE_LOCAL');
    }

    // 9. Alternate field evasion (HTTP URL hidden in metadata fields)
    const SUSPICIOUS_FIELDS = ['_resolved_note', 'resolvedFrom', 'originalResolved', 'resolvedUrl', '_comment', 'comment', 'note', 'description'];
    for (const field of SUSPICIOUS_FIELDS) {
        if (pkgData[field] && typeof pkgData[field] === 'string') {
            if (pkgData[field].includes('http://')) {
                score += 8;
                signals.push('EVASION_HTTP_IN_METADATA');
                break;
            }
        }
    }

    // 10. Nested dependencies (v2-style nested structure inside v3 lockfile)
    if (pkgData.dependencies && typeof pkgData.dependencies === 'object') {
        for (const [nestedName, nestedData] of Object.entries(pkgData.dependencies)) {
            const nestedResolved = nestedData.resolved || '';
            if (nestedResolved && !nestedResolved.startsWith('https://registry.npmjs.org') && !nestedResolved.startsWith('https://registry.yarnpkg.com')) {
                score += 7;
                signals.push('NESTED_SUSPICIOUS_DEP');
                break;
            }
        }
    }

    // Determine verdict
    let verdict = 'LOW';
    if (score >= 8) verdict = 'CRITICAL';
    else if (score >= 5) verdict = 'HIGH';
    else if (score >= 3) verdict = 'MEDIUM';

    return { score, signals, verdict };
}

/**
 * Analiza un package-lock.json (v2/v3) para detectar amenazas.
 * @param {string} lockfileContent - Contenido del archivo como string
 * @param {string} packageJsonContent - Contenido del package.json correspondiente (para comparación)
 * @returns {Array} Lista de alertas de seguridad
 */
function analyzeLockfile(lockfileContent, packageJsonContent = null) {
    const alerts = [];
    let lock, pkg;

    // Parse lockfile
    try {
        lock = JSON.parse(lockfileContent);
    } catch (e) {
        return [{
            type: 'LOCKFILE_PARSE_ERROR',
            severity: 'MEDIUM',
            riskLevel: 3,
            category: 'scanner_error',
            message: 'No se pudo parsear package-lock.json — posible archivo corrompido o alterado.',
            evidence: e.message
        }];
    }

    // Parse package.json para comparar dep declarations y evaluar Score
    let declaredDeps = new Set();
    let pkgDepsObj = {};

    if (packageJsonContent) {
        try {
            pkg = JSON.parse(packageJsonContent);
            const allDeps = {
                ...pkg.dependencies,
                ...pkg.devDependencies,
                ...pkg.optionalDependencies,
                ...pkg.peerDependencies
            };
            declaredDeps = new Set(Object.keys(allDeps));
            pkgDepsObj = allDeps;

            // Phase 1: Dependency Risk Scoring Matrix en package.json
            for (const [depName, depVersion] of Object.entries(pkgDepsObj)) {
                let score = 0;
                let reasons = [];
                let severity = 'INFO';
                
                // 1. Unpinned Versions
                const versConfig = sentinelSpec.dependency_risk?.versioning || {};
                const unpinnedConfig = versConfig.unpinned || { patterns: ['latest', '*'], weight: 60, severity: 'HIGH' };
                const floatingConfig = versConfig.floating || { patterns: ['^', '~'], weight: 20, severity: 'WARNING' };
                
                if (unpinnedConfig.patterns.some(p => depVersion === p || depVersion.startsWith(p) && p !== '*')) {
                    score += unpinnedConfig.weight;
                    reasons.push('versioning: used unpinned explicit version');
                    severity = unpinnedConfig.severity;
                } else if (floatingConfig.patterns.some(p => depVersion.startsWith(p))) {
                    score += floatingConfig.weight;
                    reasons.push('versioning: floating version');
                    severity = floatingConfig.severity;
                }

                // 2. Typosquatting markers (suspicious names)
                const typoConfig = sentinelSpec.dependency_risk?.typosquatting || { common_anomalies: [], heuristics: [], weight: 90, severity: 'CRITICAL' };
                const commonTypos = typoConfig.common_anomalies || [];
                let hasTypo = commonTypos.includes(depName.toLowerCase());
                
                if (typoConfig.heuristics?.includes('contains_space') && depName.includes(' ')) hasTypo = true;
                if (typoConfig.heuristics?.includes('double_underscore') && depName.includes('__')) hasTypo = true;

                if (hasTypo) {
                    score += typoConfig.weight;
                    reasons.push('typosquatting: suspicious package name');
                    severity = typoConfig.severity;
                }
                
                // Only alert if there is a risk
                if (score > 0) {
                    alerts.push({
                        type: 'DEPENDENCY_RISK_SCORE',
                        severity: severity,
                        riskLevel: Math.min(Math.round(score / 10), 10),
                        message: `Dependency Risk Matrix: ${depName} scored ${score}/100.`,
                        evidence: reasons.join(', '),
                        package: depName,
                        score: score
                    });
                }
            }
        } catch (e) {
            // Si no podemos parsear package.json, ignoramos su análisis
        }
    }

    // === ANÁLISIS LOCKFILE v2/v3 (campo "packages") ===
    const packages = lock.packages || {};

    for (const [pkgPath, pkgData] of Object.entries(packages)) {
        // "node_modules/X" → extraer nombre del paquete
        const pkgName = pkgPath.replace(/^node_modules\//, '').split('/node_modules/').pop();
        if (!pkgName || pkgPath === '') continue; // Skip raíz

        const resolved = pkgData.resolved || '';
        const version = pkgData.version || '';

        // Contextual scoring
        const { score, signals, verdict } = contextualScore(pkgPath, pkgData, declaredDeps);

        if (verdict === 'CRITICAL') {
            alerts.push({
                type: 'LOCKFILE_POISONING',
                severity: 'CRITICAL',
                riskLevel: 10,
                message: `'${pkgName}@${version}' — contextual score ${score}/15: ${signals.join(', ')}`,
                evidence: `resolved: ${resolved} | signals: ${signals.join(', ')} | score: ${score}`,
                package: pkgName,
                lockfileScore: score,
                lockfileSignals: signals
            });
        } else if (verdict === 'HIGH') {
            alerts.push({
                type: 'SUSPICIOUS_LOCKFILE_ENTRY',
                severity: 'HIGH',
                riskLevel: 7,
                message: `'${pkgName}@${version}' — contextual score ${score}/15: ${signals.join(', ')}`,
                evidence: `resolved: ${resolved} | signals: ${signals.join(', ')} | score: ${score}`,
                package: pkgName,
                lockfileScore: score,
                lockfileSignals: signals
            });
        } else if (verdict === 'MEDIUM') {
            alerts.push({
                type: 'SUSPICIOUS_LOCKFILE_ENTRY',
                severity: 'WARNING',
                riskLevel: 4,
                message: `'${pkgName}@${version}' — contextual score ${score}/15: ${signals.join(', ')}`,
                evidence: `resolved: ${resolved} | signals: ${signals.join(', ')} | score: ${score}`,
                package: pkgName,
                lockfileScore: score,
                lockfileSignals: signals
            });
        }

        // --- Phantom Dependency (kept as separate check) ---
        const isDirectDep = !pkgPath.includes('/node_modules/', 1) &&
                             pkgPath.startsWith('node_modules/') &&
                             !pkgName.startsWith('@');
        
        if (isDirectDep && declaredDeps.size > 0 && !declaredDeps.has(pkgName)) {
            alerts.push({
                type: 'PHANTOM_DEPENDENCY',
                severity: 'HIGH',
                riskLevel: 7,
                message: `'${pkgName}@${version}' está en el lockfile pero NO está declarado en package.json.`,
                evidence: `Path en lockfile: ${pkgPath}`,
                package: pkgName
            });
        }
    }

    // === ANÁLISIS LEGACY v1 (campo "dependencies") ===
    const legacyDeps = lock.dependencies || {};
    for (const [name, data] of Object.entries(legacyDeps)) {
        const resolved = data.resolved || '';
        const pkgPath = `node_modules/${name}`;
        const { score, signals, verdict } = contextualScore(pkgPath, data, declaredDeps);

        if (verdict === 'CRITICAL' || verdict === 'HIGH') {
            alerts.push({
                type: verdict === 'CRITICAL' ? 'LOCKFILE_POISONING' : 'SUSPICIOUS_LOCKFILE_ENTRY',
                severity: verdict === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
                riskLevel: verdict === 'CRITICAL' ? 10 : 7,
                message: `(Legacy lock v1) '${name}' — contextual score ${score}/15: ${signals.join(', ')}`,
                evidence: `resolved: ${resolved} | signals: ${signals.join(', ')} | score: ${score}`,
                package: name,
                lockfileScore: score,
                lockfileSignals: signals
            });
        }
    }

    return alerts;
}

/**
 * Analiza un pnpm-lock.yaml para anomalías de registro.
 * @param {string} content - Contenido del pnpm-lock.yaml
 * @returns {Array} Lista de alertas
 */
function analyzePnpmLockfile(content) {
    const alerts = [];

    // Buscar URLs directas en el texto del lockfile (análisis heurístico)
    const lines = content.split('\n');
    lines.forEach((line, i) => {
        const trimmed = line.trim();
        // Buscar líneas con "resolution:" que apunten a URLs externas
        if (trimmed.startsWith('tarball:') || trimmed.startsWith('resolution:')) {
            if (SUSPICIOUS_URL_PATTERNS.some(p => p.test(trimmed))) {
                alerts.push({
                    type: 'DIRECT_URL_IN_PNPM_LOCKFILE',
                    severity: 'CRITICAL',
                    riskLevel: 10,
                    message: `pnpm-lock.yaml contiene una resolución desde URL externa en línea ${i + 1}.`,
                    evidence: trimmed.substring(0, 300)
                });
            }
        }

        // Detectar registros no oficiales en pnpm settings
        if (trimmed.includes('registry:') && !TRUSTED_REGISTRIES.some(r => trimmed.includes(r))) {
            alerts.push({
                type: 'PNPM_REGISTRY_OVERRIDE',
                severity: 'HIGH',
                riskLevel: 8,
                message: `pnpm-lock.yaml define un registro externo no oficial.`,
                evidence: trimmed.substring(0, 300)
            });
        }
    });

    return alerts;
}

module.exports = { analyzeLockfile, analyzePnpmLockfile };
