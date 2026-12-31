/**
 * Sentinel: Supply Chain Shield (TypeScript wrapper)
 *
 * Pure supply-chain detection algorithms ported from
 * packages/worker/core/scanner/supply_chain_shield.js — typosquatting,
 * content heuristics, risk scoring, and Docker image trust classification.
 *
 * TrustCache, sandbox workflow generation, and package installation are
 * intentionally excluded (infrastructure / product concerns).
 */

// ─── Levenshtein Distance ────────────────────────────────────────────────────

export function levenshtein(a: string, b: string): number {
    const m: number[][] = [];
    for (let i = 0; i <= b.length; i++) m[i] = [i];
    for (let j = 0; j <= a.length; j++) m[0][j] = j;
    for (let i = 1; i <= b.length; i++) {
        for (let j = 1; j <= a.length; j++) {
            if (b[i - 1] === a[j - 1]) m[i][j] = m[i - 1][j - 1];
            else m[i][j] = Math.min(m[i - 1][j - 1] + 1, m[i][j - 1] + 1, m[i - 1][j] + 1);
        }
    }
    return m[b.length][a.length];
}

// ─── Adapters ────────────────────────────────────────────────────────────────

export interface Adapter {
    id: string;
    aliases: string[];
    protected: string[];
    checkScopeAbuse?: (name: string) => { type: string; target: string } | null;
}

export const NPM_ADAPTER: Adapter = {
    id: 'npm',
    aliases: ['npm', 'yarn', 'pnpm'],
    protected: [
        'axios', 'lodash', 'express', 'react', 'react-dom', 'vue', 'chalk',
        'moment', 'dotenv', 'typescript', 'webpack', 'babel-core', '@babel/core',
        'jest', 'eslint', 'prettier', 'rollup', 'vite', 'next', 'nuxt',
        'socket.io', 'commander', 'inquirer', 'yargs', 'minimist', 'semver',
        'uuid', 'cors', 'helmet', 'passport', 'jsonwebtoken', 'bcrypt'
    ],
    checkScopeAbuse(pkgName) {
        if (pkgName.includes('/')) {
            const bare = pkgName.split('/')[1];
            if (this.protected.includes(bare)) return { type: 'SCOPE_CAMOUFLAGE', target: bare };
        }
        for (const p of this.protected) {
            if (pkgName.startsWith(p + '-') || pkgName.startsWith(p + '_')) {
                return { type: 'EXTENSION_CAMOUFLAGE', target: p };
            }
        }
        return null;
    },
};

export const PIP_ADAPTER: Adapter = {
    id: 'pip',
    aliases: ['pip', 'pip3', 'poetry', 'uv'],
    protected: [
        'requests', 'numpy', 'pandas', 'tensorflow', 'torch', 'flask', 'django',
        'scipy', 'matplotlib', 'boto3', 'pydantic', 'fastapi', 'pytest', 'sqlalchemy',
        'celery', 'redis', 'pillow', 'cryptography', 'paramiko', 'aiohttp',
        'httpx', 'click', 'typer', 'pyyaml', 'toml', 'rich', 'tqdm',
        'scikit-learn', 'keras', 'transformers', 'openai', 'anthropic',
        'langchain', 'uvicorn', 'gunicorn', 'alembic', 'black', 'mypy', 'ruff'
    ],
    checkScopeAbuse(pkgName) {
        const normalized = pkgName.replace(/-/g, '_').toLowerCase();
        for (const p of this.protected) {
            const protNorm = p.replace(/-/g, '_').toLowerCase();
            if (normalized !== protNorm && normalized.startsWith(protNorm + '_')) {
                return { type: 'EXTENSION_CAMOUFLAGE', target: p };
            }
        }
        return null;
    },
};

export const DOCKER_ADAPTER: Adapter = {
    id: 'docker',
    aliases: ['docker'],
    protected: [
        'ubuntu', 'debian', 'alpine', 'centos', 'fedora', 'amazonlinux',
        'nginx', 'httpd', 'caddy', 'traefik',
        'node', 'python', 'ruby', 'golang', 'rust', 'openjdk', 'eclipse-temurin',
        'mysql', 'postgres', 'mariadb', 'mongo', 'redis', 'memcached',
        'elasticsearch', 'kibana', 'logstash',
        'wordpress', 'drupal', 'ghost',
        'jenkins', 'sonarqube', 'grafana',
        'busybox', 'scratch', 'hello-world'
    ],
};

const DOCKER_VERIFIED_ORGS = [
    'bitnami', 'grafana', 'hashicorp', 'datadog', 'newrelic',
    'circleci', 'gitlab', 'atlassian', 'vmware', 'redhat',
    'microsoft', 'google', 'amazon', 'ibm', 'oracle',
    'portainer', 'rancher', 'aquasec', 'snyk'
];

const SUSPICIOUS_BASE_PATTERNS = [
    /^.*miner.*$/i,
    /^.*cryptojack.*$/i,
    /^.*backdoor.*$/i,
    /^.*rootkit.*$/i
];

// ─── Typosquatting ───────────────────────────────────────────────────────────

export function checkTyposquatting(
    adapter: Adapter,
    pkgName: string
): { type: string; target: string; distance?: number } | null {
    const protectedList = adapter.protected || [];
    const base = pkgName.replace(/^@[^/]+\//, '').replace(/[-_.]/g, '').toLowerCase();

    for (const protectedPkg of protectedList) {
        if (pkgName === protectedPkg) continue;
        const target = protectedPkg.replace(/[-_.]/g, '').toLowerCase();
        const distance = levenshtein(base, target);
        // Distance-2 matches only count for longer names (>= 7 chars). Short names
        // like 'flask' reach distance 2 from unrelated words ('black') and generate
        // false positives — exposed by scripts/validation/anchors_test.ts.
        if (distance <= 1 || (distance === 2 && base.length >= 7)) {
            return { type: 'TYPOSQUATTING_ATTEMPT', target: protectedPkg, distance };
        }
    }

    if (adapter.checkScopeAbuse) return adapter.checkScopeAbuse(pkgName);
    return null;
}

// ─── Content Scanning ────────────────────────────────────────────────────────

export interface ContentSignal {
    type: string;
    weight: number;
}

export function scanContent(content: string): ContentSignal[] {
    if (!content || typeof content !== 'string') return [];
    const signals: ContentSignal[] = [];

    if (/["']ax["']\s*\+\s*["']ois["']/.test(content)) signals.push({ type: 'OBFUSCATED_TYPOSQUATTING', weight: 0.90 });
    if (/["']r_q["']|["']p_e["']/.test(content)) signals.push({ type: 'SUSPICIOUS_RENAMING', weight: 0.70 });
    if (/curl.*\|.*sh|exec\(.*curl|spawn\(.*curl/.test(content)) signals.push({ type: 'SHELL_INJECTION', weight: 1.1 });

    const hasExports = /module\.exports|exports\./.test(content);
    const hasDocstrings = /\/\*\*|\/\/\s*@/.test(content);
    const hasStrict = /'use strict'|'use client'/.test(content);

    let confidenceMultiplier = 1.0;
    if (hasExports && (hasDocstrings || hasStrict)) {
        confidenceMultiplier = 0.4;
    }

    return signals.map(s => ({
        ...s,
        weight: s.type !== 'SHELL_INJECTION' ? s.weight * confidenceMultiplier : s.weight,
    }));
}

// ─── Risk Scoring ────────────────────────────────────────────────────────────

export interface RiskProfile {
    block: number;
    suspicious: number;
}

const THRESHOLDS: Record<string, RiskProfile> = {
    strict:   { block: 0.60, suspicious: 0.30 },
    balanced: { block: 0.75, suspicious: 0.40 },
    lenient:  { block: 0.90, suspicious: 0.60 },
};

export interface RiskResult {
    score: number;
    verdict: 'SAFE' | 'SUSPICIOUS' | 'BLOCK';
    confidence: number;
    reasons: string[];
}

export function calcRiskScore(
    typo: { target: string } | null,
    lifecycleFindings: unknown[],
    reputationSignals: unknown[],
    contentSignals: ContentSignal[],
    profile: string = 'strict',
    pkgName: string = 'unknown'
): RiskResult {
    let score = 0;
    const reasons: string[] = [];

    if (typo) {
        score += 0.85;
        reasons.push(`Typosquatting: matches ${typo.target}`);
    }
    if (lifecycleFindings && lifecycleFindings.length > 0) {
        score += 0.40;
        reasons.push(`${lifecycleFindings.length} suspicious lifecycle hooks`);
    }

    if (contentSignals && contentSignals.length > 0) {
        const totalWeight = contentSignals.reduce((acc, s) => acc + s.weight, 0);
        const correlationMultiplier = contentSignals.length > 1 ? 1.5 : 1.0;
        const baseContentScore = (totalWeight / contentSignals.length) * 1.3;
        score += baseContentScore * correlationMultiplier;
        contentSignals.forEach(s => reasons.push(`Content: ${s.type}`));
    }

    const isDevTool = /plugin|loader|bundler|webpack|vite|rollup|test|jest/.test(pkgName.toLowerCase());
    if (isDevTool && score < 1.0) {
        score *= 0.5;
        reasons.push('Package Persona: Development Tool (Risk Discounted)');
    }

    const cfg = THRESHOLDS[profile.toLowerCase()] || THRESHOLDS.strict;

    let verdict: RiskResult['verdict'] = 'SAFE';
    if (score >= cfg.block) verdict = 'BLOCK';
    else if (score >= cfg.suspicious) verdict = 'SUSPICIOUS';

    const confidence = Math.min(1.0, score / (cfg.block * 1.3));

    return {
        score: Math.min(Math.max(score, 0), 1.0),
        verdict,
        confidence: parseFloat(confidence.toFixed(2)),
        reasons: [...new Set(reasons)],
    };
}

// ─── Docker Image Trust Classification ───────────────────────────────────────

export interface DockerImageRef {
    registry: string;
    org: string;
    image: string;
    tag: string | null;
    digest: string | null;
    fullRef: string;
}

export type DockerTier =
    | 'OFFICIAL' | 'VERIFIED' | 'MIMICRY' | 'MALICIOUS_INTENT'
    | 'THIRD_PARTY_REGISTRY' | 'COMMUNITY';

export interface DockerClassification extends DockerImageRef {
    tier: DockerTier;
    pinned: boolean;
}

export function parseImageRef(imageRef: string): DockerImageRef {
    let registry = 'docker.io';
    let digest: string | null = null;
    let tag: string | null = null;
    let remaining = imageRef;

    if (remaining.includes('@sha256:')) {
        const parts = remaining.split('@');
        remaining = parts[0];
        digest = parts[1];
    }

    if (remaining.includes(':') && !remaining.includes('/')) {
        const parts = remaining.split(':');
        remaining = parts[0];
        tag = parts[1];
    } else if (remaining.includes(':')) {
        const lastColon = remaining.lastIndexOf(':');
        const afterColon = remaining.substring(lastColon + 1);
        if (!afterColon.includes('/')) {
            tag = afterColon;
            remaining = remaining.substring(0, lastColon);
        }
    }

    if (!digest && !tag) tag = 'latest';

    const slashParts = remaining.split('/');
    if (slashParts.length >= 2 && (slashParts[0].includes('.') || slashParts[0] === 'localhost')) {
        registry = slashParts.shift() as string;
    }

    const org = slashParts.length > 1 ? slashParts.slice(0, -1).join('/') : 'library';
    const image = slashParts[slashParts.length - 1];

    return { registry, org, image, tag, digest, fullRef: imageRef };
}

export function classifyImage(imageRef: string): DockerClassification {
    const parsed = parseImageRef(imageRef);
    const { registry, org, image } = parsed;
    const isDockerHub = registry === 'docker.io';
    const pinned = !!parsed.digest;

    if (isDockerHub && org === 'library' && DOCKER_ADAPTER.protected.includes(image)) {
        return { ...parsed, tier: 'OFFICIAL', pinned };
    }

    if (isDockerHub && DOCKER_VERIFIED_ORGS.includes(org.toLowerCase())) {
        return { ...parsed, tier: 'VERIFIED', pinned };
    }

    for (const pattern of SUSPICIOUS_BASE_PATTERNS) {
        if (pattern.test(image) || pattern.test(org)) {
            return { ...parsed, tier: 'MALICIOUS_INTENT', pinned };
        }
    }

    if (isDockerHub && org !== 'library' && DOCKER_ADAPTER.protected.includes(image)) {
        return { ...parsed, tier: 'MIMICRY', pinned };
    }

    if (!isDockerHub) {
        return { ...parsed, tier: 'THIRD_PARTY_REGISTRY', pinned };
    }

    return { ...parsed, tier: 'COMMUNITY', pinned };
}

export function getDockerSignals(imageRef: string): { type: string; category: string; description: string; riskLevel: number }[] {
    const c = classifyImage(imageRef);
    const signals: { type: string; category: string; description: string; riskLevel: number }[] = [];

    if (!c.pinned) {
        const severity = c.tag === 'latest' ? 0.45 : 0.25;
        signals.push({
            type: 'BEHAVIOR_SUSPICIOUS',
            category: c.tag === 'latest' ? 'unpinned_latest' : 'unpinned_tag',
            description: c.tag === 'latest'
                ? `Using ':latest' provides no reproducibility or integrity guarantee. Pin to a SHA256 digest.`
                : `Tag '${c.tag}' is mutable and can be overwritten. Pin to @sha256: for immutable references.`,
            riskLevel: severity,
        });
    }

    const tierRisk: Partial<Record<DockerTier, { level: number; desc: string }>> = {
        THIRD_PARTY_REGISTRY: { level: 0.30, desc: `Image from non-Docker-Hub registry '${c.registry}'. Ensure organizational policy permits this source.` },
        COMMUNITY:            { level: 0.45, desc: `Publisher '${c.org}' is not an Official or Verified Docker publisher.` },
        MIMICRY:              { level: 0.90, desc: `Image '${c.org}/${c.image}' appears to impersonate the official '${c.image}' image.` },
        MALICIOUS_INTENT:     { level: 0.95, desc: 'Image name matches known malicious naming patterns.' },
    };

    const risk = tierRisk[c.tier];
    if (risk) {
        signals.push({
            type: risk.level >= 0.85 ? 'INTENT_MALICIOUS' : 'BEHAVIOR_SUSPICIOUS',
            category: c.tier === 'MIMICRY' ? 'image_mimicry' : (c.tier === 'MALICIOUS_INTENT' ? 'malicious_name' : 'unverified_publisher'),
            description: risk.desc,
            riskLevel: risk.level,
        });
    }

    return signals;
}
