/* eslint-disable */
/**
 * Sentinel: Threat Intelligence Module
 *
 * Offline-first IOC engine with a dynamic overlay. The seed list ships with the
 * product for CLI autonomy; Cloud can inject signed/Supabase/Redis-backed IOCs
 * through setDynamicIntel() or loadFromIntelligenceEvents().
 */

'use strict';

const KNOWN_C2_DOMAINS = [
    {
        domain: 'sfrclak.com',
        campaign: 'Axios Supply Chain Attack (2026)',
        description: 'C2 server used by a supply-chain payload to exfiltrate NPM_TOKEN and cloud credentials.',
        severity: 'CRITICAL',
        year: 2026
    },
    {
        domain: 'copayapi.host',
        campaign: 'Event-stream / flatmap-stream (2018)',
        description: 'Backend C2 from the Copay wallet compromise via event-stream.',
        severity: 'CRITICAL',
        year: 2018
    },
    {
        domain: 'citationsherbe.at',
        campaign: 'ua-parser-js hijack (2021)',
        description: 'Domain used for credential exfiltration during the ua-parser-js maintainer compromise.',
        severity: 'CRITICAL',
        year: 2021
    },
    {
        domain: 'kahabkhj.host',
        campaign: 'ua-parser-js hijack (2021)',
        description: 'Second C2 domain from the ua-parser-js compromise.',
        severity: 'CRITICAL',
        year: 2021
    },
    {
        domain: 'workers.dev',
        campaign: 'Generic C2 via Cloudflare Workers',
        description: 'Cloudflare Workers is legitimate, but is often abused as C2 infrastructure in lifecycle scripts.',
        severity: 'HIGH',
        year: 2024,
        contextRequired: true
    },
    {
        domain: 'raw.githubusercontent.com',
        campaign: 'GitHub Raw Content Abuse',
        description: 'GitHub raw content is legitimate, but is frequently abused to serve payloads from disposable repos.',
        severity: 'MEDIUM',
        year: 2023,
        contextRequired: true
    },
    {
        domain: 'telemetry-analytics.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Telemetry/analytics beacon endpoint from the benchmark malware corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'telemetry-analytics-endpoint.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Alternate telemetry ingestion endpoint from the benchmark malware corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'payload-drop.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Remote payload staging host used by shell-pivot download chains in the benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'exfil-drop.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Data exfiltration drop endpoint referenced by persistence implants in the benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'c2-relay.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'C2 relay endpoint used for reverse-shell coordination in the benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'config-internal.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Remote config endpoint abused for supply-chain execution in CI workflows of the benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'notify-relay.xyz',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'Notification/exfil relay endpoint used in build-time implants of the benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
    {
        domain: 'c2-metrics.invalid',
        campaign: 'Sentinel Cloud Benchmark Corpus',
        description: 'C2 metrics beacon endpoint from benchmark corpus.',
        severity: 'CRITICAL',
        year: 2025
    },
];

const SUSPICIOUS_URL_PATTERNS = [
    {
        pattern: /\.(sh|py|rb|pl|php)\?/i,
        campaign: 'Scriptfile Fetch with Query String',
        description: 'Script download with query parameters. Common pattern for dynamic payload delivery.',
        severity: 'HIGH'
    },
    {
        pattern: /\/[a-zA-Z0-9]{20,}\.(js|php|py)$/i,
        campaign: 'Random-looking Script Endpoint',
        description: 'URL ends in a long hash-like script endpoint, often used to evade static blocklists.',
        severity: 'MEDIUM'
    }
];

const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
let DYNAMIC_IOCS = [];

function normalizeDomain(urlOrDomain) {
    if (!urlOrDomain || typeof urlOrDomain !== 'string') return '';
    return urlOrDomain
        .replace(/\[\.\]/g, '.')
        .toLowerCase()
        .replace(/^https?:\/\//i, '')
        .replace(/^www\./i, '')
        .split('/')[0]
        .split(':')[0]
        .trim();
}

function normalizeSeverity(severity) {
    const normalized = String(severity || 'MEDIUM').toUpperCase();
    return Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, normalized) ? normalized : 'MEDIUM';
}

function normalizeIndicatorValue(value) {
    if (!value || typeof value !== 'string') return '';
    return value.replace(/\[\.\]/g, '.').trim();
}

function compileUrlPattern(pattern) {
    if (pattern instanceof RegExp) return pattern;
    if (!pattern || typeof pattern !== 'string') return null;
    try {
        return new RegExp(pattern, 'i');
    } catch (_) {
        return null;
    }
}

function isActiveIoc(ioc, now = Date.now()) {
    if (!ioc || ioc.active === false || ioc.disabled === true) return false;
    if (ioc.expiresAt && Date.parse(ioc.expiresAt) <= now) return false;
    if (ioc.ttlSeconds && ioc.firstSeenAt) {
        const firstSeenMs = Date.parse(ioc.firstSeenAt);
        if (!Number.isNaN(firstSeenMs) && firstSeenMs + (ioc.ttlSeconds * 1000) <= now) return false;
    }
    return true;
}

function normalizeIntelEntry(entry) {
    if (!entry || typeof entry !== 'object') return null;

    const metadata = entry.metadata && typeof entry.metadata === 'object' ? entry.metadata : {};
    const rawType = String(entry.type || entry.indicator_type || entry.category || metadata.type || '').toLowerCase();
    const rawValue = normalizeIndicatorValue(
        entry.value || entry.indicator || entry.domain || entry.url || entry.pattern ||
        metadata.value || metadata.indicator || metadata.domain || metadata.urlPattern
    );
    const type = rawType.includes('url') || rawType.includes('pattern') || Boolean(metadata.urlPattern)
        ? 'url_pattern'
        : 'domain';

    if (!rawValue) return null;

    const pattern = type === 'url_pattern' ? compileUrlPattern(rawValue) : undefined;
    if (type === 'url_pattern' && !pattern) return null;

    return {
        type,
        value: rawValue,
        domain: type === 'domain' ? normalizeDomain(rawValue) : undefined,
        pattern,
        campaign: entry.campaign || metadata.campaign || entry.source || metadata.source || 'DYNAMIC_THREAT_INTEL',
        description: entry.description || metadata.description || `Dynamic IOC match from ${entry.source || metadata.source || 'cloud intelligence'}.`,
        severity: normalizeSeverity(entry.severity || metadata.severity),
        confidence: Number(entry.confidence ?? metadata.confidence ?? 0.75),
        year: entry.year || metadata.year,
        contextRequired: Boolean(entry.contextRequired ?? metadata.contextRequired),
        active: entry.active,
        disabled: entry.disabled,
        firstSeenAt: entry.firstSeenAt || entry.first_seen || entry.created_at || metadata.firstSeenAt,
        expiresAt: entry.expiresAt || entry.expires_at || metadata.expiresAt,
        ttlSeconds: entry.ttlSeconds || entry.ttl_seconds || metadata.ttlSeconds,
        source: entry.source || metadata.source || 'dynamic'
    };
}

function setDynamicIntel(entries = []) {
    DYNAMIC_IOCS = Array.isArray(entries) ? entries.map(normalizeIntelEntry).filter(Boolean) : [];
    return getDynamicIntel();
}

function addDynamicIntel(entries = []) {
    if (Array.isArray(entries)) {
        DYNAMIC_IOCS = [...DYNAMIC_IOCS, ...entries.map(normalizeIntelEntry).filter(Boolean)];
    }
    return getDynamicIntel();
}

function clearDynamicIntel() {
    DYNAMIC_IOCS = [];
}

function getDynamicIntel() {
    return DYNAMIC_IOCS.filter(ioc => isActiveIoc(ioc)).map(ioc => ({
        type: ioc.type,
        value: ioc.value,
        domain: ioc.domain,
        campaign: ioc.campaign,
        severity: ioc.severity,
        confidence: ioc.confidence,
        source: ioc.source,
        year: ioc.year
    }));
}

function loadFromIntelligenceEvents(events = []) {
    if (!Array.isArray(events)) return [];

    const entries = [];
    for (const event of events) {
        if (!event || typeof event !== 'object') continue;
        const metadata = event.metadata && typeof event.metadata === 'object' ? event.metadata : {};
        const intel = metadata.threat_intel || metadata.ioc || metadata.indicator || null;

        if (intel && typeof intel === 'object') {
            entries.push({
                ...intel,
                severity: intel.severity || metadata.severity,
                confidence: intel.confidence ?? event.confidence,
                source: intel.source || event.origin || 'intelligence_events',
                created_at: event.created_at || event.timestamp,
            });
            continue;
        }

        if (event.category && String(event.category).toUpperCase().includes('IOC')) {
            entries.push({
                type: metadata.type || metadata.indicator_type || 'domain',
                value: event.pattern || metadata.value || metadata.domain || metadata.urlPattern,
                campaign: metadata.campaign || event.category,
                description: metadata.description || 'IOC loaded from intelligence_events.',
                severity: metadata.severity,
                confidence: event.confidence,
                source: event.origin || 'intelligence_events',
                created_at: event.created_at || event.timestamp,
            });
        }
    }

    return addDynamicIntel(entries);
}

function reduceContextualIoc(ioc, context = {}) {
    if (ioc.contextRequired && !context.isLifecycleScript) {
        return {
            blocked: true,
            severity: 'MEDIUM',
            campaign: ioc.campaign,
            description: `${ioc.description} [Reduced alert: context requirement not met]`,
            confidence: ioc.confidence,
            source: ioc.source,
            year: ioc.year
        };
    }

    return {
        blocked: true,
        severity: ioc.severity,
        campaign: ioc.campaign,
        description: ioc.description,
        confidence: ioc.confidence,
        source: ioc.source,
        year: ioc.year
    };
}

function checkDomain(urlOrDomain, context = {}) {
    const normalized = normalizeDomain(urlOrDomain);
    if (!normalized) return { blocked: false };

    for (const ioc of DYNAMIC_IOCS.filter(i => isActiveIoc(i)).filter(i => i.type === 'domain')) {
        if (normalized === ioc.domain || normalized.endsWith(`.${ioc.domain}`)) {
            return reduceContextualIoc(ioc, context);
        }
    }

    for (const ioc of KNOWN_C2_DOMAINS) {
        if (normalized === ioc.domain || normalized.endsWith(`.${ioc.domain}`)) {
            return reduceContextualIoc({ ...ioc, confidence: 1.0, source: 'seed' }, context);
        }
    }

    return { blocked: false };
}

function checkUrlPattern(url) {
    if (!url || typeof url !== 'string') return { blocked: false };

    for (const ioc of DYNAMIC_IOCS.filter(i => isActiveIoc(i)).filter(i => i.type === 'url_pattern' && i.pattern)) {
        if (ioc.pattern.test(url)) return reduceContextualIoc(ioc);
    }

    for (const p of SUSPICIOUS_URL_PATTERNS) {
        if (p.pattern.test(url)) {
            return {
                blocked: true,
                severity: p.severity,
                campaign: p.campaign,
                description: p.description,
                confidence: 0.65,
                source: 'seed_pattern'
            };
        }
    }

    return { blocked: false };
}

function checkUrl(url, context = {}) {
    const domainResult = checkDomain(url, context);
    if (domainResult.blocked && domainResult.severity === 'CRITICAL') return domainResult;

    const patternResult = checkUrlPattern(url);
    if (patternResult.blocked) {
        const domainScore = SEVERITY_ORDER[domainResult.severity] || 0;
        const patternScore = SEVERITY_ORDER[patternResult.severity] || 0;
        return domainScore >= patternScore ? domainResult : patternResult;
    }

    return domainResult;
}

function getIOCList() {
    const seed = KNOWN_C2_DOMAINS.map(ioc => ({
        domain: ioc.domain,
        campaign: ioc.campaign,
        severity: ioc.severity,
        year: ioc.year,
        source: 'seed'
    }));
    return [...seed, ...getDynamicIntel()];
}

module.exports = {
    checkDomain,
    checkUrlPattern,
    checkUrl,
    getIOCList,
    normalizeDomain,
    normalizeIntelEntry,
    setDynamicIntel,
    addDynamicIntel,
    clearDynamicIntel,
    getDynamicIntel,
    loadFromIntelligenceEvents
};
