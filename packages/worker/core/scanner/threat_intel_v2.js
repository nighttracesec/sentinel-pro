'use strict';

const THREAT_TYPES = {
  MALWARE: 'MALWARE',
  COMPROMISED_RELEASE: 'COMPROMISED_RELEASE',
  MALICIOUS_LIFECYCLE: 'MALICIOUS_LIFECYCLE',
  TAKEOVER: 'TAKEOVER',
  MALICIOUS_DEPENDENCY: 'MALICIOUS_DEPENDENCY'
};

const SOURCE_TRUST = {
  'npm-advisory': { trust: 1.0, weight: 1.0 },
  'github-advisory': { trust: 0.95, weight: 0.95 },
  'osv': { trust: 0.9, weight: 0.9 },
  'security-research': { trust: 0.8, weight: 0.7 },
  'community': { trust: 0.6, weight: 0.5 }
};

const VALID_THREAT_TYPES = new Set(Object.values(THREAT_TYPES));
const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const SEVERITY_NUM = { CRITICAL: 10, HIGH: 8, MEDIUM: 5, LOW: 3, INFO: 1 };

class ThreatIntel {
  constructor({ clock = null } = {}) {
    this.advisories = [];
    this.matches = [];
    this.evidence = [];
    this._clock = clock;
    this.stats = { totalAdvisories: 0, matchedPackages: 0, uniquePackages: 0, byThreatType: {} };
  }

  query(packageName, version, context) {
    this.matches = [];
    this.evidence = [];
    this.stats = { totalAdvisories: this.advisories.length, matchedPackages: 0, uniquePackages: 0, byThreatType: {} };
    if (!packageName || !version) return this;

    const normalizedPkg = this._normalizePackage(packageName);
    for (const adv of this.advisories) {
      if (!this._matchesPackage(adv, normalizedPkg)) continue;
      if (!this._matchesVersion(adv, version)) continue;
      const match = this._buildMatch(adv, packageName, version, context || {});
      this.matches.push(match);
      this.evidence.push(this._matchToEvidence(match, context || {}));
    }

    this._mergeOverlapping();
    this._computeStats();
    return this;
  }

  loadAdvisories(advisories) {
    this.advisories = [];
    for (const adv of advisories) {
      const n = this._normalizeAdvisory(adv);
      if (n) this.advisories.push(n);
    }
    return this;
  }

  addAdvisory(advisory) {
    const n = this._normalizeAdvisory(advisory);
    if (n) this.advisories.push(n);
    return this;
  }

  getMatches() { return this.matches; }
  getEvidence() { return this.evidence; }
  getSummary() { return Object.assign({}, this.stats); }
  _normalizeAdvisory(adv) {
    if (!adv || typeof adv !== 'object') return null;
    const pkg = adv.package || adv.packageName || adv.name;
    if (!pkg) return null;
    const source = adv.source || 'unknown';
    const trust = this._getTrust(source);
    const severity = this._normalizeSeverity(adv.severity);
    return {
      advisoryId: adv.advisoryId || adv.id || null,
      cve: adv.cve || null,
      package: pkg,
      packageName: this._normalizePackage(pkg),
      affectedRange: adv.affectedRange || adv.range || '*',
      fixedVersion: adv.fixedVersion || adv.patched || null,
      severity: severity,
      severityNum: SEVERITY_NUM[severity] || 5,
      threatType: this._normalizeThreatType(adv.threatType || adv.type),
      source: source,
      trust: trust,
      confidence: Number(adv.confidence != null ? adv.confidence : trust.trust),
      evidence: adv.evidence || adv.description || '',
      publishedAt: adv.publishedAt || adv.published || adv.date || null,
      references: adv.references || [],
      merged: false
    };
  }

  _normalizePackage(name) {
    if (!name || typeof name !== 'string') return '';
    return name.replace(/^@?\//, '').toLowerCase().trim();
  }

  _normalizeThreatType(type) {
    if (!type) return THREAT_TYPES.MALWARE;
    const upper = String(type).toUpperCase().replace(/[\s-]/g, '_');
    if (upper.includes('COMPROMISE')) return THREAT_TYPES.COMPROMISED_RELEASE;
    if (upper.includes('LIFECYCLE')) return THREAT_TYPES.MALICIOUS_LIFECYCLE;
    if (upper.includes('TAKEOVER')) return THREAT_TYPES.TAKEOVER;
    if (upper.includes('DEPENDENCY')) return THREAT_TYPES.MALICIOUS_DEPENDENCY;
    if (upper.includes('MALWARE')) return THREAT_TYPES.MALWARE;
    for (const val of VALID_THREAT_TYPES) {
      if (upper.includes(val)) return val;
    }
    return THREAT_TYPES.MALWARE;
  }

  _normalizeSeverity(sev) {
    const n = String(sev || 'MEDIUM').toUpperCase();
    return VALID_SEVERITIES.includes(n) ? n : 'MEDIUM';
  }

  _getTrust(source) {
    const key = String(source).toLowerCase().replace(/[\s_]/g, '-');
    for (const [src, cfg] of Object.entries(SOURCE_TRUST)) {
      if (key.includes(src)) return cfg;
    }
    return { trust: 0.5, weight: 0.4 };
  }

  _matchesPackage(adv, normalizedPkg) {
    return adv.packageName === normalizedPkg;
  }

  _matchesVersion(adv, version) {
    const range = adv.affectedRange || '*';
    if (range === '*' || range === 'all' || range === '>=0') return true;
    try { return this._semverSatisfies(version, range); }
    catch (e) { return false; }
  }

  _semverSatisfies(version, range) {
    const parts = version.split('.').map(Number);
    const trimmed = range.replace(/^[~^>=<]*\s*/, '');
    const ops = range.match(/^([\^~>=<]+)/);
    const op = ops ? ops[1] : '=';
    const target = trimmed.split('.').map(Number);
    while (parts.length < 3) parts.push(0);
    while (target.length < 3) target.push(0);

    if (op.includes('>=')) return this._cmp(parts, target) >= 0;
    if (op.includes('<=')) return this._cmp(parts, target) <= 0;
    if (op.includes('>') && !op.includes('=')) return this._cmp(parts, target) > 0;
    if (op.includes('<') && !op.includes('=')) return this._cmp(parts, target) < 0;
    if (op.startsWith('^')) return parts[0] === target[0];
    if (op.startsWith('~')) return parts[0] === target[0] && parts[1] === target[1];
    if (op === '=') return this._cmp(parts, target) === 0;
    return this._cmp(parts, target) >= 0;
  }

  _cmp(a, b) {
    for (let i = 0; i < 3; i++) {
      if (a[i] > b[i]) return 1;
      if (a[i] < b[i]) return -1;
    }
    return 0;
  }
  _buildMatch(adv, packageName, version, context) {
    return {
      packageName: packageName,
      version: version,
      advisoryId: adv.advisoryId,
      cve: adv.cve,
      threatType: adv.threatType,
      severity: adv.severity,
      severityNum: adv.severityNum,
      source: adv.source,
      confidence: adv.confidence,
      evidence: adv.evidence,
      affectedRange: adv.affectedRange,
      fixedVersion: adv.fixedVersion,
      publishedAt: adv.publishedAt,
      references: adv.references,
      provenance: {
        provider: adv.source,
        query: 'package:' + packageName + '@' + version,
        retrievedAt: (this._clock ? this._clock() : new Date()).toISOString(),
        advisoryId: adv.advisoryId,
        references: adv.references
      }
    };
  }

  _matchToEvidence(match, context) {
    return {
      channel: 'THREAT_INTEL',
      threatType: match.threatType,
      packageName: match.packageName,
      version: match.version,
      severity: match.severity,
      confidence: match.confidence,
      source: match.source,
      advisoryId: match.advisoryId,
      cve: match.cve,
      evidence: match.evidence,
      provenance: match.provenance,
      publishedAt: match.publishedAt,
      references: match.references,
      fixedVersion: match.fixedVersion,
      affectedRange: match.affectedRange
    };
  }

  _mergeOverlapping() {
    if (this.matches.length < 2) return;

    this.matches.sort((a, b) => {
      const keyA = a.packageName + '|' + a.threatType;
      const keyB = b.packageName + '|' + b.threatType;
      if (keyA !== keyB) return keyA < keyB ? -1 : keyA > keyB ? 1 : 0;
      return (a.source || '').localeCompare(b.source || '');
    });

    const groups = {};
    for (let i = 0; i < this.matches.length; i++) {
      const m = this.matches[i];
      const key = m.packageName + '|' + m.threatType;
      if (!groups[key]) groups[key] = [];
      groups[key].push(i);
    }

    for (const indices of Object.values(groups)) {
      if (indices.length < 2) continue;
      const primary = this.matches[indices[0]];
      for (let j = 1; j < indices.length; j++) {
        const other = this.matches[indices[j]];
        if (other.severityNum > primary.severityNum) {
          primary.severity = other.severity;
          primary.severityNum = other.severityNum;
        }
        const allSources = new Set([primary.source]);
        allSources.add(other.source);
        primary.source = Array.from(allSources).sort().join(',');
        const allIds = new Set([primary.advisoryId, other.advisoryId].filter(Boolean));
        primary.advisoryId = Array.from(allIds).sort().join(',');
        const allRefs = [...(primary.references || []), ...(other.references || [])];
        const uniqueRefs = [...new Set(allRefs)];
        primary.references = uniqueRefs;
        if (other.confidence > primary.confidence) {
          primary.confidence = other.confidence;
        }
        other.merged = true;
        primary.mergedInto = false;
      }
    }

    this.matches = this.matches.filter(m => !m.merged);
    this.evidence = this.matches.map(m => this._matchToEvidence(m, {}));
  }

  _computeStats() {
    this.stats.totalAdvisories = this.advisories.length;
    this.stats.matchedPackages = this.matches.length;
    const unique = new Set(this.matches.map(m => m.packageName));
    this.stats.uniquePackages = unique.size;
    this.stats.byThreatType = {};
    for (const m of this.matches) {
      this.stats.byThreatType[m.threatType] = (this.stats.byThreatType[m.threatType] || 0) + 1;
    }
  }
}

module.exports = { ThreatIntel, THREAT_TYPES, SOURCE_TRUST };
