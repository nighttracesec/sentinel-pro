'use strict';

const POPULAR_PACKAGES = new Set([
  'lodash', 'chalk', 'commander', 'react', 'express', 'axios', 'moment',
  'webpack', 'babel', 'typescript', 'eslint', 'prettier', 'jest', 'mocha',
  'underscore', 'async', 'bluebird', 'request', 'debug', 'minimist',
  'mkdirp', 'rimraf', 'glob', 'semver', 'yargs', 'inquirer', 'ora',
  'chalk-template', 'strip-ansi', 'ansi-styles', 'supports-color',
  'has-flag', 'escape-string-regexp', 'function-bind', 'find-up',
  'locate-path', 'p-limit', 'p-locate', 'path-exists', 'pkg-dir',
  'resolve-from', 'import-fresh', 'parent-module', 'call-bind',
  'object-assign', 'is-arrayish', 'error-ex', 'is-callable',
  'is-typedarray', 'typedarray-to-buffer', 'safe-buffer', 'buffer-from',
  'string_decoder', 'process-nextick-args', 'core-util-is', 'inherits',
  'isarray', 'delegates', 'readable-stream', 'string-stream',
  'through2', 'through', 'map-stream', 'vinyl', 'fs-extra',
  'graceful-fs', 'jsonfile', 'universalify', 'fix-json'
]);

const LEVENSHTEIN_THRESHOLD = 2;
const NAMING_PATTERNS = [
  /^@?[a-z]+[-_]?(utils|helper|tools|lib|core|base|common|shared)$/i,
  /^(utils|helper|tools|lib|core|base|common|shared)[-_]?[a-z]+$/i
];

class SupplyChainIdentity {
  constructor({ clock = null, registryData = {} } = {}) {
    this._clock = clock;
    this._registryData = registryData;
  }

  analyze(packageName, version, metadata = {}) {
    const signals = {
      typosquat: this._detectTyposquat(packageName),
      dependencyConfusion: this._detectDependencyConfusion(packageName, metadata),
      namespaceConfusion: this._detectNamespaceConfusion(packageName, metadata),
      publisherChange: this._detectPublisherChange(packageName, metadata),
      packageTakeover: this._detectPackageTakeover(packageName, metadata),
      versionAnomaly: this._detectVersionAnomaly(version, metadata),
      provenance: this._analyzeProvenance(metadata)
    };

    const compositeScore = this._computeScore(signals);
    const severity = this._scoreToSeverity(compositeScore);
    const confidence = this._computeConfidence(signals, metadata);
    const verdict = this._determineVerdict(compositeScore, signals);

    return {
      channel: 'SUPPLY_CHAIN_IDENTITY',
      type: 'SUPPLY_CHAIN_IDENTITY',
      signals: signals,
      compositeScore: compositeScore,
      severity: severity,
      confidence: confidence,
      verdict: verdict,
      provenance: {
        provider: 'supply-chain-identity',
        query: 'package:' + packageName + '@' + version,
        analyzedAt: (this._clock ? this._clock() : new Date()).toISOString()
      }
    };
  }

  _detectTyposquat(packageName) {
    const name = packageName.replace(/^@[^/]+\//, '').toLowerCase();
    let bestDistance = Infinity;
    let bestTarget = null;

    for (const popular of POPULAR_PACKAGES) {
      const dist = this._damerauLevenshtein(name, popular);
      if (dist < bestDistance && dist > 0) {
        bestDistance = dist;
        bestTarget = popular;
      }
    }

    if (bestDistance <= LEVENSHTEIN_THRESHOLD) {
      const method = this._classifyTyposquatMethod(name, bestTarget);
      return {
        detected: true,
        target: bestTarget,
        distance: bestDistance,
        method: method
      };
    }

    return { detected: false, target: null, distance: null, method: null };
  }

  _classifyTyposquatMethod(name, target) {
    if (name.length === target.length + 1) return 'addition';
    if (name.length === target.length - 1) return 'omission';
    if (name.length === target.length) return 'substitution';
    if (name.startsWith(target) || name.endsWith(target)) return 'affix';
    return 'transposition';
  }

  _damerauLevenshtein(a, b) {
    const la = a.length;
    const lb = b.length;
    const d = Array.from({ length: la + 1 }, () => Array(lb + 1).fill(0));

    for (let i = 0; i <= la; i++) d[i][0] = i;
    for (let j = 0; j <= lb; j++) d[0][j] = j;

    for (let i = 1; i <= la; i++) {
      for (let j = 1; j <= lb; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(
          d[i - 1][j] + 1,
          d[i][j - 1] + 1,
          d[i - 1][j - 1] + cost
        );
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + cost);
        }
      }
    }
    return d[la][lb];
  }

  _detectDependencyConfusion(packageName, metadata) {
    const isScoped = packageName.startsWith('@');
    const hasInternalPattern = NAMING_PATTERNS.some(p => p.test(packageName));
    const publicExists = metadata.publicExists || false;
    const internalExists = metadata.internalExists || false;

    if (isScoped && publicExists && !internalExists) {
      return { detected: true, scope: packageName.split('/')[0], publicExists: true };
    }
    if (hasInternalPattern && publicExists) {
      return { detected: true, scope: null, publicExists: true };
    }
    return { detected: false, scope: null, publicExists: false };
  }

  _detectNamespaceConfusion(packageName, metadata) {
    if (packageName.startsWith('@')) {
      const unscoped = packageName.replace(/^@[^/]+\//, '');
      const unscopedExists = metadata.unscopedExists || false;
      if (unscopedExists) {
        return { detected: true, unscoped: unscoped, scoped: packageName };
      }
    } else {
      const scopedVariants = metadata.scopedVariants || [];
      if (scopedVariants.length > 0) {
        return { detected: true, unscoped: packageName, scoped: scopedVariants[0] };
      }
    }
    return { detected: false, unscoped: null, scoped: null };
  }

  _detectPublisherChange(packageName, metadata) {
    const publishers = metadata.publishers || [];
    if (publishers.length < 2) {
      return { detected: false, previousPublisher: null, currentPublisher: null, changeDate: null };
    }

    const current = publishers[publishers.length - 1];
    const previous = publishers[publishers.length - 2];
    const changeDate = current.date || null;

    if (changeDate) {
      const daysSince = this._daysSince(changeDate);
      if (daysSince <= 90) {
        return {
          detected: true,
          previousPublisher: previous.name,
          currentPublisher: current.name,
          changeDate: changeDate
        };
      }
    }

    return { detected: false, previousPublisher: null, currentPublisher: null, changeDate: null };
  }

  _detectPackageTakeover(packageName, metadata) {
    const ownership = metadata.ownership || [];
    if (ownership.length < 2) {
      return { detected: false, previousOwner: null, currentOwner: null, gapDays: null };
    }

    const current = ownership[ownership.length - 1];
    const previous = ownership[ownership.length - 2];
    const gapDays = current.startDate && previous.endDate
      ? this._daysBetween(previous.endDate, current.startDate)
      : null;

    if (current.user !== previous.user) {
      return {
        detected: true,
        previousOwner: previous.user,
        currentOwner: current.user,
        gapDays: gapDays
      };
    }

    return { detected: false, previousOwner: null, currentOwner: null, gapDays: null };
  }

  _detectVersionAnomaly(version, metadata) {
    const versions = metadata.versions || [];
    if (versions.length === 0) return { detected: false, type: null, details: null };

    const current = version;
    const previous = versions[versions.length - 1];

    const currParts = current.replace(/[^0-9.]/g, '').split('.').map(Number);
    const prevParts = (previous || '0.0.0').replace(/[^0-9.]/g, '').split('.').map(Number);

    if (currParts[0] > prevParts[0] + 10) {
      return { detected: true, type: 'MAJOR_JUMP', details: previous + ' → ' + current };
    }
    if (currParts[1] > prevParts[1] + 50) {
      return { detected: true, type: 'MINOR_JUMP', details: previous + ' → ' + current };
    }

    if (/-(alpha|beta|rc|pre|dev)/i.test(current) && !/-(alpha|beta|rc|pre|dev)/i.test(previous || '')) {
      return { detected: true, type: 'PRE_RELEASE_IN_PRODUCTION', details: current };
    }

    return { detected: false, type: null, details: null };
  }

  _analyzeProvenance(metadata) {
    const hasProvenance = !!metadata.provenance;
    const matchedProvenance = metadata.provenanceMatched || false;
    const provenanceSource = metadata.provenanceSource || null;

    return {
      hasProvenance: hasProvenance,
      matchedProvenance: matchedProvenance,
      provenanceSource: provenanceSource
    };
  }

  _computeScore(signals) {
    const WEIGHTS = {
      typosquat: { 0: 0, 1: 0.4, 2: 0.2 },
      dependencyConfusion: 0.5,
      namespaceConfusion: 0.3,
      publisherChange: 0.2,
      packageTakeover: 0.3,
      versionAnomaly: 0.2,
      noProvenance: 0.1,
      mismatchedProvenance: 0.3
    };

    let score = 0;

    if (signals.typosquat.detected) {
      score += WEIGHTS.typosquat[signals.typosquat.distance] || 0.1;
    }
    if (signals.dependencyConfusion.detected) score += WEIGHTS.dependencyConfusion;
    if (signals.namespaceConfusion.detected) score += WEIGHTS.namespaceConfusion;
    if (signals.publisherChange.detected) score += WEIGHTS.publisherChange;
    if (signals.packageTakeover.detected) score += WEIGHTS.packageTakeover;
    if (signals.versionAnomaly.detected) score += WEIGHTS.versionAnomaly;
    if (!signals.provenance.hasProvenance) score += WEIGHTS.noProvenance;
    if (signals.provenance.hasProvenance && !signals.provenance.matchedProvenance) {
      score += WEIGHTS.mismatchedProvenance;
    }

    return Math.min(score, 1.0);
  }

  _scoreToSeverity(score) {
    if (score >= 0.8) return 'CRITICAL';
    if (score >= 0.5) return 'HIGH';
    if (score >= 0.2) return 'MEDIUM';
    return 'LOW';
  }

  _computeConfidence(signals, metadata) {
    let confidence = 0.2;
    const signalCount = Object.values(signals).filter(s => s.detected).length;
    confidence += signalCount * 0.1;
    if (metadata.downloadCount > 1000000) confidence += 0.1;
    if (metadata.publishers && metadata.publishers.length > 1) confidence += 0.05;
    return Math.min(confidence, 1.0);
  }

  _determineVerdict(score, signals) {
    if (score >= 0.8) return 'BLOCK';
    if (score >= 0.2) return 'REVIEW';
    return 'PASS';
  }

  _daysSince(dateStr) {
    const now = this._clock ? this._clock() : new Date();
    const then = new Date(dateStr);
    return Math.floor((now - then) / (1000 * 60 * 60 * 24));
  }

  _daysBetween(date1, date2) {
    return Math.floor((new Date(date2) - new Date(date1)) / (1000 * 60 * 60 * 24));
  }
}

module.exports = { SupplyChainIdentity };
