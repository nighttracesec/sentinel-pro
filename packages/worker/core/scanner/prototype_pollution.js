'use strict';

const SINK_PATTERNS = [
  { pattern: /Object\.assign\s*\(/, type: 'OBJECT_ASSIGN', severity: 'LOW' },
  { pattern: /\w+\s*\[\s*\w+\s*\]\s*=\s*/, type: 'DYNAMIC_PROPERTY_ASSIGN', severity: 'LOW' },
  { pattern: /\.\s*__proto__\s*\[/, type: 'PROTO_ACCESS', severity: 'HIGH' },
  { pattern: /\.\s*constructor\s*\[/, type: 'CONSTRUCTOR_ACCESS', severity: 'HIGH' },
  { pattern: /Object\.defineProperty\s*\(\s*\w+\.prototype/, type: 'PROTOTYPE_DEFINE', severity: 'MEDIUM' },
  { pattern: /Object\.setPrototypeOf\s*\(/, type: 'SET_PROTOTYPE', severity: 'MEDIUM' },
  { pattern: /\w+\s*\.\s*prototype\s*\[\s*/, type: 'PROTOTYPE_INDEXED', severity: 'HIGH' }
];

const USER_CONTROLLED_SOURCES = [
  /req\s*\.\s*body/,
  /req\s*\.\s*params/,
  /req\s*\.\s*query/,
  /req\s*\.\s*headers/,
  /req\s*\.\s*cookies/,
  /req\s*\.\s*session/,
  /process\.env/,
  /argv/,
  /query\s*\(/,
  /params\s*\(/,
  /input\s*\(/,
  /getenv\s*\(/,
  /os\.environ/,
  /request\.form/,
  /request\.POST/,
  /request\.GET/
];

const LEGITIMATE_SOURCES = [
  /['"][a-zA-Z]+['"]\s*,\s*['"][a-zA-Z]+['"]/,
  /{\s*\w+\s*:\s*\d+\s*[},]/,
  /{\s*\w+\s*:\s*['"][a-zA-Z]+['"]/,
  /Object\.assign\s*\(\s*\{\s*\}/,
  /Object\.assign\s*\(\s*\{\s*\w+\s*:\s*(true|false|null|undefined|\d)/,
  /config\s*[,\)]/,
  /options\s*[,\)]/,
  /defaults?\s*[,\)]/,
  /schema\s*\./,
  /schema\.extend/,
  /\.prototype\s*=\s*Object\.create/
];

const CAUSAL_PATH_PATTERNS = [
  /req\s*\.\s*(body|params|query)\s*\[[^\]]{1,100}\]\s*[^;\n]{0,100}Object\.assign/,
  /req\s*\.\s*(body|params|query)\s*\[[^\]]{1,100}\]\s*\[[^\]]{1,100}\]\s*=/,
  /Object\.assign\s*\(\s*\w+\s*,\s*req\s*\.\s*(body|params|query)/,
  /Object\.assign\s*\(\s*\w+\s*,\s*Object\.assign\s*\(\s*\{[^}]*\}\s*,\s*req\s*\.\s*(body|params|query)/,
  /req\s*\.\s*(body|params|query)\s*\.\s*constructor/,
  /req\s*\.\s*(body|params|query)\s*\.\s*__proto__/,
  /\w+\s*\[\s*req\s*\.\s*(body|params|query)\.\w+\s*\]\s*=/
];

class PrototypePollution {
  constructor({ clock = null } = {}) {
    this._clock = clock;
  }

  analyze(filePath, code, findings = []) {
    if (!code || typeof code !== 'string' || (filePath && !/\.(?:js|mjs|cjs|ts|jsx|tsx)$/i.test(filePath))) {
      return {
        channel: 'PROTOTYPE_POLLUTION',
        type: 'PROTOTYPE_POLLUTION',
        sinks: [],
        sources: { userControlled: [], legitimate: [] },
        hasCausalPath: false,
        severity: 'INFO',
        confidence: 0,
        verdict: 'PASS',
        evidence: [],
        provenance: {
          provider: 'prototype-pollution',
          query: 'file:' + filePath,
          analyzedAt: (this._clock ? this._clock() : new Date()).toISOString(),
          sinkCount: 0,
          sourceCount: 0
        }
      };
    }
    const analysisCode = code.length > 128 * 1024 ? code.slice(0, 128 * 1024) : code;
    const sinks = this._detectSinks(analysisCode);
    const sources = this._classifySources(analysisCode);
    const hasCausalPath = this._detectCausalPath(analysisCode) || this._checkFindingsForCausalPath(findings);
    const severity = this._determineSeverity(sinks, sources, hasCausalPath);
    const confidence = this._calculateConfidence(sinks, sources, hasCausalPath);
    const verdict = this._determineVerdict(sinks, sources, hasCausalPath);

    return {
      channel: 'PROTOTYPE_POLLUTION',
      type: 'PROTOTYPE_POLLUTION',
      sinks: sinks,
      sources: sources,
      hasCausalPath: hasCausalPath,
      severity: severity,
      confidence: confidence,
      verdict: verdict,
      evidence: this._buildEvidence(sinks, sources, hasCausalPath),
      provenance: {
        provider: 'prototype-pollution',
        query: 'file:' + filePath,
        analyzedAt: (this._clock ? this._clock() : new Date()).toISOString(),
        sinkCount: sinks.length,
        sourceCount: sources.length
      }
    };
  }

  _detectSinks(code) {
    const sinks = [];
    for (const { pattern, type, severity } of SINK_PATTERNS) {
      const matches = code.match(new RegExp(pattern, 'g'));
      if (matches) {
        sinks.push({ type, count: Math.min(matches.length, 50), severity });
      }
    }
    return sinks;
  }

  _classifySources(code) {
    const userControlled = [];
    const legitimate = [];

    for (const pattern of USER_CONTROLLED_SOURCES) {
      const matches = code.match(new RegExp(pattern, 'g'));
      if (matches) {
        userControlled.push(...matches.slice(0, 20).map(m => ({ match: m, type: 'USER_CONTROLLED' })));
      }
    }

    for (const pattern of LEGITIMATE_SOURCES) {
      const matches = code.match(new RegExp(pattern, 'g'));
      if (matches) {
        legitimate.push(...matches.slice(0, 20).map(m => ({ match: m, type: 'LEGITIMATE' })));
      }
    }

    return { userControlled, legitimate };
  }

  _detectCausalPath(code) {
    for (const pattern of CAUSAL_PATH_PATTERNS) {
      if (pattern.test(code)) return true;
    }
    return false;
  }

  _checkFindingsForCausalPath(findings) {
    return findings.some(f =>
      f.type && f.type.includes('PROTOTYPE_POLLUTION') &&
      f.evidence && /req|body|params|query/.test(f.evidence)
    );
  }

  _determineSeverity(sinks, sources, hasCausalPath) {
    const hasHighSeveritySink = sinks.some(s => s.severity === 'HIGH');
    const hasUserControlled = sources.userControlled.length > 0;

    if (hasCausalPath && hasUserControlled && hasHighSeveritySink) return 'CRITICAL';
    if (hasCausalPath && hasUserControlled) return 'HIGH';
    if (hasUserControlled && hasHighSeveritySink) return 'MEDIUM';
    if (hasHighSeveritySink) return 'MEDIUM';
    if (sinks.length > 0) return 'LOW';
    return 'INFO';
  }

  _calculateConfidence(sinks, sources, hasCausalPath) {
    let confidence = 0;
    if (sinks.length > 0) confidence += 0.3;
    if (sources.userControlled.length > 0) confidence += 0.3;
    if (hasCausalPath) confidence += 0.3;
    if (sinks.length > 2) confidence += 0.1;
    return Math.min(confidence, 1.0);
  }

  _determineVerdict(sinks, sources, hasCausalPath) {
    const hasUserControlled = sources.userControlled.length > 0;

    if (hasCausalPath && hasUserControlled) return 'BLOCK';
    if (hasUserControlled && sinks.length > 0) return 'REVIEW';
    if (sinks.length > 0) return 'PASS';
    return 'PASS';
  }

  _buildEvidence(sinks, sources, hasCausalPath) {
    const evidence = [];
    if (sinks.length > 0) {
      evidence.push({
        channel: 'PROTOTYPE_POLLUTION',
        type: 'MUTATION_SINK',
        sinks: sinks.map(s => s.type),
        total: sinks.length
      });
    }
    if (sources.userControlled.length > 0) {
      evidence.push({
        channel: 'PROTOTYPE_POLLUTION',
        type: 'USER_CONTROLLED_SOURCE',
        sources: sources.userControlled.slice(0, 5).map(s => s.match),
        total: sources.userControlled.length
      });
    }
    if (hasCausalPath) {
      evidence.push({
        channel: 'PROTOTYPE_POLLUTION',
        type: 'CAUSAL_PATH',
        confirmed: true
      });
    }
    return evidence;
  }
}

module.exports = { PrototypePollution };
