'use strict';

/**
 * EvidenceGraph 2.0 — Causal evidence path builder.
 *
 * SOURCE -> PROPAGATOR* -> TRANSFORM* -> BOUNDARY -> SINK
 * Each step must demonstrate connectivity to the next.
 * Cutting any edge must weaken or break the path.
 *
 * Answers: What entered? Where? Via what variables?
 *          What transforms? What boundary crossed? What sink? From what entry?
 *          With what confidence?
 *
 * Frozen v1 (d3d9a8da) is replaced by this.
 * Consumes: CapabilityGraph output, Reachability
 * Part of Sentinel Detection Engine. No product-specific imports.
 */

const SOURCE_CATEGORIES = {
  SECRET:          { specificity: 0.9,  patterns: [/process\.env\b/i, /process\.env\[/, /dotenv/] },
  CREDENTIAL:      { specificity: 0.95, patterns: [/token/i, /api[_-]?key/i, /secret/i, /password/i, /auth[_-]?token/i] },
  BROWSER_DATA:    { specificity: 0.8,  patterns: [/localStorage/, /sessionStorage/, /document\.cookie/] },
  SYSTEM:          { specificity: 0.7,  patterns: [/os\.platform/, /child_process/, /require\(['"]child_process/] },
  FILESYSTEM:      { specificity: 0.6,  patterns: [/fs\./, /readFile/, /readdir/] },
  NETWORK_INPUT:   { specificity: 0.8,  patterns: [/\.on\(['"]data/, /req\.body/, /req\.query/] },
  USER_INPUT:      { specificity: 0.7,  patterns: [/readline/, /prompt/, /stdin/] },
  REMOTE_SOURCE:   { specificity: 0.85, patterns: [/fetch/, /http\.request/, /https\.request/, /axios/, /xmlhttp/i] },
  PROTOTYPE:       { specificity: 0.8,  patterns: [/prototype/, /__proto__/, /constructor/] },
  OBFUSCATED_CODE: { specificity: 0.85, patterns: [/obfuscated/i, /OBFUSCATED/, /payload/, /encoded.*code/i] }
};

const SINK_CATEGORIES = {
  NETWORK:          { specificity: 0.9,  patterns: [/fetch\(/, /axios/, /http\.request/, /https\.request/, /net\.connect/, /\.request\(/, /XMLHttpRequest/] },
  DNS:              { specificity: 0.85, patterns: [/dns\.resolve/, /lookup\(/] },
  EXECUTION:        { specificity: 0.95, patterns: [/child_process/, /\bexec\(/, /\bexecSync\(/, /\bspawn\(/, /\bspawnSync\(/, /\bfork\(/] },
  EVAL:             { specificity: 0.95, patterns: [/\beval\(/, /new Function/] },
  FILESYSTEM_WRITE: { specificity: 0.8,  patterns: [/writeFile/, /writeFileSync/, /appendFile/, /createWriteStream/] },
  DOM_EXFIL:        { specificity: 0.85, patterns: [/innerHTML/, /document\.write/] },
  NATIVE:           { specificity: 0.9,  patterns: [/\.node['"]/, /\.binding/] }
};

const TRANSFORM_CATEGORIES = {
  BASE64:         { certainty: 0.9,  patterns: [/btoa\(/, /Buffer\.from\([^)]*,\s*['"]base64/, /atob\(/, /toBase64/] },
  HEX:            { certainty: 0.85, patterns: [/\.toString\(['"]hex/, /hexEncode/] },
  CHARCODE:       { certainty: 0.85, patterns: [/fromCharCode/, /charCodeAt/] },
  SERIALIZATION:  { certainty: 0.7,  patterns: [/JSON\.stringify/, /JSON\.parse/, /serialize/] },
  ENCODING:       { certainty: 0.8,  patterns: [/encodeURI/, /encodeURIComponent/, /\bescape\(/] },
  CRYPTO:         { certainty: 0.9,  patterns: [/createHash/, /createCipher/, /createCipheriv/] },
  STRING_CONCAT:  { certainty: 0.6,  patterns: [/\+\s*['"]/, /\$\{/] }
};

const BOUNDARY_CATEGORIES = {
  PACKAGE_IMPORT: { specificity: 0.8,  patterns: [/require\(['"][^'"]+['"]/, /import\s+.*from\s+['"]/] },
  NPM_INSTALL:    { specificity: 0.9,  patterns: [/postinstall/, /preinstall/, /install/] },
  DYNAMIC_LOAD:   { specificity: 0.85, patterns: [/require\([^'"]+\)/, /import\([^'"]+\)/, /eval\(/] },
  CROSS_ORIGIN:   { specificity: 0.7,  patterns: [/fetch\(['"]https?:/, /http\.request\(/, /https\.request\(/] }
};

const MALICIOUS_INTENT_PATTERNS = {
  EXFILTRATION:      [{ source: 'SECRET', sink: 'NETWORK' }, { source: 'CREDENTIAL', sink: 'NETWORK' }, { source: 'SECRET', sink: 'DNS' }, { source: 'BROWSER_DATA', sink: 'NETWORK' },
                      // W7/U1: DNS sink type is only produced for data-bearing channels
                      // (capability_graph marks those DNS_CHANNEL); system recon profiled
                      // out through a live channel is exfiltration, not telemetry.
                      { source: 'SYSTEM', sink: 'DNS' },
                      { source: 'SYSTEM', sink: 'NETWORK', installation: true },
                      { source: 'SYSTEM', sink: 'NETWORK', c2Endpoint: true }],
  DOWNLOAD_EXECUTE:  [{ source: 'NETWORK_INPUT', sink: 'EXECUTION' }, { source: 'REMOTE_SOURCE', sink: 'EXECUTION' }],
  C2:                [{ source: 'SECRET', sink: 'NETWORK', installation: true }],
  CREDENTIAL_THEFT:  [{ source: 'SECRET', sink: 'NETWORK' }, { source: 'CREDENTIAL', sink: 'NETWORK' }],
  FILE_DESTRUCTION:  [{ source: 'SECRET', sink: 'FILESYSTEM_WRITE', installation: true }],
  DYNAMIC_EXECUTION: [{ source: 'NETWORK_INPUT', sink: 'EVAL' }, { source: 'REMOTE_SOURCE', sink: 'EVAL' }, { source: 'PROTOTYPE', sink: 'EXECUTION' }, { source: 'PROTOTYPE', sink: 'EVAL' }, { source: 'OBFUSCATED_CODE', sink: 'EXECUTION' }, { source: 'OBFUSCATED_CODE', sink: 'EVAL' }]
};

const LEGITIMATE_INTENT_PATTERNS = {
  LEGITIMATE_NETWORK: [{ source: 'NETWORK_INPUT', sink: 'NETWORK' }, { source: 'SYSTEM', sink: 'NETWORK' }],
  LEGITIMATE_CLI:     [{ source: 'USER_INPUT', sink: 'EXECUTION' }],
  LEGITIMATE_BUILD:   [{ source: 'FILESYSTEM', sink: 'EXECUTION' }, { source: 'FILESYSTEM', sink: 'FILESYSTEM_WRITE' }],
  CONFIGURATION:      [{ source: 'SECRET', sink: 'FILESYSTEM_WRITE' }]
};

// W7/U1: exfiltration-channel evidence.
// C2_CALLBACK_ENDPOINTS are interaction-payload/collaborator services: a package that
// references them is proving its channel end-to-end (they exist to receive callbacks).
// They are external ground truth about exfiltration infrastructure and are used both
// as an intent gate (SYSTEM->NETWORK) and as a confidence corroboration signal.
const C2_CALLBACK_ENDPOINTS = /(oastify\.com|\boast\.(?:pro|fun|live|site|online|space|io)|interact\.sh|burpcollaborator\.net|dnslog\.cn|canarytokens\.com|pipedream\.net|requestbin\.(?:com|net)|requestcatcher\.com|postb\.in|hookb\.io)/i;
// Tunnel/testing endpoints are occasionally legitimate in dev tooling; they boost
// severity but never flip intent or corroborate confidence on their own.
const C2_TUNNEL_ENDPOINTS = /(webhook\.site|ngrok\.(?:io|com|app)|localtunnel\.me|serveo\.net)/i;

let _pathCounter = 0;

class EvidenceGraph {
  constructor(options = {}) {
    this.paths = [];
    this.alerts = [];
    this.stats = { totalPaths: 0, blockedPaths: 0, reviewPaths: 0, passPaths: 0, avgConfidence: 0 };
    this._connectivityVerified = 0;
    this._connectivityFailed = 0;
  }

  analyzeFile(capabilityOutput, filename, content, context = {}) {
    if (!capabilityOutput || !capabilityOutput.paths) return [];

    const results = [];
    for (const capPath of capabilityOutput.paths) {
      const causalPath = this._buildCausalPath(capPath, { filename, content, ...context });
      if (causalPath) {
        results.push(causalPath);
        this.paths.push(causalPath);
      }
    }

    this._verifyAllPaths();
    for (const p of this.paths) {
      p.intent = this._classifyIntent(p);
      p.severity = this._computeSeverity(p);
      p.confidence = this._computeConfidence(p);
    }
    this._generateAlerts();
    this._computeStats();
    return results;
  }

  getPaths() { return this.paths; }
  getAlerts() { return this.alerts; }
  getSummary() { return { ...this.stats }; }

  _buildCausalPath(capPath, context) {
    if (!capPath) return null;
    const filename = context.filename || 'unknown';
    const content = context.content || '';

    const source = this._classifySource(capPath.origin, content);
    const sink = this._classifySink(capPath.destination, content);
    if (!source && !sink) return null;

    const propagators = this._extractPropagators(content, source);
    const transforms = this._classifyTransforms(capPath.intermediate, content);
    const boundaries = this._detectBoundaries(content);
    const activation = this._determineActivation(context);
    const channelSignals = this._detectChannelSignals(content);
    const reachability = this._determineReachability(context, activation, channelSignals);
    const sourceVars = this._extractVariableAssignments(capPath.origin, content);
    const sinkCall = this._extractSinkCall(capPath.destination, content);

    const path = {
      id: this._generatePathId(),
      source: {
        type: (source && source.type) || 'UNKNOWN',
        specificity: (source && source.specificity) || 0.3,
        description: capPath.origin || 'unknown',
        variables: sourceVars.map(v => v.name),
        symbol: capPath.originSymbol || null
      },
      propagators,
      transforms,
      boundaries,
      sink: {
        type: (sink && sink.type) || 'UNKNOWN',
        specificity: (sink && sink.specificity) || 0.3,
        description: capPath.destination || 'unknown',
        call: sinkCall,
        symbol: capPath.sinkSymbol || null
      },
      modules: [{ file: filename }],
      activation,
      reachability,
      channelSignals,
      intent: 'UNKNOWN',
      severity: 0,
      confidence: 0,
      provenance: {
        path: this._buildProvenancePath(capPath, filename),
        sourceSymbol: capPath.originSymbol || null,
        sinkSymbol: capPath.sinkSymbol || null,
        transformations: transforms.map(t => t.type),
        boundaries: boundaries.map(b => b.type)
      },
      connectivity: { verified: false, brokenSteps: [] }
    };

    path.intent = this._classifyIntent(path);
    path.severity = this._computeSeverity(path);
    path.confidence = this._computeConfidence(path);
    return path;
  }

  _classifySource(capOrigin, content) {
    if (!capOrigin || capOrigin === 'IMPLICIT' || capOrigin === 'BENIGN_UTILITY') return null;
    const upper = capOrigin.toUpperCase();
    for (const [type, cfg] of Object.entries(SOURCE_CATEGORIES)) {
      if (upper === type) return { type, specificity: cfg.specificity };
    }
    for (const [type, cfg] of Object.entries(SOURCE_CATEGORIES)) {
      if (upper.includes(type)) return { type, specificity: cfg.specificity };
    }
    for (const [type, cfg] of Object.entries(SOURCE_CATEGORIES)) {
      for (const p of cfg.patterns) {
        if (p.test(capOrigin)) return { type, specificity: cfg.specificity };
      }
    }
    return null;
  }

  _classifySink(capDest, content) {
    if (!capDest) return null;
    const heuristicSinks = {
      'EMBEDDED_SECRET_POTENTIAL_LEAK': 'NETWORK',
      'PROTOTYPE_POLLUTION_MUTATION': 'EXECUTION',
      'OBFUSCATED_PAYLOAD': 'EXECUTION'
    };
    if (heuristicSinks[capDest]) {
      const t = heuristicSinks[capDest];
      return { type: t, specificity: SINK_CATEGORIES[t].specificity };
    }
    const upper = capDest.toUpperCase();
    for (const [type, cfg] of Object.entries(SINK_CATEGORIES)) {
      if (upper.includes(type)) return { type, specificity: cfg.specificity };
    }
    for (const [type, cfg] of Object.entries(SINK_CATEGORIES)) {
      for (const p of cfg.patterns) {
        if (p.test(capDest) || p.test(content)) return { type, specificity: cfg.specificity };
      }
    }
    return null;
  }

  _classifyTransforms(intermediates, content) {
    if (!intermediates || !intermediates.length) {
      const found = [];
      for (const [type, cfg] of Object.entries(TRANSFORM_CATEGORIES)) {
        for (const p of cfg.patterns) {
          if (p.test(content)) { found.push({ type, certainty: cfg.certainty * 0.7 }); break; }
        }
      }
      return found;
    }
    const result = [];
    for (const inter of intermediates) {
      const upper = inter.toUpperCase();
      let matched = false;
      for (const [type, cfg] of Object.entries(TRANSFORM_CATEGORIES)) {
        if (upper.includes(type.toLowerCase()) || cfg.patterns.some(p => p.test(inter))) {
          result.push({ type, certainty: cfg.certainty });
          matched = true;
          break;
        }
      }
      if (!matched) result.push({ type: inter, certainty: 0.5 });
    }
    return result;
  }

  _detectBoundaries(content) {
    const boundaries = [];
    for (const [type, cfg] of Object.entries(BOUNDARY_CATEGORIES)) {
      for (const p of cfg.patterns) {
        if (p.test(content)) {
          boundaries.push({ type, specificity: cfg.specificity });
          break;
        }
      }
    }
    return boundaries;
  }

  _extractPropagators(content, source) {
    const propagators = [];
    if (!source) return propagators;
    const varPatterns = [
      /(?:const|let|var)\s+(\w+)\s*=/g,
      /(?:function|arrow)\s*(\w*)/g,
      /module\.exports\s*=\s*(\w+)/g,
      /exports\.(\w+)\s*=/g
    ];
    for (const p of varPatterns) {
      let m;
      while ((m = p.exec(content)) !== null) {
        if (m[1]) propagators.push({
          type: 'variable', name: m[1],
          line: content.substring(0, m.index).split('\n').length
        });
      }
    }
    return propagators.slice(0, 10);
  }

  _extractVariableAssignments(source, content) {
    const vars = [];
    const patterns = [
      /(?:const|let|var)\s+(\w+)\s*=\s*(?:process\.env|require)/gi,
      /(?:const|let|var)\s+(\w+)\s*=\s*.*(?:token|key|secret|password|auth)/gi
    ];
    for (const p of patterns) {
      let m;
      while ((m = p.exec(content)) !== null) {
        vars.push({ name: m[1], line: content.substring(0, m.index).split('\n').length });
      }
    }
    return vars;
  }

  _extractSinkCall(dest, content) {
    if (!dest) return null;
    const patterns = [
      { type: 'NETWORK', re: /(?:fetch|axios|http\.request|https\.request)\s*\(/g },
      { type: 'EXECUTION', re: /(?:exec|execSync|spawn|spawnSync|fork)\s*\(/g },
      { type: 'EVAL', re: /(?:eval|new\s+Function)\s*\(/g },
      { type: 'DNS', re: /(?:dns\.resolve|lookup)\s*\(/g },
      { type: 'FILESYSTEM_WRITE', re: /(?:writeFile|writeFileSync|appendFile)\s*\(/g }
    ];
    for (const { type, re } of patterns) {
      const m = re.exec(content);
      if (m) return { type, call: m[0], line: content.substring(0, m.index).split('\n').length };
    }
    return null;
  }

  _buildProvenancePath(capPath, filename) {
    const result = [];
    if (filename) result.push(filename);
    if (capPath.line) result.push(`${filename}:${capPath.line}`);
    if (capPath.destination) result.push(capPath.destination);
    return result;
  }

  _determineActivation(context) {
    if (context.activationScore >= 10) return 'INSTALL';
    if (context.activationScore >= 8) return 'ENTRYPOINT';
    if (context.activationScore >= 5) return 'USER_RUNTIME';
    if (context.activationScore > 0) return 'UNREACHABLE';
    if (context.lifecycleScripts && context.lifecycleScripts.length > 0) return 'INSTALL';
    return 'UNKNOWN';
  }

  _determineReachability(context, activation = 'UNKNOWN', channelSignals = null) {
    if (context.reachability) return context.reachability;
    // W7/U1: INSTALL hooks execute the file directly — reachability is established,
    // not unknown (the −0.10 UNKNOWN penalty must not apply to install-activated
    // single-file packages).
    if (activation === 'INSTALL') return 'KNOWN';
    // Confirmed callback infrastructure proves the channel is live end-to-end:
    // collaborator endpoints only resolve/answer when data actually reaches them.
    if (channelSignals && channelSignals.c2Endpoint) return 'KNOWN';
    return 'UNKNOWN';
  }

  _detectChannelSignals(content) {
    return {
      c2Endpoint: C2_CALLBACK_ENDPOINTS.test(content),
      c2TunnelEndpoint: C2_TUNNEL_ENDPOINTS.test(content)
    };
  }

  _classifyIntent(path) {
    const src = path.source.type;
    const snk = path.sink.type;
    const hasEncoding = path.transforms.some(t =>
      ['BASE64', 'HEX', 'CHARCODE', 'ENCODING', 'CRYPTO'].includes(t.type)
    );
    const isInstall = path.activation === 'INSTALL';
    const confirmedDataflow = path.connectivity.verified || path.boundaries.length > 0;

    if (!confirmedDataflow) {
      for (const [intent, patterns] of Object.entries(LEGITIMATE_INTENT_PATTERNS)) {
        for (const pat of patterns) {
          if (pat.source === src && pat.sink === snk) return intent;
        }
      }
      return 'UNKNOWN';
    }

    for (const [intent, patterns] of Object.entries(MALICIOUS_INTENT_PATTERNS)) {
      for (const pat of patterns) {
        if (pat.source === src && pat.sink === snk) {
          if (pat.encoding && !hasEncoding) continue;
          if (pat.installation && !isInstall) continue;
          if (pat.c2Endpoint && !(path.channelSignals && path.channelSignals.c2Endpoint)) continue;
          return intent;
        }
      }
    }

    for (const [intent, patterns] of Object.entries(LEGITIMATE_INTENT_PATTERNS)) {
      for (const pat of patterns) {
        if (pat.source === src && pat.sink === snk) return intent;
      }
    }

    return 'UNKNOWN';
  }

  _computeSeverity(path) {
    const intent = path.intent;
    if (['EXFILTRATION', 'C2', 'CREDENTIAL_THEFT'].includes(intent)) {
      return path.activation === 'INSTALL' ? 10 : 9;
    }
    if (['DOWNLOAD_EXECUTE', 'DYNAMIC_EXECUTION'].includes(intent)) return 9;
    if (['FILE_DESTRUCTION'].includes(intent)) return 8;
    if (['LEGITIMATE_NETWORK', 'LEGITIMATE_CLI', 'LEGITIMATE_BUILD', 'CONFIGURATION'].includes(intent)) return 2;

    let severity;
    if (path.confidence > 0.7 && path.source.type !== 'UNKNOWN' && path.sink.type !== 'UNKNOWN') severity = 7;
    else if (path.source.type !== 'UNKNOWN' || path.sink.type !== 'UNKNOWN') severity = 4;
    else severity = 2;

    // W7/U1: confirmed C2/callback infrastructure floors severity at BLOCK level.
    // Confidence still gates the final verdict, so mention-only cases stay REVIEW.
    if (path.channelSignals &&
        (path.channelSignals.c2Endpoint || path.channelSignals.c2TunnelEndpoint) &&
        ['NETWORK', 'DNS'].includes(path.sink.type)) {
      severity = Math.max(severity, 7);
    }
    return severity;
  }

  _computeConfidence(path) {
    const connBonus = path.connectivity.verified ? 0.3 : 0;
    const connPenalty = path.connectivity.brokenSteps.length * 0.15;
    let confidence = 0;
    confidence += (path.source.specificity || 0.3) * 0.15;
    confidence += (path.sink.specificity || 0.3) * 0.15;
    confidence += connBonus * 0.25;
    confidence += this._activationCertainty(path) * 0.15;
    confidence += this._transformCertainty(path) * 0.10;
    confidence += (path.connectivity.verified ? 0.8 : 0.2) * 0.10;
    confidence -= connPenalty;
    if (path.reachability === 'UNKNOWN') confidence -= 0.10;
    if (path.reachability === 'NOT_REACHABLE') confidence -= 0.30;
    // W7/U1: a confirmed callback endpoint is external ground truth that the
    // channel carries data (it exists to receive the exfiltrated payload).
    // Corroborate sensitive-source paths toward network/DNS sinks with it.
    if (path.channelSignals && path.channelSignals.c2Endpoint &&
        ['SECRET', 'CREDENTIAL', 'SYSTEM', 'BROWSER_DATA', 'POWERSHELL_ENV'].includes(path.source.type) &&
        ['NETWORK', 'DNS'].includes(path.sink.type)) {
      confidence += 0.10;
    }
    return Math.max(0, Math.min(1.0, confidence));
  }

  _activationCertainty(path) {
    const weights = { INSTALL: 1.0, STARTUP: 0.8, ENTRYPOINT: 0.9, CLI: 0.5, USER_RUNTIME: 0.3, UNREACHABLE: 0.0, UNKNOWN: 0.2 };
    return weights[path.activation] || 0.2;
  }

  _transformCertainty(path) {
    if (!path.transforms || path.transforms.length === 0) return 0.3;
    return path.transforms.reduce((sum, t) => sum + (t.certainty || 0.5), 0) / path.transforms.length;
  }

  _verifyAllPaths() {
    for (const path of this.paths) {
      this._verifyConnectivity(path);
    }
  }

  _verifyConnectivity(path) {
    const brokenSteps = [];

    if (path.source.type === 'UNKNOWN' && path.sink.type === 'UNKNOWN') {
      brokenSteps.push('source-and-sink-unknown');
    }

    if (path.propagators.length === 0 && !path.connectivity.directDataflow) {
      const srcVars = path.source.variables || [];
      const sinkCall = path.sink.call;
      if (srcVars.length > 0 && sinkCall && sinkCall.type !== path.source.type) {
        brokenSteps.push('no-propagator-link');
      }
    }

    if (path.transforms.length > 0 && path.propagators.length === 0) {
      brokenSteps.push('transform-without-propagator');
    }

    path.connectivity.verified = brokenSteps.length === 0 && path.source.type !== 'UNKNOWN';
    path.connectivity.brokenSteps = brokenSteps;

    if (path.connectivity.verified) this._connectivityVerified++;
    else this._connectivityFailed++;
  }

  _generateAlerts() {
    this.alerts = [];
    for (const path of this.paths) {
      const alert = this._pathToAlert(path);
      if (alert) this.alerts.push(alert);
    }
  }

  _pathToAlert(path) {
    const BLOCK_THRESHOLD = 7;
    const REVIEW_THRESHOLD = 4;

    let riskLevel;
    let classification;

    if (path.severity >= BLOCK_THRESHOLD && path.confidence >= 0.5 && path.intent !== 'UNKNOWN') {
      riskLevel = path.severity;
      classification = 'SECURITY';
    } else if (path.severity >= REVIEW_THRESHOLD || path.confidence >= 0.4) {
      riskLevel = Math.min(path.severity, 6);
      classification = 'WARNING';
    } else {
      riskLevel = Math.min(path.severity, 3);
      classification = 'INFO';
    }

    return {
      type: 'EVIDENCE_PATH',
      description: `Causal evidence: ${path.source.type} -> ${path.transforms.map(t => t.type).join(' -> ')}${path.transforms.length ? ' -> ' : ''}${path.sink.type} [${path.intent}]`,
      riskLevel,
      classification,
      evidence: this._buildEvidenceDescription(path),
      crossFile: false,
      connectivity: path.connectivity,
      heuristicReasons: [
        { signal: 'source', weight: path.source.specificity },
        { signal: 'sink', weight: path.sink.specificity },
        { signal: 'confidence', weight: path.confidence },
        { signal: 'activation', weight: this._activationCertainty(path) },
        { signal: 'connectivity', weight: path.connectivity.verified ? 1.0 : 0.2 }
      ],
      _evidencePath: path
    };
  }

  _buildEvidenceDescription(path) {
    const evidence = [];
    evidence.push(`SOURCE: ${path.source.type} (${path.source.description})`);
    if (path.source.variables.length > 0) {
      evidence.push(`SOURCE_VARS: ${path.source.variables.join(', ')}`);
    }
    if (path.propagators.length > 0) {
      evidence.push(`PROPAGATION: ${path.propagators.map(p => p.name || p.type).join(', ')}`);
    }
    if (path.transforms.length > 0) {
      evidence.push(`TRANSFORMS: ${path.transforms.map(t => t.type).join(', ')}`);
    }
    if (path.boundaries.length > 0) {
      evidence.push(`BOUNDARIES: ${path.boundaries.map(b => b.type).join(', ')}`);
    }
    evidence.push(`SINK: ${path.sink.type} (${path.sink.description})`);
    if (path.sink.call) {
      evidence.push(`SINK_CALL: ${path.sink.call.call} at line ${path.sink.call.line}`);
    }
    evidence.push(`ACTIVATION: ${path.activation}`);
    evidence.push(`REACHABILITY: ${path.reachability}`);
    if (path.channelSignals && (path.channelSignals.c2Endpoint || path.channelSignals.c2TunnelEndpoint)) {
      const signals = [
        path.channelSignals.c2Endpoint ? 'C2_CALLBACK_ENDPOINT' : null,
        path.channelSignals.c2TunnelEndpoint ? 'C2_TUNNEL_ENDPOINT' : null
      ].filter(Boolean);
      evidence.push(`CHANNEL_SIGNALS: ${signals.join(', ')}`);
    }
    evidence.push(`INTENT: ${path.intent}`);
    evidence.push(`CONFIDENCE: ${path.confidence.toFixed(2)}`);
    evidence.push(`CONNECTIVITY: ${path.connectivity.verified ? 'VERIFIED' : 'BROKEN'}`);
    if (path.connectivity.brokenSteps.length > 0) {
      evidence.push(`BROKEN_STEPS: ${path.connectivity.brokenSteps.join(', ')}`);
    }
    return evidence;
  }

  _computeStats() {
    this.stats.totalPaths = this.paths.length;
    this.stats.blockedPaths = 0;
    this.stats.reviewPaths = 0;
    this.stats.passPaths = 0;
    let totalConf = 0;

    for (const alert of this.alerts) {
      totalConf += (alert.heuristicReasons?.find(h => h.signal === 'confidence')?.weight || 0);
      if (alert.riskLevel >= 7) this.stats.blockedPaths++;
      else if (alert.riskLevel >= 4) this.stats.reviewPaths++;
      else this.stats.passPaths++;
    }
    this.stats.avgConfidence = this.stats.totalPaths > 0 ? totalConf / this.stats.totalPaths : 0;
    this.stats.connectivityVerified = this._connectivityVerified;
    this.stats.connectivityFailed = this._connectivityFailed;
  }

  _generatePathId() {
    return `EP-${Date.now().toString(36)}-${(++_pathCounter).toString(36)}`;
  }
}

module.exports = EvidenceGraph;
