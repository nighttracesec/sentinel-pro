'use strict';

/**
 * Lifecycle Graph — Causal lifecycle script analyzer.
 *
 * Traces: package.json script → interpreter → command → operation
 * Produces evidence entries for downstream decision.
 *
 * Key principle: script presence alone = PRESENCE/REVIEW.
 * BLOCK only with confirmed causal malicious path.
 *
 * Consumes: PackageExecutionGraph (lifecycle scripts)
 * Produces: Evidence entries compatible with EvidenceGraph 2.0
 * Part of Sentinel Detection Engine. No product-specific imports.
 */

const DANGEROUS_COMMAND_PATTERNS = [
  { pattern: /\bcurl\b/i, type: 'DOWNLOAD', severity: 7 },
  { pattern: /\bwget\b/i, type: 'DOWNLOAD', severity: 7 },
  { pattern: /\bfetch\s+https?:\/\//i, type: 'DOWNLOAD', severity: 7 },
  { pattern: /\bnode\s+-e\b/i, type: 'EXECUTION', severity: 8 },
  { pattern: /\beval\b/i, type: 'EXECUTION', severity: 8 },
  { pattern: /\bsh\b/i, type: 'SHELL', severity: 6 },
  { pattern: /\bbash\b/i, type: 'SHELL', severity: 6 },
  { pattern: /\/bin\/sh\b/i, type: 'SHELL', severity: 6 },
  { pattern: /\bpython\d?\b/i, type: 'INTERPRETER', severity: 5 },
  { pattern: /\bperl\b/i, type: 'INTERPRETER', severity: 5 },
  { pattern: /\bruby\b/i, type: 'INTERPRETER', severity: 5 },
  { pattern: /\bnc\b/i, type: 'NETWORK', severity: 7 },
  { pattern: /\bnetcat\b/i, type: 'NETWORK', severity: 7 },
  { pattern: /\bpowershell\b/i, type: 'EXECUTION', severity: 7 },
  { pattern: /\bpwsh\b/i, type: 'EXECUTION', severity: 7 },
  { pattern: /\bcmd\.exe\b/i, type: 'EXECUTION', severity: 7 },
  { pattern: /chmod\s+\+x/i, type: 'PERMISSION', severity: 6 },
  { pattern: /\bnohup\b/i, type: 'PERSISTENCE', severity: 7 },
  { pattern: /node\s+\.\/\S+\s*&/i, type: 'BACKGROUND', severity: 6 }
];

const SAFE_COMMAND_PATTERNS = [
  { pattern: /\bnpm\s+rebuild\b/i, type: 'REBUILD' },
  { pattern: /\bnpm\s+install\b/i, type: 'INSTALL' },
  { pattern: /\bnpm\s+run\b/i, type: 'RUN_SCRIPT' },
  { pattern: /\bnpx\b/i, type: 'EXECUTE_PACKAGE' },
  { pattern: /\bnode\s+\w+\.js\b/i, type: 'NODE_SCRIPT' },
  { pattern: /\bgyp\s+rebuild\b/i, type: 'NATIVE_BUILD' },
  { pattern: /\bmake\b/i, type: 'BUILD' },
  { pattern: /\bcmake\b/i, type: 'BUILD' },
  { pattern: /\bnode-gyp\b/i, type: 'NATIVE_BUILD' },
  { pattern: /\bts-node\b/i, type: 'TYPESCRIPT' },
  { pattern: /\btsc\b/i, type: 'TYPESCRIPT' },
  { pattern: /\beslint\b/i, type: 'LINT' },
  { pattern: /\bprettier\b/i, type: 'FORMAT' },
  { pattern: /\bjest\b/i, type: 'TEST' },
  { pattern: /\bmocha\b/i, type: 'TEST' }
];

const LIFECYCLE_HOOKS = [
  'preinstall', 'install', 'postinstall',
  'prepublish', 'prepublishOnly', 'postpublish',
  'preprepare', 'prepare', 'postprepare',
  'prestart', 'start', 'poststart',
  'pretest', 'test', 'posttest',
  'prestop', 'stop', 'poststop'
];

const HIGH_RISK_HOOKS = ['preinstall', 'install', 'postinstall'];
const MEDIUM_RISK_HOOKS = ['prepare', 'prepublish', 'prepublishOnly'];

// NPM-C1 G0: well-known legitimate packages keep LEGITIMATE classification
// even when their install hooks execute package files (native build steps).
const { LEGITIMATE_LIFECYCLE_PACKAGES } = require('./lifecycle_filter');

const SHELL_OPERATORS = ['&&', '||', '|', ';', '>', '>>', '2>&1', '`', '$('];

// W6: hooks that run automatically at install time — a bare `node <file>.js` in
// one of these executes attacker-controlled package code without user consent.
const INSTALL_PHASE_HOOKS = new Set([
  'preinstall', 'install', 'postinstall',
  'preprepare', 'prepare', 'postprepare',
  'prepublish', 'prepublishOnly'
]);

// W6: interpreter invocation of a package-local script file (not npm/npx
// delegation, not node_modules/.bin binaries — those go through npm's trust chain).
const PACKAGE_FILE_EXEC_RE = /(?:^|[\s&|;(])(?:node|npx|bun|deno)\s+(?:--[\w-]+(?:\s+|$))*['"]?([^\s'"&|;()`]+?\.(?:js|mjs|cjs))['"]?/i;

class LifecycleGraph {
  constructor() {
    this.scripts = [];
    this.chains = [];
    this.evidence = [];
    this.stats = { totalScripts: 0, dangerousScripts: 0, safeScripts: 0, unknownScripts: 0 };
  }

  analyze(packageJson, context = {}) {
    this.scripts = [];
    this.chains = [];
    this.evidence = [];
    this.stats = { totalScripts: 0, dangerousScripts: 0, safeScripts: 0, unknownScripts: 0 };

    if (!packageJson || !packageJson.scripts) return this;

    // W6: whitelist is resolved once per analysis and threaded via context
    const isWhitelisted = !!(context.packageName && LEGITIMATE_LIFECYCLE_PACKAGES.has(context.packageName));
    const effectiveContext = { ...context, _whitelisted: isWhitelisted };

    for (const [hook, command] of Object.entries(packageJson.scripts)) {
      if (!LIFECYCLE_HOOKS.includes(hook)) continue;
      if (typeof command !== 'string') continue;

      this.stats.totalScripts++;
      const analysis = this._analyzeScript(hook, command, effectiveContext);
      this.scripts.push(analysis);

      const chains = this._buildChains(analysis, context);
      this.chains.push(...chains);

      const evidenceEntries = this._chainsToEvidence(chains, analysis, context);
      this.evidence.push(...evidenceEntries);
    }

    this._computeStats();
    return this;
  }

  getScripts() { return this.scripts; }
  getChains() { return this.chains; }
  getEvidence() { return this.evidence; }
  getSummary() { return { ...this.stats }; }

  _analyzeScript(hook, command, context) {
    const normalized = this._normalizeScript(command);
    const deobfuscation = this._detectDeobfuscation(command);
    const dangerousOps = this._findDangerousOperations(normalized);
    const safeOps = this._findSafeOperations(normalized);
    const segments = this._segmentCommand(normalized);
    const interpreter = this._detectInterpreter(normalized);

    // W6: any install-phase hook that executes a package-local file is
    // arbitrary code execution at install time — at least SUSPICIOUS.
    const packageFileTarget = (!context._whitelisted && INSTALL_PHASE_HOOKS.has(hook))
      ? this._detectPackageFileExecution(normalized)
      : null;

    const risk = this._computeRisk(hook, dangerousOps, safeOps, deobfuscation, { ...context, originalCommand: command, packageFileTarget });

    const hookRisk = HIGH_RISK_HOOKS.includes(hook) ? 'HIGH' :
                     MEDIUM_RISK_HOOKS.includes(hook) ? 'MEDIUM' : 'LOW';

    let classification = this._classifyScript(risk, dangerousOps, safeOps);
    if (packageFileTarget && classification === 'LEGITIMATE') classification = 'SUSPICIOUS';

    return {
      hook,
      command: command,
      normalized,
      interpreter,
      segments,
      dangerousOps,
      safeOps,
      deobfuscation,
      packageFileTarget,
      risk,
      hookRisk,
      classification
    };
  }

  _detectPackageFileExecution(normalized) {
    const m = normalized.match(PACKAGE_FILE_EXEC_RE);
    if (!m) return null;
    const target = m[1];
    if (/^(?:https?:)?\/\//i.test(target)) return null;
    if (/node_modules[\\/]\.bin[\\/]/i.test(target)) return null;
    return target;
  }

  _normalizeScript(script) {
    if (typeof script !== 'string') return '';
    let normalized = script;

    const b64Regex = /([A-Za-z0-9+/]{20,}=*)/g;
    normalized = normalized.replace(b64Regex, (match) => {
      try {
        const decoded = Buffer.from(match, 'base64').toString('utf8');
        if (/^[\x20-\x7E\s]+$/.test(decoded) && decoded.length > 5) return decoded;
      } catch (e) {}
      return match;
    });

    const hexRegex = /\\x([0-9a-fA-F]{2})/g;
    normalized = normalized.replace(hexRegex, (match, hex) => {
      return String.fromCharCode(parseInt(hex, 16));
    });

    return normalized;
  }

  _detectDeobfuscation(command) {
    const evidence = [];
    if (/[A-Za-z0-9+/]{20,}=*/.test(command)) evidence.push('BASE64_SUSPECT');
    if (/\\x[0-9a-fA-F]{2}/.test(command)) evidence.push('HEX_ENCODING');
    if (/\\u[0-9a-fA-F]{4}/.test(command)) evidence.push('UNICODE_ESCAPE');
    if (command.includes('.reverse().join(') || command.includes('split("").reverse()')) {
      evidence.push('STRING_REVERSAL');
    }
    if (/eval\s*\(/.test(command)) evidence.push('EVAL_USAGE');
    if (/new\s+Function/.test(command)) evidence.push('FUNCTION_CONSTRUCTOR');
    if (/\bString\.fromCharCode\b/.test(command)) evidence.push('CHARCODE');
    if (/\bBuffer\.from\s*\(/.test(command) && /base64|hex|latin1|binary/.test(command)) evidence.push('BUFFER_DECODE');
    if (/\batob\s*\(/.test(command)) evidence.push('ATOB_DECODE');
    if (/\bunescape\s*\(/.test(command)) evidence.push('UNESCAPE');
    if (/\bdecodeURIComponent\s*\(/.test(command) && /%[0-9a-fA-F]{2}/.test(command)) evidence.push('URL_DECODE');
    return evidence;
  }

  _findDangerousOperations(normalized) {
    const ops = [];
    for (const { pattern, type, severity } of DANGEROUS_COMMAND_PATTERNS) {
      if (pattern.test(normalized)) {
        ops.push({ type, severity, pattern: pattern.source });
      }
    }
    return ops;
  }

  _findSafeOperations(normalized) {
    const ops = [];
    for (const { pattern, type } of SAFE_COMMAND_PATTERNS) {
      if (pattern.test(normalized)) {
        ops.push({ type });
      }
    }
    return ops;
  }

  _segmentCommand(normalized) {
    const segments = [];
    let current = '';
    const tokens = normalized.split(/\s+/);

    for (const token of tokens) {
      if (SHELL_OPERATORS.includes(token)) {
        if (current.trim()) segments.push(current.trim());
        segments.push(token);
        current = '';
      } else {
        current += (current ? ' ' : '') + token;
      }
    }
    if (current.trim()) segments.push(current.trim());
    return segments;
  }

  _detectInterpreter(normalized) {
    if (/^node\b/.test(normalized)) return 'node';
    if (/^python/.test(normalized)) return 'python';
    if (/^perl/.test(normalized)) return 'perl';
    if (/^ruby/.test(normalized)) return 'ruby';
    if (/^bash\b/.test(normalized) || /^\/bin\/sh\b/.test(normalized)) return 'shell';
    if (/^sh\b/.test(normalized)) return 'shell';
    if (/^powershell\b/.test(normalized) || /^pwsh\b/.test(normalized)) return 'powershell';
    return 'shell';
  }

  _computeRisk(hook, dangerousOps, safeOps, deobfuscation, context) {
    const rawCmd = context.originalCommand || '';
    if (/^echo\s+[^&|;`$()<>]*$/i.test(rawCmd)) return 1;

    let risk = 0;
    if (dangerousOps.length > 0) {
      risk = Math.max(...dangerousOps.map(o => o.severity));
    }
    if (deobfuscation.length > 0) risk = Math.max(risk, 7);
    if (HIGH_RISK_HOOKS.includes(hook)) risk = Math.max(risk, 3);
    // W6: executing a package file at install time floors at SUSPICIOUS (risk 4)
    if (context.packageFileTarget) risk = Math.max(risk, 4);

    if (context.authorAge !== undefined && context.authorAge < 30) risk += 2;
    if (context.isNewAuthor) risk += 2;

    return Math.min(risk, 10);
  }

  _classifyScript(risk, dangerousOps, safeOps) {
    if (dangerousOps.length > 0 && risk >= 7) return 'MALICIOUS';
    if (dangerousOps.length > 0) return 'SUSPICIOUS';
    if (safeOps.length > 0 && risk < 4) return 'LEGITIMATE';
    if (risk >= 4) return 'SUSPICIOUS';
    return 'UNKNOWN';
  }

  _buildChains(analysis, context) {
    const chains = [];

    for (const seg of analysis.segments) {
      if (SHELL_OPERATORS.includes(seg)) continue;

      const dangerousOps = this._findDangerousOperations(seg);
      if (dangerousOps.length === 0) continue;

      const chain = {
        hook: analysis.hook,
        segment: seg,
        interpreter: analysis.interpreter,
        operations: dangerousOps,
        deobfuscation: analysis.deobfuscation,
        risk: analysis.risk,
        hookRisk: analysis.hookRisk,
        classification: analysis.classification,
        activation: this._determineActivation(analysis.hook, context)
      };

      chains.push(chain);
    }

    if (chains.length === 0 && analysis.dangerousOps.length > 0) {
      chains.push({
        hook: analysis.hook,
        segment: analysis.normalized,
        interpreter: analysis.interpreter,
        operations: analysis.dangerousOps,
        deobfuscation: analysis.deobfuscation,
        risk: analysis.risk,
        hookRisk: analysis.hookRisk,
        classification: analysis.classification,
        activation: this._determineActivation(analysis.hook, context)
      });
    }

    return chains;
  }

  _chainsToEvidence(chains, analysis, context) {
    const entries = [];
    for (const chain of chains) {
      entries.push({
        source: 'LifecycleGraph',
        channel: 'BEHAVIOR',
        threatType: 'LIFECYCLE',
        package: context.packageName || 'unknown',
        hook: chain.hook,
        command: analysis.command,
        interpreter: chain.interpreter,
        operations: chain.operations,
        deobfuscation: chain.deobfuscation,
        activation: chain.activation,
        risk: chain.risk,
        classification: chain.classification,
        hookRisk: chain.hookRisk,
        provenance: {
          hook: chain.hook,
          segment: chain.segment,
          interpreter: chain.interpreter,
          operations: chain.operations.map(o => o.type)
        }
      });
    }

    if (entries.length === 0 && analysis.classification === 'LEGITIMATE') {
      entries.push({
        source: 'LifecycleGraph',
        channel: 'BEHAVIOR',
        threatType: 'LIFECYCLE',
        package: context.packageName || 'unknown',
        hook: analysis.hook,
        command: analysis.command,
        interpreter: analysis.interpreter,
        operations: [],
        deobfuscation: [],
        activation: this._determineActivation(analysis.hook, context),
        risk: analysis.risk,
        classification: 'LEGITIMATE',
        hookRisk: analysis.hookRisk,
        provenance: { hook: analysis.hook, segment: analysis.normalized, interpreter: analysis.interpreter, operations: [] }
      });
    }

    return entries;
  }

  _determineActivation(hook, context) {
    if (HIGH_RISK_HOOKS.includes(hook)) return 'INSTALL';
    if (hook === 'prepare' && context.isGitDependency) return 'INSTALL';
    if (MEDIUM_RISK_HOOKS.includes(hook)) return 'BUILD';
    if (['start', 'prestart', 'poststart'].includes(hook)) return 'STARTUP';
    return 'RUNTIME';
  }

  _computeStats() {
    for (const s of this.scripts) {
      if (s.classification === 'MALICIOUS') this.stats.dangerousScripts++;
      else if (s.classification === 'LEGITIMATE') this.stats.safeScripts++;
      else this.stats.unknownScripts++;
    }
  }
}

module.exports = LifecycleGraph;
