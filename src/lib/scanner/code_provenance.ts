export interface ProvenanceSignal {
  type: string;
  confidence: number;
  detail: string;
}

export interface PossibleExplanation {
  name: string;
  likelihood: number;
  evidence: string[];
  confidence: 'high' | 'medium' | 'low';
}

export interface ProvenanceResult {
  attributionScore: number;
  signals: ProvenanceSignal[];
  possibleExplanations: PossibleExplanation[];
  scenarios: ScenarioAssessment[];
}

export interface ScenarioAssessment {
  scenario: string;
  likelihood: number;
  reason: string;
}

const MINIFIED_THRESHOLDS = {
  maxLineLength: 500,
  minCharsNoWhitespace: 0.85,
  maxLinesForMinified: 3,
  variableNameMinLength: 1,
  variableNameAvgThreshold: 2.5,
};

const BUILD_TOOL_SIGNATURES: Array<{
  name: string;
  patterns: RegExp[];
}> = [
  {
    name: 'webpack',
    patterns: [
      /\/\*!?\s*for\s+webpack\s*\*\//i,
      /__webpack_require__/,
      /webpackBootstrap/,
      /\/\/\s*#\s*sourceURL=webpack/,
      /\/\/# sourceURL=\[module\]/,
    ],
  },
  {
    name: 'esbuild',
    patterns: [
      /\/\/\s*#\s*esbuild/,
      /\/\/\s*esbuild/,
      /__esbuild/,
      /esbuild\.js/i,
    ],
  },
  {
    name: 'rollup',
    patterns: [
      /\/\/\s*#\s*rollup/i,
      /rollupBundle/,
      /__rollup/,
    ],
  },
  {
    name: 'parcel',
    patterns: [
      /\/\/\s*#\s*parcel/i,
      /parcelRequire/,
      /parcel__/,
    ],
  },
  {
    name: 'swc',
    patterns: [
      /\/\/\s*#\s*swc/i,
      /\$swc/,
    ],
  },
  {
    name: 'babel',
    patterns: [
      /@babel\/runtime/,
      /\/!\s*babel-plugin/,
      /_extends\s*=\s*Object\.assign/,
      /_defineProperty/,
      /_classCallCheck/,
      /_createClass/,
      /_possibleConstructorReturn/,
    ],
  },
  {
    name: 'turbopack',
    patterns: [
      /turbopack/i,
      /__turbopack/,
    ],
  },
  {
    name: 'vite',
    patterns: [
      /\/\/\s*#\s*vite/i,
      /import\.meta\.env/,
      /\bvite\b/i,
    ],
  },
];

function averageVariableNameLength(code: string): number {
  const identifiers = code.match(/\b[a-zA-Z_$][a-zA-Z0-9_$]*\b/g) || [];
  const short = identifiers.filter(id => id.length <= MINIFIED_THRESHOLDS.variableNameMinLength);
  if (identifiers.length === 0) return 0;
  const avg = identifiers.reduce((sum, id) => sum + id.length, 0) / identifiers.length;
  return avg;
}

function proportionShortIdentifiers(code: string): number {
  const identifiers = code.match(/\b[a-zA-Z_$][a-zA-Z0-9_$]*\b/g) || [];
  if (identifiers.length === 0) return 0;
  const short = identifiers.filter(id => id.length <= 2).length;
  return short / identifiers.length;
}

function whitespaceRatio(code: string): number {
  if (code.length === 0) return 1;
  const whitespace = (code.match(/\s/g) || []).length;
  return whitespace / code.length;
}

function detectMinified(code: string): ProvenanceSignal[] {
  const signals: ProvenanceSignal[] = [];

  if (code.length < 60) return signals;

  const lines = code.split('\n').filter(l => l.trim().length > 0);
  const longLines = lines.filter(l => l.length > MINIFIED_THRESHOLDS.maxLineLength);

  if (longLines.length > 0) {
    signals.push({
      type: 'MINIFIED_LONG_LINES',
      confidence: Math.min(longLines.length / lines.length * 2, 1),
      detail: `${longLines.length}/${lines.length} lines exceed ${MINIFIED_THRESHOLDS.maxLineLength} chars`,
    });
  }

  const wsRatio = whitespaceRatio(code);
  if (wsRatio < 0.15) {
    signals.push({
      type: 'MINIFIED_LOW_WHITESPACE',
      confidence: (0.15 - wsRatio) / 0.15,
      detail: `Whitespace ratio ${(wsRatio * 100).toFixed(1)}% — likely minified`,
    });
  }

  const avgVarLen = averageVariableNameLength(code);
  if (avgVarLen < MINIFIED_THRESHOLDS.variableNameAvgThreshold) {
    signals.push({
      type: 'MINIFIED_SHORT_VARIABLES',
      confidence: (MINIFIED_THRESHOLDS.variableNameAvgThreshold - avgVarLen) / MINIFIED_THRESHOLDS.variableNameAvgThreshold,
      detail: `Average variable name length ${avgVarLen.toFixed(1)} chars — unusually short`,
    });
  }

  const shortIdRatio = proportionShortIdentifiers(code);
  if (shortIdRatio > 0.4) {
    signals.push({
      type: 'MINIFIED_HIGH_SHORT_IDENTIFIERS',
      confidence: Math.min((shortIdRatio - 0.4) / 0.6, 1),
      detail: `${(shortIdRatio * 100).toFixed(0)}% of identifiers are 1-2 characters`,
    });
  }

  return signals;
}

function detectBuildTool(code: string): ProvenanceSignal[] {
  const signals: ProvenanceSignal[] = [];

  for (const tool of BUILD_TOOL_SIGNATURES) {
    for (const pattern of tool.patterns) {
      if (pattern.test(code)) {
        signals.push({
          type: `BUILD_TOOL_${tool.name.toUpperCase()}`,
          confidence: 0.9,
          detail: `Code contains ${tool.name} build artifacts (matched: ${pattern})`,
        });
        break;
      }
    }
  }

  if (code.includes('require(') && (code.includes('module.exports') || code.includes('exports.'))) {
    signals.push({
      type: 'COMMONJS_MODULE',
      confidence: 0.7,
      detail: 'Code uses CommonJS module format',
    });
  }

  if (code.includes('import ') && (code.includes('export ') || code.includes('export default'))) {
    signals.push({
      type: 'ES_MODULE',
      confidence: 0.7,
      detail: 'Code uses ES module format',
    });
  }

  return signals;
}

function detectMinifiedBundle(code: string): ProvenanceSignal {
  let score = 0;
  const reasons: string[] = [];

  const lines = code.split('\n');
  if (lines.length <= 3 && code.length > 1000) {
    score += 0.4;
    reasons.push('single-line or few-line bundle');
  }

  const wsRatio = whitespaceRatio(code);
  if (wsRatio < 0.05) {
    score += 0.3;
    reasons.push('extremely low whitespace');
  }

  const avgVarLen = averageVariableNameLength(code);
  if (avgVarLen < 2) {
    score += 0.2;
    reasons.push('very short variable names');
  }

  const buildTool = detectBuildTool(code);
  if (buildTool.length > 0) {
    score += 0.15;
    reasons.push(`build tool detected: ${buildTool.map(s => s.type).join(', ')}`);
  }

  return {
    type: 'MINIFIED_BUNDLE',
    confidence: Math.min(score, 1),
    detail: reasons.length > 0 ? reasons.join('; ') : 'No minification signals',
  };
}

function detectAIPatterns(code: string): ProvenanceSignal[] {
  const signals: ProvenanceSignal[] = [];

  const highCommentRatio = (code.match(/\/\//g) || []).length > code.split('\n').length * 0.2;
  if (highCommentRatio) {
    signals.push({
      type: 'AI_EXCESSIVE_COMMENTS',
      confidence: 0.3,
      detail: 'Unusually high comment-to-code ratio',
    });
  }

  const aiPhrases = [
    /Here's\s+(the|how|a)/i,
    /This\s+(function|code|method|class|script)\s+(will|is|does)/i,
    /Let\s+(me|us)\s+(explain|break|start)/i,
    /In\s+this\s+(example|case|implementation)/i,
    /Please\s+note\s+that/i,
    /As\s+(an\s+)?(AI|language\s+model)/i,
  ];
  for (const phrase of aiPhrases) {
    if (phrase.test(code)) {
      signals.push({
        type: 'AI_EXPLANATORY_PHRASE',
        confidence: 0.5,
        detail: `Contains explanatory phrase: ${phrase}`,
      });
    }
  }

  const genericNames = ['data', 'result', 'temp', 'tmp', 'item', 'value', 'args', 'params', 'obj', 'arr', 'res', 'ret'];
  const identifiers = code.match(/\b[a-zA-Z_$][a-zA-Z0-9_$]*\b/g) || [];
  const genericCount = identifiers.filter(id => genericNames.includes(id)).length;
  if (identifiers.length > 0 && genericCount / identifiers.length > 0.1) {
    signals.push({
      type: 'AI_GENERIC_IDENTIFIERS',
      confidence: Math.min((genericCount / identifiers.length - 0.1) / 0.3, 0.8),
      detail: `${(genericCount / identifiers.length * 100).toFixed(0)}% of identifiers are generic placeholders`,
    });
  }

  return signals;
}

function detectCodeStyleInconsistency(code: string, repoFiles?: string[]): ProvenanceSignal[] {
  const signals: ProvenanceSignal[] = [];

  if (!repoFiles || repoFiles.length === 0) return signals;

  const repoCode = repoFiles.join('\n');
  if (repoCode.length < 20) return signals;

  const quoteStyle = (s: string) => {
    const single = (s.match(/'/g) || []).length;
    const double = (s.match(/"/g) || []).length;
    return single > double ? 'single' : 'double';
  };
  const fileQuote = quoteStyle(code);
  const repoQuote = quoteStyle(repoCode);

  if (fileQuote !== repoQuote && repoCode.length > 20) {
    signals.push({
      type: 'STYLE_INCONSISTENCY_QUOTES',
      confidence: 0.6,
      detail: `File uses ${fileQuote} quotes but repo predominantly uses ${repoQuote}`,
    });
  }

  const fileSemicolons = code.length > 0 ? (code.match(/;/g) || []).length / Math.max(code.split('\n').length, 1) : 0;
  const repoSemicolons = repoCode.length > 0 ? (repoCode.match(/;/g) || []).length / Math.max(repoCode.split('\n').length, 1) : 0;
  if (Math.abs(fileSemicolons - repoSemicolons) > 0.5) {
    signals.push({
      type: 'STYLE_INCONSISTENCY_SEMICOLONS',
      confidence: 0.5,
      detail: 'Semicolon usage differs significantly from repo style',
    });
  }

  const fileIndent = code.includes('\t') ? 'tabs' : 'spaces';
  const repoIndent = repoCode.includes('\t') ? 'tabs' : 'spaces';
  if (fileIndent !== repoIndent) {
    signals.push({
      type: 'STYLE_INCONSISTENCY_INDENT',
      confidence: 0.7,
      detail: `File uses ${fileIndent} for indentation but repo uses ${repoIndent}`,
    });
  }

  return signals;
}

export function analyzeProvenance(
  code: string,
  filename?: string,
  repoFiles?: string[]
): ProvenanceResult {
  const signals: ProvenanceSignal[] = [];
  const scenarios: ScenarioAssessment[] = [];

  const minifiedSignals = detectMinified(code);
  signals.push(...minifiedSignals);

  const buildSignals = detectBuildTool(code);
  signals.push(...buildSignals);

  const bundleSignal = detectMinifiedBundle(code);
  if (bundleSignal.confidence > 0.1) {
    signals.push(bundleSignal);
  }

  const aiSignals = detectAIPatterns(code);
  signals.push(...aiSignals);

  const styleSignals = detectCodeStyleInconsistency(code, repoFiles);
  signals.push(...styleSignals);

  const totalConfidence = signals.reduce((sum, s) => sum + s.confidence, 0);
  const signalCount = signals.length || 1;
  const attributionScore = Math.max(0, Math.min(100, 100 - (totalConfidence / signalCount) * 100));

  const maxMinified = Math.max(
    ...minifiedSignals.map(s => s.confidence),
    bundleSignal.confidence,
    0
  );
  const maxAI = Math.max(
    ...aiSignals.map(s => s.confidence),
    0
  );
  const maxStyleInconsistency = Math.max(
    ...styleSignals.map(s => s.confidence),
    0
  );

  const possibleExplanations: PossibleExplanation[] = [];

  if (maxMinified > 0.3) {
    possibleExplanations.push({
      name: 'generated artifact',
      likelihood: Math.min(maxMinified * 0.8, 0.9),
      evidence: ['Minified or build-tool generated code structure detected'],
      confidence: maxMinified > 0.6 ? 'high' : 'medium',
    });
    possibleExplanations.push({
      name: 'imported third-party bundle',
      likelihood: Math.min(maxMinified * 0.7, 0.8),
      evidence: buildSignals.map(s => s.detail),
      confidence: maxMinified > 0.6 ? 'medium' : 'low',
    });
    possibleExplanations.push({
      name: 'automated refactor',
      likelihood: 0.2,
      evidence: ['Build tool output characteristics'],
      confidence: 'low',
    });
    possibleExplanations.push({
      name: 'workstation compromise',
      likelihood: Math.min(maxMinified * 0.4, 0.5),
      evidence: ['Obfuscated or minified code could hide malicious intent'],
      confidence: 'low',
    });

    scenarios.push({
      scenario: 'malicious_dependency',
      likelihood: Math.min(maxMinified * 0.7, 0.8),
      reason: maxMinified > 0.5
        ? 'Code appears to be a minified bundle — potential obfuscated dependency'
        : 'Some minification signals detected in code',
    });
  }

  if (maxAI > 0.3) {
    possibleExplanations.push({
      name: 'ai-assisted development',
      likelihood: Math.min(maxAI * 0.8, 0.9),
      evidence: aiSignals.map(s => s.detail),
      confidence: maxAI > 0.6 ? 'high' : 'medium',
    });
    possibleExplanations.push({
      name: 'generated boilerplate',
      likelihood: Math.min(maxAI * 0.5, 0.6),
      evidence: ['Repetitive or template-like code structure'],
      confidence: 'medium',
    });
    possibleExplanations.push({
      name: 'agent-manipulated code',
      likelihood: Math.min(maxAI * 0.3, 0.4),
      evidence: ['AI-typical patterns may indicate agent-driven changes'],
      confidence: 'low',
    });
    possibleExplanations.push({
      name: 'tutorial example',
      likelihood: Math.min(maxAI * 0.4, 0.5),
      evidence: ['Explanatory comments and generic naming'],
      confidence: 'low',
    });

    scenarios.push({
      scenario: 'ai_generated_code',
      likelihood: Math.min(maxAI * 0.8, 0.9),
      reason: maxAI > 0.5
        ? 'Strong AI-generation indicators: explanatory comments, generic identifiers'
        : 'Some AI-associated patterns detected',
    });
  }

  if (maxStyleInconsistency > 0.4) {
    possibleExplanations.push({
      name: 'different author',
      likelihood: Math.min(maxStyleInconsistency * 0.7, 0.8),
      evidence: styleSignals.map(s => s.detail),
      confidence: maxStyleInconsistency > 0.6 ? 'high' : 'medium',
    });
    possibleExplanations.push({
      name: 'workstation compromise',
      likelihood: Math.min(maxStyleInconsistency * 0.4, 0.5),
      evidence: ['Style deviation from repository baseline'],
      confidence: 'low',
    });
    possibleExplanations.push({
      name: 'toolchain difference',
      likelihood: Math.min(maxStyleInconsistency * 0.5, 0.6),
      evidence: ['Formatter or linter configuration mismatch'],
      confidence: 'medium',
    });
    possibleExplanations.push({
      name: 'copied from external source',
      likelihood: Math.min(maxStyleInconsistency * 0.5, 0.6),
      evidence: ['Code style does not match repository conventions'],
      confidence: 'medium',
    });

    scenarios.push({
      scenario: 'compromised_workstation',
      likelihood: Math.min(maxStyleInconsistency * 0.6, 0.7),
      reason: 'Code style differs significantly from repository conventions — may indicate different author or tool',
    });
  }

  if (possibleExplanations.length === 0) {
    possibleExplanations.push({
      name: 'human-written code',
      likelihood: 0.7,
      evidence: ['No anomalous provenance signals detected'],
      confidence: 'medium',
    });
    possibleExplanations.push({
      name: 'unknown origin',
      likelihood: 0.3,
      evidence: ['No distinguishing signals available'],
      confidence: 'low',
    });

    scenarios.push({
      scenario: 'unknown_origin',
      likelihood: 0.5,
      reason: 'No distinguishing provenance signals detected — origin could not be determined',
    });
  }

  if (scenarios.length === 0) {
    scenarios.push({
      scenario: 'unknown_origin',
      likelihood: 0.3,
      reason: 'Code appears standard with no anomalous provenance signals',
    });
  }

  return { attributionScore, signals, possibleExplanations, scenarios };
}

export function scanProvenanceAcrossFiles(
  files: Array<{ filename: string; content: string }>,
  repoFiles?: string[]
): {
  fileResults: Array<{ filename: string; result: ProvenanceResult }>;
  summary: {
    averageAttributionScore: number;
    flaggedFiles: number;
    totalFiles: number;
    topExplanations: PossibleExplanation[];
    topScenarios: ScenarioAssessment[];
  };
} {
  const fileResults = files.map(f => ({
    filename: f.filename,
    result: analyzeProvenance(f.content, f.filename, repoFiles),
  }));

  const totalFiles = fileResults.length;
  const avgScore = fileResults.reduce((s, r) => s + r.result.attributionScore, 0) / (totalFiles || 1);
  const flaggedFiles = fileResults.filter(r => r.result.attributionScore < 50).length;

  const explanationScores: Record<string, number[]> = {};
  for (const r of fileResults) {
    for (const exp of r.result.possibleExplanations) {
      if (!explanationScores[exp.name]) explanationScores[exp.name] = [];
      explanationScores[exp.name].push(exp.likelihood);
    }
  }
  const topExplanations = Object.entries(explanationScores)
    .map(([name, scores]) => ({
      name,
      likelihood: scores.reduce((a, b) => a + b, 0) / scores.length,
      evidence: [],
      confidence: (scores.reduce((a, b) => a + b, 0) / scores.length > 0.6 ? 'high' : scores.reduce((a, b) => a + b, 0) / scores.length > 0.3 ? 'medium' : 'low') as 'high' | 'medium' | 'low',
    }))
    .sort((a, b) => b.likelihood - a.likelihood)
    .slice(0, 3);

  const allScenarios = fileResults.flatMap(r => r.result.scenarios);
  const scenarioScores: Record<string, number[]> = {};
  for (const s of allScenarios) {
    if (!scenarioScores[s.scenario]) scenarioScores[s.scenario] = [];
    scenarioScores[s.scenario].push(s.likelihood);
  }
  const topScenarios = Object.entries(scenarioScores)
    .map(([scenario, scores]) => ({
      scenario,
      likelihood: scores.reduce((a, b) => a + b, 0) / scores.length,
      reason: `${scores.length} file(s) exhibit this pattern`,
    }))
    .sort((a, b) => b.likelihood - a.likelihood)
    .slice(0, 3);

  return {
    fileResults,
    summary: {
      averageAttributionScore: Math.round(avgScore * 10) / 10,
      flaggedFiles,
      totalFiles,
      topExplanations,
      topScenarios,
    },
  };
}
