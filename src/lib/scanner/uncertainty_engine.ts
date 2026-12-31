import type { ForensicFinding } from '@/types';
import type { ProvenanceSignal } from './code_provenance';

export interface Hypothesis {
  name: string;
  likelihood: number;
  evidence: string[];
  confidence: 'high' | 'medium' | 'low';
}

export interface UncertaintyReport {
  primary: Hypothesis;
  alternatives: Hypothesis[];
  negativeHypotheses: Hypothesis[];
  entropy: number;
  confidenceLabel: 'high' | 'medium' | 'low';
}

const MINIFIED_HYPOTHESES: Hypothesis[] = [
  { name: 'generated artifact', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'imported third-party bundle', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'automated refactor', likelihood: 0, evidence: [], confidence: 'low' },
  { name: 'generated source', likelihood: 0, evidence: [], confidence: 'low' },
  { name: 'workstation compromise', likelihood: 0, evidence: [], confidence: 'low' },
];

const AI_HYPOTHESES: Hypothesis[] = [
  { name: 'ai-assisted development', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'generated boilerplate', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'agent-manipulated code', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'automated refactor', likelihood: 0, evidence: [], confidence: 'low' },
  { name: 'tutorial example', likelihood: 0, evidence: [], confidence: 'low' },
];

const STYLE_ANOMALY_HYPOTHESES: Hypothesis[] = [
  { name: 'different author', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'workstation compromise', likelihood: 0, evidence: [], confidence: 'low' },
  { name: 'toolchain difference', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'copied from external source', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'intentional style change', likelihood: 0, evidence: [], confidence: 'low' },
];

const SECRETS_HYPOTHESES: Hypothesis[] = [
  { name: 'accidental commit', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'credential harvesting', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'test credential', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'placeholder not replaced', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'intentional backdoor', likelihood: 0, evidence: [], confidence: 'low' },
];

const SUPPLY_CHAIN_HYPOTHESES: Hypothesis[] = [
  { name: 'dependency confusion', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'typosquatting attempt', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'legitimate new package', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'registry mirror', likelihood: 0, evidence: [], confidence: 'low' },
  { name: 'build process artifact', likelihood: 0, evidence: [], confidence: 'low' },
];

const NEGATIVE_HYPOTHESES: Hypothesis[] = [
  { name: 'bundler output', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'transpiler transformation', likelihood: 0, evidence: [], confidence: 'high' },
  { name: 'vendored dependency', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'generated boilerplate', likelihood: 0, evidence: [], confidence: 'medium' },
  { name: 'legitimate code pattern', likelihood: 0, evidence: [], confidence: 'low' },
];

function computeEntropy(probabilities: number[]): number {
  const total = probabilities.reduce((a, b) => a + b, 0);
  if (total === 0) return 1;
  const normalized = probabilities.map(p => p / total);
  return -normalized.reduce((sum, p) => {
    if (p <= 0) return sum;
    return sum + p * Math.log2(p);
  }, 0) / Math.log2(probabilities.length);
}

function pickHypothesisSet(signals: string[]): Hypothesis[] {
  const upperSignals = signals.map(s => s.toUpperCase());

  if (upperSignals.some(s => s.includes('MINIFIED') || s.includes('BUNDLE') || s.includes('BUILD_TOOL'))) {
    return MINIFIED_HYPOTHESES.map(h => ({ ...h }));
  }

  if (upperSignals.some(s => s.includes('AI_') || s.includes('GENERIC_IDENTIFIERS') || s.includes('EXCESSIVE_COMMENTS'))) {
    return AI_HYPOTHESES.map(h => ({ ...h }));
  }

  if (upperSignals.some(s => s.includes('STYLE_INCONSISTENCY'))) {
    return STYLE_ANOMALY_HYPOTHESES.map(h => ({ ...h }));
  }

  return [];
}

function evaluateNegativeHypotheses(
  signals: string[],
  findings: ForensicFinding[]
): Hypothesis[] {
  const upperSignals = signals.map(s => s.toUpperCase());
  const findingTypes = findings.map(f => f.type.toUpperCase());

  return NEGATIVE_HYPOTHESES.map(h => {
    let likelihood = 0.1;
    const evidence: string[] = [];

    switch (h.name) {
      case 'bundler output':
        if (upperSignals.some(s => s.includes('BUILD_TOOL') || s.includes('BUNDLE') || s.includes('MINIFIED_BUNDLE'))) {
          likelihood += 0.5;
          evidence.push('Build tool signature detected (webpack, esbuild, rollup, etc.)');
        }
        if (upperSignals.some(s => s.includes('MINIFIED'))) {
          likelihood += 0.3;
          evidence.push('Minified output characteristics');
        }
        if (upperSignals.some(s => s.includes('WEBPACK') || s.includes('ESBUILD') || s.includes('ROLLUP') || s.includes('BABEL') || s.includes('VITE'))) {
          likelihood += 0.2;
        }
        break;
      case 'transpiler transformation':
        if (upperSignals.some(s => s.includes('COMMONJS') || s.includes('ES_MODULE'))) {
          likelihood += 0.4;
          evidence.push('Module format conversion detected');
        }
        if (upperSignals.some(s => s.includes('BABEL') || s.includes('TYPESCRIPT') || s.includes('SWC'))) {
          likelihood += 0.3;
          evidence.push('Transpiler signature present');
        }
        if (upperSignals.some(s => s.includes('GENERIC_IDENTIFIERS') || s.includes('EXCESSIVE_COMMENTS'))) {
          likelihood += 0.1;
          evidence.push('Generated output patterns');
        }
        break;
      case 'vendored dependency':
        if (upperSignals.some(s => s.includes('MINIFIED') || s.includes('BUNDLE') || s.includes('NODE_MODULES'))) {
          likelihood += 0.5;
          evidence.push('Vendored third-party code detected');
        }
        if (findingTypes.some(t => t.includes('DEPENDENCY') || t.includes('LOCKFILE'))) {
          likelihood += 0.2;
          evidence.push('External dependency patterns');
        }
        break;
      case 'generated boilerplate':
        if (upperSignals.some(s => s.includes('AI_') || s.includes('EXCESSIVE_COMMENTS'))) {
          likelihood += 0.4;
          evidence.push('AI-typical comment patterns');
        }
        if (upperSignals.some(s => s.includes('EXPLANATORY'))) {
          likelihood += 0.3;
          evidence.push('Explanatory comments consistent with code generation');
        }
        if (findingTypes.some(t => t.includes('AGENT_') || t.includes('PROMPT'))) {
          likelihood -= 0.2;
          evidence.push('Agent manipulation signals present — reduces boilerplate likelihood');
        }
        break;
      case 'legitimate code pattern':
        if (findingTypes.length === 0 && upperSignals.length === 0) {
          likelihood += 0.6;
          evidence.push('No anomalous signals detected');
        }
        if (upperSignals.filter(s => s.includes('INCONSISTENCY')).length <= 1) {
          likelihood += 0.1;
          evidence.push('Style deviations are minimal');
        }
        if (findingTypes.every(t =>
          !t.includes('EVAL') && !t.includes('EXEC') && !t.includes('NETWORK') &&
          !t.includes('SECRET') && !t.includes('MALICIOUS')
        )) {
          likelihood += 0.2;
          evidence.push('No high-severity finding types present');
        }
        break;
      default:
        likelihood += 0.1;
    }

    return { ...h, likelihood: Math.max(0, Math.min(likelihood, 0.95)), evidence };
  });
}

function computeHypothesisLikelihood(
  hypotheses: Hypothesis[],
  signals: string[],
  findings: ForensicFinding[]
): Hypothesis[] {
  const upperSignals = signals.map(s => s.toUpperCase());
  const findingTypes = findings.map(f => f.type.toUpperCase());

  return hypotheses.map(h => {
    let likelihood = 0.1;
    const evidence: string[] = [];

    switch (h.name) {
      case 'generated artifact':
        if (upperSignals.some(s => s.includes('BUILD_TOOL'))) {
          likelihood += 0.4;
          evidence.push('Build tool signature detected');
        }
        if (upperSignals.some(s => s.includes('MINIFIED'))) {
          likelihood += 0.3;
          evidence.push('Minified code structure');
        }
        break;
      case 'imported third-party bundle':
        if (upperSignals.some(s => s.includes('BUILD_TOOL') || s.includes('MINIFIED_BUNDLE'))) {
          likelihood += 0.5;
          evidence.push('Bundle characteristics detected');
        }
        if (upperSignals.some(s => s.includes('WEBPACK') || s.includes('BABEL'))) {
          likelihood += 0.2;
        }
        break;
      case 'workstation compromise':
        if (upperSignals.some(s => s.includes('STYLE_INCONSISTENCY'))) {
          likelihood += 0.3;
          evidence.push('Style deviation from author baseline');
        }
        if (findingTypes.some(t => t.includes('SECRET') || t.includes('HARDCODED'))) {
          likelihood += 0.2;
          evidence.push('Secrets exposed in PR');
        }
        if (upperSignals.some(s => s.includes('MINIFIED'))) {
          likelihood += 0.2;
          evidence.push('Obfuscated code present');
        }
        break;
      case 'ai-assisted development':
      case 'agent-manipulated code':
        if (upperSignals.some(s => s.includes('AI_') || s.includes('EXCESSIVE_COMMENTS'))) {
          likelihood += 0.4;
          evidence.push('AI-typical code patterns');
        }
        if (upperSignals.some(s => s.includes('GENERIC_IDENTIFIERS'))) {
          likelihood += 0.2;
          evidence.push('Generic naming patterns');
        }
        if (h.name === 'agent-manipulated code' && findingTypes.some(t =>
          t.includes('EVAL') || t.includes('EXEC') || t.includes('NETWORK')
        )) {
          likelihood += 0.2;
          evidence.push('Findings consistent with agent-driven attack');
        }
        break;
      case 'typosquatting attempt':
        if (findingTypes.some(t => t.includes('TYPOSQUATTING'))) {
          likelihood += 0.6;
          evidence.push('Package name resembles popular package');
        }
        break;
      case 'dependency confusion':
        if (findingTypes.some(t => t.includes('PHANTOM') || t.includes('REGISTRY_POISONING'))) {
          likelihood += 0.6;
          evidence.push('Package resolution anomaly');
        }
        break;
      case 'accidental commit':
        if (findingTypes.some(t => t.includes('SECRET') || t.includes('HARDCODED'))) {
          likelihood += 0.4;
          evidence.push('Credential material in diff');
        }
        break;
      case 'credential harvesting':
        if (findingTypes.some(t => t.includes('SECRET') || t.includes('HARDCODED'))) {
          likelihood += 0.3;
          evidence.push('Credential material in diff');
        }
        if (findingTypes.some(t => t.includes('NETWORK') || t.includes('C2'))) {
          likelihood += 0.3;
          evidence.push('Network C2 communication');
        }
        break;
      default:
        likelihood += 0.1;
    }

    return { ...h, likelihood: Math.min(likelihood, 0.95), evidence };
  });
}

export function analyzeUncertainty(
  signals: ProvenanceSignal[],
  findings: ForensicFinding[],
  findingCategories?: string[]
): UncertaintyReport {
  const signalTypes = signals.map(s => s.type);
  const findingTypes = findings.map(f => f.type);

  const hypotheses = pickHypothesisSet(signalTypes.length > 0 ? signalTypes : (findingCategories || findingTypes));

  if (findingTypes.some(t => t.includes('SECRET') || t.includes('HARDCODED'))) {
    hypotheses.push(...SECRETS_HYPOTHESES.map(h => ({ ...h })));
  }
  if (findingTypes.some(t => t.includes('DEPENDENCY') || t.includes('REGISTRY') || t.includes('TYPOSQUATTING'))) {
    hypotheses.push(...SUPPLY_CHAIN_HYPOTHESES.map(h => ({ ...h })));
  }

  const evaluated = computeHypothesisLikelihood(hypotheses, signalTypes, findings);
  const negativeHypotheses = evaluateNegativeHypotheses(signalTypes, findings);

  const ranked = evaluated.sort((a, b) => b.likelihood - a.likelihood);
  const negativeRanked = negativeHypotheses.sort((a, b) => b.likelihood - a.likelihood);

  const primary = ranked[0] || {
    name: 'no clear explanation',
    likelihood: 1,
    evidence: [],
    confidence: 'low' as const,
  };

  const others = ranked.slice(1).filter(h => h.likelihood > 0.05);
  const topNegative = negativeRanked.slice(0, 3).filter(h => h.likelihood > 0.1);

  const probabilities = ranked.map(h => h.likelihood);
  const entropy = computeEntropy(probabilities);

  const confidenceLabel: 'high' | 'medium' | 'low' =
    primary.likelihood > 0.7 ? 'high' :
    primary.likelihood > 0.4 ? 'medium' : 'low';

  return { primary, alternatives: others, negativeHypotheses: topNegative, entropy, confidenceLabel };
}
