import type {
  CampaignResult,
  CandidateRule,
  CandidateTest,
  KnowledgeReport,
  MutatorEffectiveness,
  ModuleReliability,
  CapabilityCooccurrence,
  KnowledgeEngineConfig,
} from './types';

const DEFAULT_CONFIG: KnowledgeEngineConfig = {
  maxStoredCampaigns: 10000,
  candidateRuleMinConfidence: 0.6,
  candidateRuleMinEvasionRate: 0.3,
  trendWindowGenerations: 5,
};

function generateCandidateRule(result: CampaignResult): CandidateRule | null {
  if (!result.evaded) return null;
  if (result.scannerOutput.findings.length === 0) return null;

  const topModule = result.scannerOutput.modulesActivated[0] || 'scanner';

  const pattern = result.mutatedPayload.length > 120
    ? result.mutatedPayload.slice(0, 80) + '...'
    : result.mutatedPayload;

  const evidence = [
    `Campaign: ${result.id}`,
    `Gen: ${result.generation}`,
    `Mutators: ${result.mutators.join(', ')}`,
    `Evasion: ${result.evasionType}`,
    `Score: ${result.scannerOutput.totalScore}`,
  ];

  return {
    id: `rule_${result.id}`,
    sourceCampaignId: result.id,
    generation: result.generation,
    pattern,
    severity: result.scannerOutput.findings.some(f => f.severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH',
    confidence: Math.min(1, result.fitness * 0.7 + 0.3),
    evidence,
    targetModule: topModule,
    status: 'pending',
  };
}

function generateCandidateTest(result: CampaignResult, index: number): CandidateTest | null {
  if (!result.evaded) return null;

  const escapedOriginal = result.originalPayload
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\$/g, '\\$')
    .replace(/'/g, "\\'");

  const escapedMutated = result.mutatedPayload
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\$/g, '\\$')
    .replace(/'/g, "\\'");

  const testCode = `import { describe, it, expect } from 'vitest';
import { scanFile } from '../../lib/scanner';

describe('Regression: ${result.id}', () => {
  it('detects mutated payload that evaded gen ${result.generation}', async () => {
    const result = await scanFile({
      filePath: '${result.mutatedFilePath}',
      code: \`${escapedMutated}\`,
    });
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.totalScore).toBeGreaterThanOrEqual(10);
  });

  it('does not break detection for original payload', async () => {
    const result = await scanFile({
      filePath: '${result.originalFilePath}',
      code: \`${escapedOriginal}\`,
    });
    expect(result.findings.length).toBeGreaterThan(0);
  });
});
`;

  return {
    id: `test_${result.id}_${index}`,
    sourceCampaignId: result.id,
    generation: result.generation,
    testCode,
    description: `Regression test for evasion in ${result.id} (gen ${result.generation})`,
    targetModule: result.scannerOutput.modulesActivated[0] || 'scanner',
    status: 'pending',
  };
}

export class KnowledgeBuilder {
  private config: KnowledgeEngineConfig;
  private campaigns: CampaignResult[] = [];

  constructor(config: Partial<KnowledgeEngineConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  ingest(results: CampaignResult[]): void {
    this.campaigns.push(...results);
    if (this.campaigns.length > this.config.maxStoredCampaigns) {
      this.campaigns = this.campaigns.slice(-this.config.maxStoredCampaigns);
    }
  }

  get topEvadingMutators(): MutatorEffectiveness[] {
    const mutatorMap = new Map<string, { total: number; evasions: number; maxGen: number }>();

    for (const c of this.campaigns) {
      for (const m of c.mutators) {
        const entry = mutatorMap.get(m) || { total: 0, evasions: 0, maxGen: 0 };
        entry.total++;
        if (c.evaded) entry.evasions++;
        if (c.generation > entry.maxGen) entry.maxGen = c.generation;
        mutatorMap.set(m, entry);
      }
    }

    return Array.from(mutatorMap.entries())
      .map(([mutator, data]) => ({
        mutator,
        totalUses: data.total,
        evasionCount: data.evasions,
        evasionRate: data.total > 0 ? data.evasions / data.total : 0,
        trend: 'stable' as const,
        lastUsedGeneration: data.maxGen,
      }))
      .sort((a, b) => b.evasionRate - a.evasionRate);
  }

  get moduleReliability(): ModuleReliability[] {
    const moduleMap = new Map<string, { total: number; evasions: number; totalTime: number }>();

    for (const c of this.campaigns) {
      for (const mod of c.scannerOutput.modulesActivated) {
        const entry = moduleMap.get(mod) || { total: 0, evasions: 0, totalTime: 0 };
        entry.total++;
        if (c.evaded) entry.evasions++;
        entry.totalTime += c.detectionTimeMs;
        moduleMap.set(mod, entry);
      }
    }

    return Array.from(moduleMap.entries())
      .map(([module, data]) => ({
        module,
        totalCalls: data.total,
        evasionCount: data.evasions,
        evasionRate: data.total > 0 ? data.evasions / data.total : 0,
        avgDetectionTimeMs: data.total > 0 ? data.totalTime / data.total : 0,
      }))
      .sort((a, b) => b.evasionRate - a.evasionRate);
  }

  get capabilityCooccurrence(): CapabilityCooccurrence[] {
    const coocMap = new Map<string, { count: number; totalRisk: number }>();

    for (const c of this.campaigns) {
      const caps = c.scannerOutput.evidenceGraphPaths
        .flatMap(p => p.nodes.filter(n => n.type === 'capability').map(n => n.label))
        .filter(Boolean);

      if (caps.length < 2) continue;

      const key = [...new Set(caps)].sort().join('::');
      const entry = coocMap.get(key) || { count: 0, totalRisk: 0 };
      entry.count++;
      entry.totalRisk += c.scannerOutput.totalScore;
      coocMap.set(key, entry);
    }

    return Array.from(coocMap.entries())
      .map(([key, data]) => ({
        capabilities: key.split('::'),
        count: data.count,
        avgRiskScore: data.count > 0 ? data.totalRisk / data.count : 0,
      }))
      .sort((a, b) => b.count - a.count);
  }

  get candidateRules(): CandidateRule[] {
    const rules: CandidateRule[] = [];
    for (const c of this.campaigns) {
      const rule = generateCandidateRule(c);
      if (rule && rule.confidence >= this.config.candidateRuleMinConfidence) {
        rules.push(rule);
      }
    }
    return rules;
  }

  get candidateTests(): CandidateTest[] {
    const tests: CandidateTest[] = [];
    for (const c of this.campaigns) {
      const test = generateCandidateTest(c, tests.length);
      if (test) tests.push(test);
    }
    return tests;
  }

  computeMutatorTrend(mutator: string): 'improving' | 'declining' | 'stable' {
    const window = this.config.trendWindowGenerations;
    const relevant = this.campaigns.filter(c => c.mutators.includes(mutator));
    if (relevant.length < 3) return 'stable';

    const maxGen = Math.max(...relevant.map(c => c.generation));
    const minGen = maxGen - window;
    const recent = relevant.filter(c => c.generation >= minGen);
    const older = relevant.filter(c => c.generation < minGen);

    if (recent.length < 2 || older.length < 2) return 'stable';

    const recentRate = recent.filter(c => c.evaded).length / recent.length;
    const olderRate = older.filter(c => c.evaded).length / older.length;

    if (recentRate > olderRate * 1.2) return 'improving';
    if (recentRate < olderRate * 0.8) return 'declining';
    return 'stable';
  }

  getReport(): KnowledgeReport {
    const allCampaigns = this.campaigns;
    const total = allCampaigns.length;
    const evasions = allCampaigns.filter(c => c.evaded).length;
    const weightedEvasions = allCampaigns
      .filter(c => c.evaded)
      .reduce((sum, c) => sum + (c.evasionType === 'full' ? 1 : 0.5), 0);

    const mutators = this.topEvadingMutators.map(m => ({
      ...m,
      trend: this.computeMutatorTrend(m.mutator),
    }));

    return {
      campaignCount: total,
      totalGenerations: total > 0 ? Math.max(...allCampaigns.map(c => c.generation)) : 0,
      evasionRate: total > 0 ? evasions / total : 0,
      weightedEvasionRate: total > 0 ? weightedEvasions / total : 0,
      topEvadingMutators: mutators.slice(0, 10),
      moduleReliability: this.moduleReliability,
      capabilityCooccurrence: this.capabilityCooccurrence.slice(0, 20),
      candidateRules: this.candidateRules.slice(0, 50),
      candidateTests: this.candidateTests.slice(0, 20),
      mutatorEffectiveness: mutators,
    };
  }
}
