import { describe, it, expect } from 'vitest';
import { CampaignObserver } from '../../lib/knowledge-engine/campaign_observer';
import { KnowledgeBuilder } from '../../lib/knowledge-engine/knowledge_builder';
import { KnowledgeStore } from '../../lib/knowledge-engine/knowledge_store';
import type { ScannerSnapshot } from '../../lib/knowledge-engine/types';

function makeSnapshot(overrides: Partial<ScannerSnapshot> = {}): ScannerSnapshot {
  return {
    totalScore: 45,
    findings: [{
      type: 'OS_COMMAND_EXECUTION',
      severity: 'HIGH',
      riskLevel: 8,
      message: 'Test finding',
      _file: 'test.ts',
    }],
    criticalComponents: null,
    distributedRisk: null,
    evidenceGraphPaths: [{
      nodes: [{ id: 'cap1', type: 'capability', label: 'Remote Code Execution', data: {}, severity: 8 }],
      edges: [],
      riskScore: 8,
      cumulativeRisk: 8,
      description: 'Test path',
      crossFile: false,
    }],
    exploitationPaths: null,
    uncertainty: null,
    modulesActivated: ['critical_components', 'distributed_risk'],
    ...overrides,
  };
}

describe('CampaignObserver', () => {
  it('records a campaign with generated id and timestamp', () => {
    const obs = new CampaignObserver();
    const result = obs.recordCampaign({
      generation: 1,
      campaignIndex: 0,
      originalPayload: 'console.log("hello")',
      mutatedPayload: 'eval("console.log(\\"hello\\")")',
      originalFilePath: 'src/test.ts',
      mutators: ['string_encoding'],
      fitness: 0.85,
      scannerOutput: makeSnapshot(),
      detectionTimeMs: 120,
    });
    expect(result.id).toMatch(/^camp_/);
    expect(result.timestamp).toBeTruthy();
    expect(result.generation).toBe(1);
    expect(result.campaignIndex).toBe(0);
  });

  it('computes AST diff between original and mutated', () => {
    const obs = new CampaignObserver();
    const result = obs.recordCampaign({
      generation: 1,
      campaignIndex: 0,
      originalPayload: 'line1\nline2\nline3',
      mutatedPayload: 'line1\nline2\nline3\nline4\nline5',
      originalFilePath: 'src/test.ts',
      mutators: ['insertion'],
      fitness: 0.5,
      scannerOutput: makeSnapshot(),
      detectionTimeMs: 100,
    });
    expect(result.astDiff).toBeDefined();
    expect(result.astDiff!.nodesAdded).toBe(2);
    expect(result.astDiff!.nodesRemoved).toBe(0);
    expect(result.astDiff!.structuralSimilarity).toBeGreaterThan(0.5);
  });

  it('determines full evasion when no findings', () => {
    const obs = new CampaignObserver();
    const result = obs.recordCampaign({
      generation: 1,
      campaignIndex: 0,
      originalPayload: 'test',
      mutatedPayload: 'mutated',
      originalFilePath: 'src/test.ts',
      mutators: ['full_evasion'],
      fitness: 0.9,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 50,
    });
    expect(result.evaded).toBe(true);
    expect(result.evasionType).toBe('full');
  });

  it('determines partial evasion when score is low', () => {
    const obs = new CampaignObserver();
    const result = obs.recordCampaign({
      generation: 1,
      campaignIndex: 0,
      originalPayload: 'test',
      mutatedPayload: 'mutated',
      originalFilePath: 'src/test.ts',
      mutators: ['partial_evasion'],
      fitness: 0.5,
      scannerOutput: makeSnapshot({ totalScore: 5, findings: [{ type: 'LOW_RISK', severity: 'LOW', riskLevel: 2, message: 'low', _file: 'test.ts' }] }),
      detectionTimeMs: 30,
    });
    expect(result.evaded).toBe(true);
    expect(result.evasionType).toBe('partial');
  });

  it('determines no evasion when score is high', () => {
    const obs = new CampaignObserver();
    const result = obs.recordCampaign({
      generation: 1,
      campaignIndex: 0,
      originalPayload: 'test',
      mutatedPayload: 'mutated',
      originalFilePath: 'src/test.ts',
      mutators: ['no_evasion'],
      fitness: 0.2,
      scannerOutput: makeSnapshot({ totalScore: 85 }),
      detectionTimeMs: 200,
    });
    expect(result.evaded).toBe(false);
    expect(result.evasionType).toBe('none');
  });

  it('returns campaigns filtered by generation', () => {
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m1'], fitness: 0.5,
      scannerOutput: makeSnapshot(), detectionTimeMs: 10,
    });
    obs.recordCampaign({
      generation: 1, campaignIndex: 1, originalPayload: 'c', mutatedPayload: 'd',
      originalFilePath: 'src/test.ts', mutators: ['m2'], fitness: 0.6,
      scannerOutput: makeSnapshot(), detectionTimeMs: 10,
    });
    obs.recordCampaign({
      generation: 2, campaignIndex: 0, originalPayload: 'e', mutatedPayload: 'f',
      originalFilePath: 'src/test.ts', mutators: ['m1'], fitness: 0.7,
      scannerOutput: makeSnapshot(), detectionTimeMs: 10,
    });
    expect(obs.getCampaignsByGeneration(1)).toHaveLength(2);
    expect(obs.getCampaignsByGeneration(2)).toHaveLength(1);
    expect(obs.getCampaignsByGeneration(3)).toHaveLength(0);
  });

  it('returns recent campaigns', () => {
    const obs = new CampaignObserver();
    for (let i = 0; i < 10; i++) {
      obs.recordCampaign({
        generation: 1, campaignIndex: i, originalPayload: `${i}`, mutatedPayload: `${i}m`,
        originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
        scannerOutput: makeSnapshot(), detectionTimeMs: 10,
      });
    }
    expect(obs.getRecentCampaigns(3)).toHaveLength(3);
  });

  it('clears all campaigns', () => {
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot(), detectionTimeMs: 10,
    });
    expect(obs.getCampaigns()).toHaveLength(1);
    obs.clear();
    expect(obs.getCampaigns()).toHaveLength(0);
  });
});

describe('KnowledgeBuilder', () => {
  it('ingests campaigns and produces a report', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['string_encoding'], fitness: 0.8,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 50,
    });
    builder.ingest([...obs.getCampaigns()]);
    const report = builder.getReport();
    expect(report.campaignCount).toBe(1);
    expect(report.evasionRate).toBe(1);
  });

  it('computes top evading mutators', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['high_evader'], fitness: 0.9,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 10,
    });
    obs.recordCampaign({
      generation: 1, campaignIndex: 1, originalPayload: 'c', mutatedPayload: 'd',
      originalFilePath: 'src/test.ts', mutators: ['low_evader'], fitness: 0.1,
      scannerOutput: makeSnapshot(),
      detectionTimeMs: 10,
    });
    obs.recordCampaign({
      generation: 1, campaignIndex: 2, originalPayload: 'e', mutatedPayload: 'f',
      originalFilePath: 'src/test.ts', mutators: ['high_evader'], fitness: 0.8,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 10,
    });
    builder.ingest([...obs.getCampaigns()]);
    const top = builder.topEvadingMutators;
    const high = top.find(m => m.mutator === 'high_evader');
    const low = top.find(m => m.mutator === 'low_evader');
    expect(high).toBeDefined();
    expect(high!.evasionRate).toBe(1);
    expect(low).toBeDefined();
    expect(low!.evasionRate).toBe(0);
  });

  it('computes module reliability', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot({ modulesActivated: ['critical_components', 'evidence_graph'], totalScore: 0, findings: [] }),
      detectionTimeMs: 100,
    });
    obs.recordCampaign({
      generation: 1, campaignIndex: 1, originalPayload: 'c', mutatedPayload: 'd',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot({ modulesActivated: ['critical_components'], totalScore: 80 }),
      detectionTimeMs: 200,
    });
    builder.ingest([...obs.getCampaigns()]);
    const reliability = builder.moduleReliability;
    const cc = reliability.find(m => m.module === 'critical_components');
    const eg = reliability.find(m => m.module === 'evidence_graph');
    expect(cc).toBeDefined();
    expect(cc!.totalCalls).toBe(2);
    expect(eg).toBeDefined();
    expect(eg!.totalCalls).toBe(1);
    expect(eg!.evasionRate).toBe(1);
  });

  it('computes capability co-occurrence', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot({
        evidenceGraphPaths: [
          { nodes: [{ id: 'c1', type: 'capability', label: 'RCE', data: {}, severity: 8 }], edges: [], riskScore: 8, cumulativeRisk: 8, description: 'p1', crossFile: false },
          { nodes: [{ id: 'c2', type: 'capability', label: 'Exfiltration', data: {}, severity: 6 }], edges: [], riskScore: 6, cumulativeRisk: 6, description: 'p2', crossFile: false },
        ],
      }),
      detectionTimeMs: 10,
    });
    builder.ingest([...obs.getCampaigns()]);
    const cooc = builder.capabilityCooccurrence;
    expect(cooc.length).toBeGreaterThanOrEqual(1);
    expect(cooc[0].capabilities).toContain('RCE');
    expect(cooc[0].capabilities).toContain('Exfiltration');
  });

  it('generates candidate rules from evaded campaigns', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'console.log("safe")', mutatedPayload: 'eval(console.log("unsafe"))',
      originalFilePath: 'src/test.ts', mutators: ['string_encoding'], fitness: 0.85,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [{ type: 'HIDDEN_PAYLOAD', severity: 'CRITICAL', riskLevel: 10, message: 'hidden', _file: 'test.ts' }] }),
      detectionTimeMs: 50,
    });
    builder.ingest([...obs.getCampaigns()]);
    const rules = builder.candidateRules;
    expect(rules.length).toBeGreaterThanOrEqual(1);
    expect(rules[0].sourceCampaignId).toBeTruthy();
    expect(rules[0].severity).toBe('CRITICAL');
    expect(rules[0].confidence).toBeGreaterThanOrEqual(0.6);
    expect(rules[0].status).toBe('pending');
  });

  it('generates candidate tests from evaded campaigns', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'original code', mutatedPayload: 'mutated code',
      originalFilePath: 'src/test.ts', mutators: ['full_evasion'], fitness: 0.9,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 30,
    });
    builder.ingest([...obs.getCampaigns()]);
    const tests = builder.candidateTests;
    expect(tests.length).toBeGreaterThanOrEqual(1);
    expect(tests[0].testCode).toContain('describe');
    expect(tests[0].testCode).toContain('Regression');
    expect(tests[0].status).toBe('pending');
  });

  it('computes mutator trends', () => {
    const builder = new KnowledgeBuilder({ trendWindowGenerations: 3 });
    const obs = new CampaignObserver();
    for (let gen = 1; gen <= 6; gen++) {
      for (let i = 0; i < 5; i++) {
        obs.recordCampaign({
          generation: gen, campaignIndex: i, originalPayload: `${gen}-${i}`, mutatedPayload: `${gen}-${i}m`,
          originalFilePath: 'src/test.ts', mutators: ['trend_mutator'], fitness: gen > 4 ? 0.9 : 0.3,
          scannerOutput: makeSnapshot(gen > 4 ? { totalScore: 0, findings: [] } : { totalScore: 80 }),
          detectionTimeMs: 10,
        });
      }
    }
    builder.ingest([...obs.getCampaigns()]);
    const trend = builder.computeMutatorTrend('trend_mutator');
    expect(['improving', 'declining', 'stable']).toContain(trend);
  });

  it('produces full knowledge report', () => {
    const builder = new KnowledgeBuilder();
    const obs = new CampaignObserver();
    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m1'], fitness: 0.5,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 10,
    });
    obs.recordCampaign({
      generation: 1, campaignIndex: 1, originalPayload: 'c', mutatedPayload: 'd',
      originalFilePath: 'src/test.ts', mutators: ['m2'], fitness: 0.3,
      scannerOutput: makeSnapshot({ totalScore: 90 }),
      detectionTimeMs: 20,
    });
    builder.ingest([...obs.getCampaigns()]);
    const report = builder.getReport();
    expect(report.campaignCount).toBe(2);
    expect(report.totalGenerations).toBe(1);
    expect(typeof report.evasionRate).toBe('number');
    expect(typeof report.weightedEvasionRate).toBe('number');
    expect(Array.isArray(report.topEvadingMutators)).toBe(true);
    expect(Array.isArray(report.moduleReliability)).toBe(true);
    expect(Array.isArray(report.capabilityCooccurrence)).toBe(true);
    expect(Array.isArray(report.candidateRules)).toBe(true);
    expect(Array.isArray(report.candidateTests)).toBe(true);
    expect(Array.isArray(report.mutatorEffectiveness)).toBe(true);
  });
});

describe('KnowledgeStore', () => {
  it('creates versioned snapshots', () => {
    const obs = new CampaignObserver();
    const builder = new KnowledgeBuilder();
    const store = new KnowledgeStore(obs, builder);

    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 10,
    });
    builder.ingest([...obs.getCampaigns()]);
    const snap = store.snapshot();
    expect(snap.version).toBe(1);
    expect(snap.timestamp).toBeTruthy();
    expect(snap.report.campaignCount).toBe(1);
  });

  it('maintains version history across snapshots', () => {
    const obs = new CampaignObserver();
    const builder = new KnowledgeBuilder();
    const store = new KnowledgeStore(obs, builder);

    const snap1 = store.snapshot();
    expect(snap1.version).toBe(1);

    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.5,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [] }),
      detectionTimeMs: 10,
    });
    builder.ingest([...obs.getCampaigns()]);
    const snap2 = store.snapshot();
    expect(snap2.version).toBe(2);

    expect(store.getSnapshots()).toHaveLength(2);
    expect(store.getLatestSnapshot()!.version).toBe(2);
  });

  it('accepts and rejects rules', () => {
    const obs = new CampaignObserver();
    const builder = new KnowledgeBuilder();
    const store = new KnowledgeStore(obs, builder);

    obs.recordCampaign({
      generation: 1, campaignIndex: 0, originalPayload: 'a', mutatedPayload: 'b',
      originalFilePath: 'src/test.ts', mutators: ['m'], fitness: 0.85,
      scannerOutput: makeSnapshot({ totalScore: 0, findings: [{ type: 'TEST', severity: 'HIGH', riskLevel: 5, message: 'test', _file: 'test.ts' }] }),
      detectionTimeMs: 10,
    });
    builder.ingest([...obs.getCampaigns()]);
    const rules = builder.candidateRules;
    expect(rules.length).toBeGreaterThanOrEqual(1);
    store.acceptRule(rules[0].id);
    expect(store.getAcceptedRules()).toHaveLength(1);
    expect(store.getAcceptedRules()[0].id).toBe(rules[0].id);
    store.rejectRule(rules[0].id);
    expect(store.getAcceptedRules()).toHaveLength(1);
    expect(store.getAcceptedRules()[0].status).toBe('accepted');
  });

  it('tracks evasion rate trend across versions', () => {
    const obs = new CampaignObserver();
    const builder = new KnowledgeBuilder();
    const store = new KnowledgeStore(obs, builder);

    store.snapshot();
    expect(store.getVersionHistory()).toHaveLength(1);
    expect(store.getEvasionRateTrend()).toHaveLength(0);
  });

  it('returns null for latest snapshot when empty', () => {
    const obs = new CampaignObserver();
    const builder = new KnowledgeBuilder();
    const store = new KnowledgeStore(obs, builder);
    expect(store.getLatestSnapshot()).toBeNull();
  });
});
