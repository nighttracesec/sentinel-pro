import type { ForensicFinding } from '@/types';
import type { CriticalComponentReport } from '../scanner/critical_components';
import type { DistributedRiskReport } from '../scanner/distributed_risk';
import type { PathResult } from '../scanner/evidence_graph';
import type { ExploitationPathResult } from '../scanner/exploitation_path';
import type { UncertaintyReport } from '../scanner/uncertainty_engine';

export interface ASTDiff {
  nodesAdded: number;
  nodesRemoved: number;
  edgesChanged: number;
  structuralSimilarity: number;
}

export interface ScannerSnapshot {
  totalScore: number;
  findings: ForensicFinding[];
  criticalComponents: CriticalComponentReport | null;
  distributedRisk: DistributedRiskReport | null;
  evidenceGraphPaths: PathResult[];
  exploitationPaths: ExploitationPathResult | null;
  uncertainty: UncertaintyReport | null;
  modulesActivated: string[];
}

export interface CampaignResult {
  id: string;
  generation: number;
  campaignIndex: number;
  timestamp: string;
  originalPayload: string;
  mutatedPayload: string;
  originalFilePath: string;
  mutatedFilePath: string;
  astDiff: ASTDiff | null;
  mutators: string[];
  fitness: number;
  scannerOutput: ScannerSnapshot;
  evaded: boolean;
  evasionType: 'full' | 'partial' | 'none';
  detectionTimeMs: number;
}

export interface CandidateRule {
  id: string;
  sourceCampaignId: string;
  generation: number;
  pattern: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: number;
  evidence: string[];
  targetModule: string;
  status: 'pending' | 'accepted' | 'modified' | 'rejected';
}

export interface CandidateTest {
  id: string;
  sourceCampaignId: string;
  generation: number;
  testCode: string;
  description: string;
  targetModule: string;
  status: 'pending' | 'accepted' | 'modified' | 'rejected';
}

export interface MutatorEffectiveness {
  mutator: string;
  totalUses: number;
  evasionCount: number;
  evasionRate: number;
  trend: 'improving' | 'declining' | 'stable';
  lastUsedGeneration: number;
}

export interface ModuleReliability {
  module: string;
  totalCalls: number;
  evasionCount: number;
  evasionRate: number;
  avgDetectionTimeMs: number;
}

export interface CapabilityCooccurrence {
  capabilities: string[];
  count: number;
  avgRiskScore: number;
}

export interface KnowledgeReport {
  campaignCount: number;
  totalGenerations: number;
  evasionRate: number;
  weightedEvasionRate: number;
  topEvadingMutators: MutatorEffectiveness[];
  moduleReliability: ModuleReliability[];
  capabilityCooccurrence: CapabilityCooccurrence[];
  candidateRules: CandidateRule[];
  candidateTests: CandidateTest[];
  mutatorEffectiveness: MutatorEffectiveness[];
}

export interface KnowledgeEngineConfig {
  maxStoredCampaigns: number;
  candidateRuleMinConfidence: number;
  candidateRuleMinEvasionRate: number;
  trendWindowGenerations: number;
}
