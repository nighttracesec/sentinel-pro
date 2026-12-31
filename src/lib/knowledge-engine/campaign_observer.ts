import type { CampaignResult, ASTDiff, ScannerSnapshot } from './types';

let campaignIdCounter = 0;

function generateCampaignId(): string {
  campaignIdCounter++;
  const ts = Date.now().toString(36);
  return `camp_${ts}_${campaignIdCounter}`;
}

function computeASTDiff(original: string, mutated: string): ASTDiff {
  const origLines = original.split('\n');
  const mutLines = mutated.split('\n');
  const added = mutLines.filter(l => !origLines.includes(l)).length;
  const removed = origLines.filter(l => !mutLines.includes(l)).length;
  const total = Math.max(origLines.length, mutLines.length);
  const similarity = total > 0 ? 1 - (added + removed) / (total * 2) : 1;

  return {
    nodesAdded: added,
    nodesRemoved: removed,
    edgesChanged: Math.abs(origLines.length - mutLines.length),
    structuralSimilarity: Math.max(0, Math.min(1, similarity)),
  };
}

function determineEvasionType(findingsCount: number, totalScore: number): 'full' | 'partial' | 'none' {
  if (findingsCount === 0) return 'full';
  if (totalScore < 20) return 'partial';
  return 'none';
}

export class CampaignObserver {
  private results: CampaignResult[] = [];

  recordCampaign(params: {
    generation: number;
    campaignIndex: number;
    originalPayload: string;
    mutatedPayload: string;
    originalFilePath: string;
    mutators: string[];
    fitness: number;
    scannerOutput: ScannerSnapshot;
    detectionTimeMs: number;
  }): CampaignResult {
    const result: CampaignResult = {
      id: generateCampaignId(),
      generation: params.generation,
      campaignIndex: params.campaignIndex,
      timestamp: new Date().toISOString(),
      originalPayload: params.originalPayload,
      mutatedPayload: params.mutatedPayload,
      originalFilePath: params.originalFilePath,
      mutatedFilePath: params.originalFilePath.replace(/(\.\w+)$/, '_mutated$1'),
      astDiff: computeASTDiff(params.originalPayload, params.mutatedPayload),
      mutators: params.mutators,
      fitness: params.fitness,
      scannerOutput: params.scannerOutput,
      evaded: params.scannerOutput.findings.length === 0 || params.scannerOutput.totalScore < 10,
      evasionType: determineEvasionType(params.scannerOutput.findings.length, params.scannerOutput.totalScore),
      detectionTimeMs: params.detectionTimeMs,
    };

    this.results.push(result);
    return result;
  }

  getCampaigns(): readonly CampaignResult[] {
    return this.results;
  }

  getCampaignsByGeneration(generation: number): CampaignResult[] {
    return this.results.filter(r => r.generation === generation);
  }

  getRecentCampaigns(count: number): CampaignResult[] {
    return this.results.slice(-count);
  }

  clear(): void {
    this.results = [];
  }
}
