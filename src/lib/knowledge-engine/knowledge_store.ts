import type { CampaignResult, CandidateRule, CandidateTest, KnowledgeReport } from './types';
import { CampaignObserver } from './campaign_observer';
import { KnowledgeBuilder } from './knowledge_builder';

interface VersionedSnapshot {
  version: number;
  timestamp: string;
  report: KnowledgeReport;
  campaignIds: string[];
}

export class KnowledgeStore {
  private observer: CampaignObserver;
  private builder: KnowledgeBuilder;
  private snapshots: VersionedSnapshot[] = [];
  private acceptedRules: CandidateRule[] = [];
  private acceptedTests: CandidateTest[] = [];
  private currentVersion = 0;

  constructor(observer: CampaignObserver, builder: KnowledgeBuilder) {
    this.observer = observer;
    this.builder = builder;
  }

  acceptRule(ruleId: string): void {
    const rule = this.builder.candidateRules.find(r => r.id === ruleId);
    if (rule) {
      rule.status = 'accepted';
      this.acceptedRules.push(rule);
    }
  }

  rejectRule(ruleId: string): void {
    const rule = this.builder.candidateRules.find(r => r.id === ruleId);
    if (rule) {
      rule.status = 'rejected';
    }
  }

  acceptTest(testId: string): void {
    const test = this.builder.candidateTests.find(t => t.id === testId);
    if (test) {
      test.status = 'accepted';
      this.acceptedTests.push(test);
    }
  }

  getAcceptedRules(): CandidateRule[] {
    return this.acceptedRules;
  }

  getAcceptedTests(): CandidateTest[] {
    return this.acceptedTests;
  }

  snapshot(): VersionedSnapshot {
    this.currentVersion++;
    const campaigns = this.observer.getCampaigns();
    const report = this.builder.getReport();

    const snapshot: VersionedSnapshot = {
      version: this.currentVersion,
      timestamp: new Date().toISOString(),
      report,
      campaignIds: campaigns.map(c => c.id).slice(-100),
    };

    this.snapshots.push(snapshot);
    return snapshot;
  }

  getSnapshots(): readonly VersionedSnapshot[] {
    return this.snapshots;
  }

  getLatestSnapshot(): VersionedSnapshot | null {
    return this.snapshots.length > 0 ? this.snapshots[this.snapshots.length - 1] : null;
  }

  getVersionHistory(): Array<{ version: number; timestamp: string; evasionRate: number }> {
    return this.snapshots.map(s => ({
      version: s.version,
      timestamp: s.timestamp,
      evasionRate: s.report.evasionRate,
    }));
  }

  getEvasionRateTrend(): ('improving' | 'declining' | 'stable')[] {
    const rates = this.snapshots.map(s => s.report.evasionRate);
    const trend: ('improving' | 'declining' | 'stable')[] = [];

    for (let i = 1; i < rates.length; i++) {
      const diff = rates[i] - rates[i - 1];
      if (diff > 0.05) trend.push('improving');
      else if (diff < -0.05) trend.push('declining');
      else trend.push('stable');
    }

    return trend;
  }
}
