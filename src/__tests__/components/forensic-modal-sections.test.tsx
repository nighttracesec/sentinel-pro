import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';

const REPO_DETAIL_PATH = path.resolve(__dirname, '../../components/RepoDetailView.tsx');
const content = fs.readFileSync(REPO_DETAIL_PATH, 'utf-8');

describe('Forensic Modal: All 12 sidebar tabs exist', () => {
  it('has OVERVIEW tab', () => {
    expect(content).toContain("[1] OVERVIEW");
  });

  it('has FINDINGS tab', () => {
    expect(content).toContain("[2] FINDINGS");
  });

  it('has RADAR tab', () => {
    expect(content).toContain("[3] RADAR");
  });

  it('has ATTACK PATH tab', () => {
    expect(content).toContain("[4] ATTACK PATH");
  });

  it('has ATTACK SURFACE tab', () => {
    expect(content).toContain("[5] ATTACK SURFACE");
  });

  it('has BUILD INTEL tab', () => {
    expect(content).toContain("[6] BUILD INTEL");
  });

  it('has SBOM tab', () => {
    expect(content).toContain("[7] SBOM");
  });

  it('has AI PATTERNS tab', () => {
    expect(content).toContain("[8] AI PATTERNS");
  });

  it('has DIFF & DEPS tab', () => {
    expect(content).toContain("[9] DIFF & DEPS");
  });

  it('has DELTA tab', () => {
    expect(content).toContain("[10] DELTA");
  });

  it('has VERIFICATION tab', () => {
    expect(content).toContain("[11] VERIFICATION");
  });

  it('has SIGNATURES tab', () => {
    expect(content).toContain("[12] SIGNATURES");
  });
});

describe('Forensic Modal: All 10 components are imported AND rendered', () => {
  it('imports and renders RadialCoverageChart', () => {
    expect(content).toContain("import RadialCoverageChart");
    expect(content).toContain("<RadialCoverageChart");
  });

  it('imports and renders AttackPathFlow', () => {
    expect(content).toContain("import AttackPathFlow");
    expect(content).toContain("<AttackPathFlow");
  });

  it('imports and renders AttackSurfaceGrid', () => {
    expect(content).toContain("import AttackSurfaceGrid");
    expect(content).toContain("<AttackSurfaceGrid");
  });

  it('imports and renders BuildIntelligencePanel', () => {
    expect(content).toContain("import BuildIntelligencePanel");
    expect(content).toContain("<BuildIntelligencePanel");
  });

  it('imports and renders SBOMView', () => {
    expect(content).toContain("import SBOMView");
    expect(content).toContain("<SBOMView");
  });

  it('imports and renders AIPatternFindings', () => {
    expect(content).toContain("import AIPatternFindings");
    expect(content).toContain("<AIPatternFindings");
  });

  it('imports and renders SecurityDiffPanel', () => {
    expect(content).toContain("import SecurityDiffPanel");
    expect(content).toContain("<SecurityDiffPanel");
  });

  it('imports and renders CorrelatedFindingsPanel', () => {
    expect(content).toContain("import CorrelatedFindingsPanel");
    expect(content).toContain("<CorrelatedFindingsPanel");
  });

  it('imports and renders SecurityDeltaPanel', () => {
    expect(content).toContain("import SecurityDeltaPanel");
    expect(content).toContain("<SecurityDeltaPanel");
  });

  it('imports and renders VerificationCheckTable', () => {
    expect(content).toContain("import VerificationCheckTable");
    expect(content).toContain("<VerificationCheckTable");
  });
});

describe('Forensic Modal: No hardcoded author data', () => {
  it('does not have hardcoded created_at "2019-12-31"', () => {
    expect(content).not.toContain('"2019-12-31T00:00:00Z"');
  });

  it('does not have hardcoded public_repos: 12', () => {
    expect(content).not.toContain('public_repos: 12');
  });

  it('does not have hardcoded followers: 45', () => {
    expect(content).not.toContain('followers: 45');
  });

  it('reads author data from completedLog.metadata', () => {
    expect(content).toContain('completedLog.metadata?.author?.created_at');
    expect(content).toContain('completedLog.metadata?.author?.public_repos');
    expect(content).toContain('completedLog.metadata?.author?.followers');
  });
});

describe('Forensic Modal: Execution Logs section exists', () => {
  it('has Execution Logs section header', () => {
    expect(content).toContain('Execution Logs & Events');
  });

  it('has showLogsTable toggle', () => {
    expect(content).toContain('showLogsTable');
    expect(content).toContain('COLLAPSE');
    expect(content).toContain('EXPAND');
  });

  it('has pin/unpin functionality', () => {
    expect(content).toContain('handleTogglePin');
    expect(content).toContain('Unpin log');
  });

  it('has delete functionality', () => {
    expect(content).toContain('handleDeleteLog');
    expect(content).toContain('Delete');
  });

  it('has note functionality', () => {
    expect(content).toContain('handleUpdateNote');
    expect(content).toContain('Note');
  });

  it('has View Scan button that opens forensic modal', () => {
    expect(content).toContain('View Scan');
    expect(content).toContain('setIsViewingForensics(true)');
  });

  it('has Clear All Logs button', () => {
    expect(content).toContain('Clear All Logs');
    expect(content).toContain('handleClearAllLogs');
  });

  it('has date filter input', () => {
    expect(content).toContain('type="date"');
    expect(content).toContain('setFilterDate');
  });
});

describe('Forensic Modal: Metadata propagation to modal', () => {
  it('passes verificationChecks to modal', () => {
    expect(content).toContain('verificationChecks: log.metadata?.verificationChecks');
  });

  it('passes buildIntelligence to modal', () => {
    expect(content).toContain('buildIntelligence: log.metadata?.buildIntelligence');
  });

  it('passes sbom to modal', () => {
    expect(content).toContain('sbom: log.metadata?.sbom');
  });

  it('passes delta to modal', () => {
    expect(content).toContain('delta: log.metadata?.delta');
  });

  it('passes aiPatterns to modal', () => {
    expect(content).toContain('aiPatterns: log.metadata?.aiPatterns');
  });

  it('passes differential to modal', () => {
    expect(content).toContain('differential: log.metadata?.differential');
  });
});

describe('PRCard: Pokemon card themes exist', () => {
  const PRCARD_PATH = path.resolve(__dirname, '../../components/PRCard.tsx');
  const prcard = fs.readFileSync(PRCARD_PATH, 'utf-8');

  it('has unscanned theme (green)', () => {
    expect(prcard).toContain('unscanned:');
    expect(prcard).toContain('emerald');
  });

  it('has scanning theme (cyan)', () => {
    expect(prcard).toContain('scanning:');
    expect(prcard).toContain('cyan');
  });

  it('has clean theme (gold/amber)', () => {
    expect(prcard).toContain('clean:');
    expect(prcard).toContain('amber');
  });

  it('has warning theme (orange)', () => {
    expect(prcard).toContain('warning:');
    expect(prcard).toContain('orange');
  });

  it('has critical theme (red)', () => {
    expect(prcard).toContain('critical:');
    expect(prcard).toContain('red');
  });

  it('has holographic overlay animation', () => {
    expect(prcard).toContain('holo-card-sheen');
  });

  it('shows top finding preview', () => {
    expect(prcard).toContain('ABILITY / THREAT PREVIEW');
  });

  it('shows findings count', () => {
    expect(prcard).toContain('findingsCount');
  });
});

describe('ScanJobMetadata type: has all required fields', () => {
  const TYPES_PATH = path.resolve(__dirname, '../../types/index.ts');
  const types = fs.readFileSync(TYPES_PATH, 'utf-8');

  it('has verificationChecks field', () => {
    expect(types).toContain('verificationChecks?');
  });

  it('has buildIntelligence field', () => {
    expect(types).toContain('buildIntelligence?');
  });

  it('has sbom field', () => {
    expect(types).toContain('sbom?');
  });

  it('has delta field', () => {
    expect(types).toContain('delta?');
  });
});
