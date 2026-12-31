/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
/**
 * Fail-closed verdict regression (A1/A2).
 *
 * Guards the invariant: a scan that completed cleanly may PASS; a scan with any
 * detected findings, or one whose analysis is degraded/incomplete, must never be
 * surfaced as a green PASS anywhere in the pipeline (orchestrator → scanner →
 * report builder → worker check-run formatter).
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { createRequire } from 'node:module';
import path from 'node:path';
import { PRScannerService } from '../../core/engine/pr_scanner_service';
import { ExecutiveReportBuilder } from '../../core/engine/report_builder';

const require = createRequire(import.meta.url);
const cloudOrchestrator = require('../../core/engine/risk_orchestrator');
const workerOrchestrator = require(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'risk_orchestrator.js'));
const workerScanner = require(path.join(process.cwd(), 'packages', 'worker', 'core', 'scanner', 'index.js'));
const workerFormatter = require(path.join(process.cwd(), 'packages', 'worker', 'check-run-formatter.js'));

function stubGitHub() {
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    const u = String(url);
    let body: unknown = {};
    if (u.includes('/pulls/7/files')) {
      body = [{ filename: 'index.js', patch: '+const x = 1 + 2;\n', status: 'added' }];
    } else if (u.includes('/pulls?state=closed')) {
      body = [];
    } else if (u.includes('/pulls/7')) {
      body = { head: { sha: 'deadbeef' }, user: { login: 'alice' }, additions: 1 };
    }
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
  }));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('A1 regression: a genuinely clean PR produces PASS end-to-end', () => {
  it('scanPR of a benign one-line PR yields level1.status PASS', async () => {
    stubGitHub();
    const report: any = await PRScannerService.scanPR('acme/app', 7);

    expect(report.level1.status).toBe('PASS');
    expect(report.level1.filesAnalyzed).toBe(1);
    expect(report.scan_degraded).toBe(false);
  });
});

describe('A2 regression: Cloud RiskOrchestrator fail-closed semantics', () => {
  it('empty signals from a completed analysis → PASS', () => {
    const r = cloudOrchestrator.arbitrate([], 'balanced', { fingerprint: 'f', user: 'u' });
    expect(r.decision).toBe('PASS');
    expect(r.verdict).toBe('PASS');
    expect(r.impactScore).toBe(0);
  });

  it('empty signals from a DEGRADED analysis → UNKNOWN, never PASS', () => {
    const r = cloudOrchestrator.arbitrate([], 'balanced', { fingerprint: 'f', user: 'u', degraded: true });
    expect(r.decision).toBe('UNKNOWN');
    expect(r.verdict).toBe('UNKNOWN');
    expect(r.degraded).toBe(true);
  });

  it('detected signals are never silently PASSed', () => {
    const r = cloudOrchestrator.arbitrate(
      [{ type: 'ENV_ACCESS', severity: 'MEDIUM', riskLevel: 5, _file: 'a.js' }],
      'balanced',
      { fingerprint: 'f', user: 'u' },
    );
    expect(['REVIEW', 'BLOCK']).toContain(r.decision);
    expect(r.decision).not.toBe('PASS');
    expect(Number.isFinite(r.score)).toBe(true);
  });

  it('canonical fields (verdict/impactScore/confidence/trace) are always present', () => {
    const r = cloudOrchestrator.arbitrate([], 'balanced', { fingerprint: 'f', user: 'u' });
    expect(r.verdict).toBeDefined();
    expect(typeof r.impactScore).toBe('number');
    expect(typeof r.decisionConfidence).toBe('number');
    expect(Array.isArray(r.reasoningTrace)).toBe(true);
    expect(typeof r.metrics).toBe('object');
  });
});

describe('A2 regression: ExecutiveReportBuilder never renders degraded as PASS', () => {
  const base = { impactScore: 0, reasoningTrace: '{}', provenance: [], decision_hash: 'h', filesAnalyzed: 1 };

  it('maps UNKNOWN verdict to a non-PASS, Low-confidence report', () => {
    const report = ExecutiveReportBuilder.build('o/r', 1, { ...base, decision: 'UNKNOWN' });
    expect(report.level1.status).toBe('UNKNOWN');
    expect(report.level1.status).not.toBe('PASS');
    expect(report.level1.confidence).toBe('Low');
    expect(report.level1.recommendedAction).toBe('MANUAL_REVIEW_REQUIRED');
    expect(report.scan_degraded).toBe(true);
  });

  it('maps PASS to a clean report with scan_degraded=false', () => {
    const report = ExecutiveReportBuilder.build('o/r', 1, { ...base, decision: 'PASS' });
    expect(report.level1.status).toBe('PASS');
    expect(report.scan_degraded).toBe(false);
  });

  it('maps REVIEW to a non-PASS status', () => {
    const report = ExecutiveReportBuilder.build('o/r', 1, { ...base, decision: 'REVIEW', impactScore: 28 });
    expect(report.level1.status).toBe('REVIEW');
    expect(report.level1.status).not.toBe('PASS');
    expect(report.scan_degraded).toBe(false);
  });
});

describe('A2 regression: Worker RiskOrchestrator fail-closed semantics', () => {
  it('string severities can no longer produce NaN risk (false-green guard)', () => {
    const r = workerOrchestrator.arbitrate(
      [{ type: 'X', severity: 'MEDIUM', riskLevel: 5, intent: 'EXFILTRATION' }],
      'default',
      { repoId: 'r' },
    );
    expect(Number.isFinite(r.impactScore)).toBe(true);
    expect(r.impactScore).toBeGreaterThan(0);
  });

  it('severe findings → BLOCK', () => {
    const r = workerOrchestrator.arbitrate(
      [{ type: 'X', severity: 10, riskLevel: 10, intent: 'EXFILTRATION' }],
      'default',
      { repoId: 'r' },
    );
    expect(r.verdict).toBe('BLOCK');
    expect(r.impactScore).toBeGreaterThanOrEqual(0.7);
  });

  it('clean (no signals) → PASS', () => {
    const r = workerOrchestrator.arbitrate([], 'default', { repoId: 'r' });
    expect(r.verdict).toBe('PASS');
    expect(r.impactScore).toBe(0);
  });

  it('degraded (no signals) → UNKNOWN, never PASS', () => {
    const r = workerOrchestrator.arbitrate([], 'default', { repoId: 'r', degraded: true });
    expect(r.verdict).toBe('UNKNOWN');
    expect(r.degraded).toBe(true);
  });
});

describe('A2 regression: Worker finalizeVerdict wiring', () => {
  it('finding-bearing results get a verdict and numeric riskScore', () => {
    const results = workerScanner.finalizeVerdict(
      { rawAlerts: [{ type: 'OS_COMMAND_EXECUTION', riskLevel: 9, severity: 'HIGH', intent: 'EXECUTION' }] },
      [],
      'DEFAULT',
      { repoId: 'r', mode: 'local' },
    );
    expect(results.verdict).toBe('BLOCK');
    expect(Number.isFinite(results.riskScore)).toBe(true);
    expect(results.riskScore).toBeGreaterThan(0);
    expect(results.scan_degraded).toBeUndefined();
  });

  it('clean results → PASS with riskScore 0', () => {
    const results = workerScanner.finalizeVerdict({ rawAlerts: [] }, [], 'DEFAULT', { repoId: 'r', mode: 'local' });
    expect(results.verdict).toBe('PASS');
    expect(results.riskScore).toBe(0);
  });

  it('degraded analysis → UNKNOWN verdict and scan_degraded flag', () => {
    const results = workerScanner.finalizeVerdict({ rawAlerts: [] }, [], 'DEFAULT', {
      repoId: 'r',
      mode: 'local',
      degraded: true,
    });
    expect(results.verdict).toBe('UNKNOWN');
    expect(results.scan_degraded).toBe(true);
  });
});

describe('A2 regression: Worker check-run formatter fail-closed conclusions', () => {
  const job = { id: 'job-1', repo_full_name: 'acme/app', pr_number: 7, scan_type: 'PR' };

  it('clean scan → success', () => {
    const out = workerFormatter.formatCheckRunOutput(job, { rawAlerts: [], riskScore: 0, verdict: 'PASS' });
    expect(out.conclusion).toBe('success');
  });

  it('finding-bearing scan is never green', () => {
    const out = workerFormatter.formatCheckRunOutput(job, {
      rawAlerts: [{ type: 'ENV_ACCESS', riskLevel: 4, severity: 4 }],
      riskScore: 40,
      verdict: 'PASS',
    });
    expect(out.conclusion).not.toBe('success');
  });

  it('degraded scan → neutral, never green', () => {
    const out = workerFormatter.formatCheckRunOutput(job, {
      rawAlerts: [],
      riskScore: 0,
      verdict: 'PASS',
      scan_degraded: true,
    });
    expect(out.conclusion).toBe('neutral');
  });

  it('findings without a verdict → neutral, never green', () => {
    const out = workerFormatter.formatCheckRunOutput(job, {
      rawAlerts: [{ type: 'X', riskLevel: 4, severity: 4 }],
      riskScore: 40,
      verdict: undefined,
    });
    expect(out.conclusion).toBe('neutral');
  });

  it('critical scan → failure', () => {
    const out = workerFormatter.formatCheckRunOutput(job, {
      rawAlerts: [{ type: 'X', riskLevel: 9, severity: 9 }],
      riskScore: 90,
      verdict: 'BLOCK',
    });
    expect(out.conclusion).toBe('failure');
  });

  it('exports survive the ESM/CJS boundary (worker require parity)', () => {
    expect(typeof workerFormatter.formatCheckRunOutput).toBe('function');
    expect(typeof workerFormatter.classifyRisk).toBe('function');
    expect(typeof workerFormatter.buildSummaryLine).toBe('function');
  });
});
