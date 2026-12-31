'use strict';

const APP_URL = process.env.NEXT_PUBLIC_APP_URL || process.env.APP_URL || 'https://sentinel-psi-nine.vercel.app';

export function classifyRisk(score) {
  if (score >= 80) return { band: 'CRITICAL', conclusion: 'failure', color: 'red' };
  if (score >= 50) return { band: 'HIGH', conclusion: 'failure', color: 'orange' };
  if (score >= 20) return { band: 'SUSPICIOUS', conclusion: 'neutral', color: 'yellow' };
  return { band: 'INFO', conclusion: 'success', color: 'green' };
}

export function buildSummaryLine(score, verdict) {
  if (verdict === 'PASS' || score < 20) return 'No suspicious activity detected.';
  if (score < 50) return 'Low-risk findings detected — review recommended before merge.';
  if (score < 80) return 'Multiple findings require attention — manual review advised.';
  return 'High-confidence threats detected — merge blocked until resolved.';
}

function buildRiskComposition(findings) {
  if (!findings || findings.length === 0) return {};
  const engines = {};
  let total = 0;
  for (const f of findings) {
    const engine = f.source_engine || f.type || 'OTHER';
    const weight = f.riskLevel || 1;
    engines[engine] = (engines[engine] || 0) + weight;
    total += weight;
  }
  if (total === 0) return {};
  const composition = {};
  for (const [key, val] of Object.entries(engines)) {
    composition[key] = Math.round((val / total) * 100);
  }
  return composition;
}

function buildTopEvidence(findings, maxCount = 3) {
  if (!findings || findings.length === 0) return [];
  const sorted = [...findings].sort((a, b) => (b.riskLevel || 0) - (a.riskLevel || 0));
  return sorted.slice(0, maxCount).map(f => {
    const fileMatch = f.message ? f.message.match(/'([^']+)'$/) : null;
    return {
      type: f.type || 'UNKNOWN',
      riskLevel: f.riskLevel || 0,
      file: fileMatch ? fileMatch[1] : (f.path || 'unknown'),
      description: f.description || f.message || '',
      confidence: f.metadata?.confidence || 'MEDIUM',
    };
  });
}

function buildTechnicalSummary(job, scanResults) {
  return {
    filesScanned: scanResults.filesScanned || 0,
    prNumber: job.pr_number || null,
    repoFullName: job.repo_full_name,
    scanTimeMs: scanResults.execution_time_ms || 0,
    totalFindings: (scanResults.rawAlerts || []).length,
  };
}

function buildChangeRisk(scanType, scanResults) {
  if (scanType === 'BASELINE' || !scanResults.previousRisk) {
    return null;
  }
  const current = scanResults.riskScore || 0;
  const previous = scanResults.previousRisk || 0;
  return { previous, current, delta: current - previous };
}

function flattenFindings(scanResults) {
  const rawAlerts = scanResults.rawAlerts || [];
  if (rawAlerts.length > 0 && typeof rawAlerts[0] === 'object') return rawAlerts;
  if (rawAlerts.length > 0 && typeof rawAlerts[0] === 'string') {
    return rawAlerts.map((msg, i) => ({
      type: 'FINDING',
      riskLevel: 5,
      message: msg,
      source_engine: 'UNKNOWN',
      metadata: { confidence: 'MEDIUM' },
    }));
  }
  return [];
}

function isDegradedScan(scanResults) {
  return !!scanResults && (
    scanResults.scan_degraded === true ||
    scanResults.scan_incomplete === true ||
    !!scanResults.scannerError
  );
}

// Fail-closed conclusion resolution: a check run can only be green (success)
// when the analysis genuinely completed AND found nothing. Any degraded,
// unverifiable, or finding-bearing scan is neutral or failing — never green.
function resolveCheckConclusion(score, verdict, findingCount, degraded) {
  if (degraded) {
    return {
      conclusion: 'neutral',
      summary: 'Scan analysis incomplete — a verdict cannot be trusted. Manual review required.',
    };
  }
  if (findingCount > 0) {
    const band = classifyRisk(score).band;
    if (band === 'CRITICAL' || band === 'HIGH') {
      return { conclusion: 'failure', summary: 'High-confidence threats detected — merge blocked until resolved.' };
    }
    if (band === 'SUSPICIOUS') {
      return { conclusion: 'neutral', summary: 'Multiple findings require attention — manual review advised.' };
    }
    return { conclusion: 'neutral', summary: 'Findings detected — review recommended before merge.' };
  }
  return { conclusion: classifyRisk(score).conclusion, summary: buildSummaryLine(score, verdict) };
}

export function formatCheckRunOutput(job, scanResults) {
  const score = scanResults.riskScore || 0;
  const findings = flattenFindings(scanResults);
  const degraded = isDegradedScan(scanResults) || (findings.length > 0 && !scanResults.verdict);
  const { conclusion, summary } = resolveCheckConclusion(score, scanResults.verdict, findings.length, degraded);
  const { band, color } = classifyRisk(score);
  const topEvidence = buildTopEvidence(findings, 3);
  const riskComposition = buildRiskComposition(findings);
  const technical = buildTechnicalSummary(job, scanResults);
  const changeRisk = buildChangeRisk(job.scan_type, scanResults);

  const title = `Sentinel Cloud — Risk Score: ${score}/100`;

  const criticalCount = findings.filter(f => f.riskLevel >= 8).length;
  const highCount = findings.filter(f => f.riskLevel >= 5 && f.riskLevel < 8).length;
  const mediumCount = findings.filter(f => f.riskLevel >= 3 && f.riskLevel < 5).length;
  const lowCount = findings.filter(f => f.riskLevel >= 1 && f.riskLevel < 3).length;

  let text = `**Risk Score: ${score}/100** (${band})\n\n`;
  text += `${summary}\n\n`;
  text += `---\n\n`;

  if (topEvidence.length > 0) {
    text += `**Top Evidence**\n\n`;
    for (const ev of topEvidence) {
      text += `- **${ev.type}** (${ev.confidence}) — ${ev.description}\n`;
      text += `  Path: \`${ev.file}\`\n`;
    }
    text += `\n`;
  }

  if (Object.keys(riskComposition).length > 0) {
    text += `**Risk Composition**\n\n`;
    const sorted = Object.entries(riskComposition).sort((a, b) => b[1] - a[1]);
    for (const [engine, pct] of sorted) {
      const dots = '.'.repeat(Math.round(pct / 5));
      text += `${engine.padEnd(20)} ${dots.padEnd(20)} ${pct}%\n`;
    }
    text += `\n`;
  }

  if (changeRisk) {
    const delta = changeRisk.delta > 0 ? `+${changeRisk.delta}` : `${changeRisk.delta}`;
    text += `**Change Risk**\n\n`;
    text += `Previous: ${changeRisk.previous}  |  Current: ${changeRisk.current}  |  Δ **${delta}**\n\n`;
  }

  text += `**Technical Summary**\n\n`;
  text += `| Metric | Value |\n`;
  text += `|--------|-------|\n`;
  text += `| Files Scanned | ${technical.filesScanned} |\n`;
  if (technical.prNumber) {
    text += `| PR | #${technical.prNumber} |\n`;
  }
  text += `| Findings | ${technical.totalFindings} |\n`;
  text += `| Critical | ${criticalCount} |\n`;
  text += `| High | ${highCount} |\n`;
  text += `| Medium | ${mediumCount} |\n`;
  text += `| Low | ${lowCount} |\n`;
  text += `| Scan Time | ${(technical.scanTimeMs / 1000).toFixed(1)}s |\n\n`;

  text += `---\n\n`;
  text += `[View Full Report →](${APP_URL}/dashboard?scan=${job.id})`;

  return { title, summary, text, conclusion };
}

export function formatCheckRunInProgress(job) {
  const score = job.metadata?.risk_score || 0;
  const filesAnalyzed = job.metadata?.filesAnalyzed || 0;
  const totalFiles = job.metadata?.totalFiles || 0;
  const scanType = job.scan_type || 'PR';

  let text = `**Scan in progress...**\n\n`;
  text += `| Metric | Value |\n`;
  text += `|--------|-------|\n`;
  text += `| Repository | ${job.repo_full_name} |\n`;
  if (job.pr_number) text += `| PR | #${job.pr_number} |\n`;
  text += `| Type | ${scanType} |\n`;
  text += `| Files Analyzed | ${filesAnalyzed} / ${totalFiles || '?'} |\n`;
  text += `| Risk Score | ${score}/100 |\n\n`;
  text += `\u23F3 Analyzing...`;

  return {
    title: `Sentinel Cloud — Scanning ${job.repo_full_name}`,
    summary: `Analyzing ${filesAnalyzed} of ${totalFiles || '?'} files...`,
    text,
    conclusion: undefined,
  };
}

export function formatCheckRunQueued(job) {
  const scanType = job.scan_type || 'PR';
  const priority = job.scan_priority || 'P2';

  let text = `**Queued**\n\n`;
  text += `| Metric | Value |\n`;
  text += `|--------|-------|\n`;
  text += `| Repository | ${job.repo_full_name} |\n`;
  if (job.pr_number) text += `| PR | #${job.pr_number} |\n`;
  text += `| Type | ${scanType} |\n`;
  text += `| Priority | ${priority} |\n\n`;
  text += `\u23F3 Waiting for worker...`;

  return {
    title: `Sentinel Cloud — ${job.repo_full_name}`,
    summary: `Queued — waiting for available worker`,
    text,
    conclusion: undefined,
  };
}

export function formatCheckRunFailed(job, errorMessage) {
  return {
    title: `Sentinel Cloud — ${job.repo_full_name}`,
    summary: `Scan failed: ${errorMessage || 'Unknown error'}`,
    text: `**Scan Failed**\n\nError: ${errorMessage || 'Unknown error'}\n\nPlease retry or contact support.`,
    conclusion: 'failure',
  };
}

export function formatCheckRunCancelled(job) {
  return {
    title: `Sentinel Cloud — ${job.repo_full_name}`,
    summary: 'Scan cancelled',
    text: '**Cancelled**\n\nThis scan was cancelled.',
    conclusion: 'cancelled',
  };
}
