'use client';

import React, { useState, useMemo } from 'react';
import { generateSarifReport } from '@/lib/sarif-generator';
import { generateComplianceAttestation } from '@/lib/compliance-attestation';

interface ComplianceExportPanelProps {
  event: {
    id: string;
    event_hash?: string;
    risk_score: number;
    metadata?: {
      pr_number?: number;
      pr_title?: string;
      github_repo_url?: string;
      topAlerts?: Array<{
        type?: string;
        rule?: string;
        _file?: string;
        file?: string;
        line_number?: number;
        riskLevel?: number;
        severity?: string;
        description?: string;
        snippet?: string;
      }>;
      findings?: Array<{
        type?: string;
        rule?: string;
        _file?: string;
        file?: string;
        line_number?: number;
        riskLevel?: number;
        severity?: string;
        description?: string;
        snippet?: string;
      }>;
      content_hash?: string;
      author?: { login?: string };
    };
    created_at?: string;
  };
  repoFullName: string;
  onNavigateToSbom?: () => void;
}

export default function ComplianceExportPanel({ event, repoFullName, onNavigateToSbom }: ComplianceExportPanelProps) {
  const [activeSubTab, setActiveSubTab] = useState<'sarif' | 'soc2' | 'iso27001' | 'siem'>('sarif');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [webhookStatus, setWebhookStatus] = useState<{ success?: boolean; message?: string } | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const rawScore = event.risk_score <= 1 ? event.risk_score * 100 : event.risk_score;
  const riskScore = Math.round(rawScore);
  const alerts = event.metadata?.topAlerts || event.metadata?.findings || [];
  const hasCritical = alerts.some(a => String(a.severity).toUpperCase() === 'CRITICAL' || (a.riskLevel || 0) >= 80);

  // Generate SARIF v2.1.0 document
  const sarifLog = useMemo(() => {
    return generateSarifReport(event);
  }, [event]);

  // Generate SOC2 / ISO Attestation
  const attestation = useMemo(() => {
    return generateComplianceAttestation({
      repository: repoFullName,
      prNumber: event.metadata?.pr_number || 0,
      commitHash: event.metadata?.content_hash || event.event_hash || 'HEAD',
      riskScore,
      findingsCount: alerts.length,
      hasCriticalThreats: hasCritical,
      engineVersion: 2,
    });
  }, [repoFullName, event, riskScore, alerts.length, hasCritical]);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopied(id);
    setTimeout(() => setCopied(null), 2000);
  };

  const handleDownload = (content: string, filename: string, type: string) => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestWebhook = async () => {
    if (!webhookUrl.trim()) return;
    setTestingWebhook(true);
    setWebhookStatus(null);

    try {
      const res = await fetch('/api/integrations/webhook/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          webhookUrl: webhookUrl.trim(),
          repoFullName,
        }),
      });

      const data = await res.json();
      if (res.ok) {
        setWebhookStatus({ success: true, message: 'DIRECTIVE DISPATCHED: Webhook payload delivered to endpoint.' });
      } else {
        setWebhookStatus({ success: false, message: data.error || 'DIRECTIVE FAILED: Unable to dispatch to endpoint.' });
      }
    } catch (e: unknown) {
      setWebhookStatus({ success: false, message: e instanceof Error ? e.message : 'Network communication error' });
    } finally {
      setTestingWebhook(false);
    }
  };

  return (
    <div className="space-y-6 font-mono animate-fade-in text-gray-200">
      {/* RED HAT PALANTIR TELEMETRY HEADER BANNER */}
      <div className="bg-[#0b0606] border-2 border-red-900/40 p-6 rounded-2xl relative overflow-hidden shadow-[0_0_35px_rgba(239,68,68,0.15)]">
        <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-red-600 via-rose-500 to-red-800" />
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="w-2.5 h-2.5 rounded-full bg-red-600 shadow-[0_0_12px_#ef4444] animate-pulse" />
              <span className="text-[11px] uppercase font-black text-red-400 tracking-[0.2em]">
                SENTINEL AUDIT ENGINE // SEC-OPS COMPLIANCE SUITE
              </span>
            </div>
            <h3 className="text-xl font-black uppercase text-white tracking-wide flex items-center gap-3">
              <span>SARIF 2.1.0 // SOC 2 TYPE II // ISO 27001 SPECIFICATION</span>
            </h3>
            <p className="text-xs text-gray-400 mt-1.5 max-w-2xl leading-relaxed">
              Export cryptographic attestation statements, industry-standard OASIS SARIF results for GitHub Code Scanning, and integrate with Microsoft Teams or enterprise SIEM pipelines.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => handleDownload(JSON.stringify(sarifLog, null, 2), `sentinel_sarif_pr${event.metadata?.pr_number || 'audit'}.sarif`, 'application/json')}
              className="px-4 py-2.5 bg-gradient-to-r from-red-700 via-red-600 to-rose-700 hover:from-red-600 hover:to-rose-600 text-white text-xs font-black uppercase tracking-wider rounded-xl border border-red-400/50 shadow-[0_0_20px_rgba(239,68,68,0.4)] transition-all active:scale-95 flex items-center gap-2"
            >
              <span>[EXPORT .SARIF]</span>
            </button>
            <button
              onClick={() => handleDownload(JSON.stringify(attestation, null, 2), `sentinel_compliance_attestation_${attestation.attestationId}.json`, 'application/json')}
              className="px-4 py-2.5 bg-black/80 hover:bg-white/10 text-red-300 hover:text-white text-xs font-black uppercase tracking-wider rounded-xl border border-red-800/60 hover:border-red-500/80 transition-all active:scale-95 flex items-center gap-2"
            >
              <span>[AUDIT CERT]</span>
            </button>
          </div>
        </div>
      </div>

      {/* TACTICAL SUB-TABS */}
      <div className="flex items-center gap-2.5 border-b border-red-950/80 pb-3 flex-wrap">
        <button
          onClick={() => setActiveSubTab('sarif')}
          className={`px-4 py-2.5 rounded-xl text-xs font-black uppercase tracking-wider transition-all border ${
            activeSubTab === 'sarif'
              ? 'bg-gradient-to-r from-red-600 to-rose-700 text-white border-red-400/60 shadow-[0_0_20px_rgba(239,68,68,0.4)]'
              : 'text-gray-400 hover:text-red-300 bg-black/60 hover:bg-red-950/20 border-red-950/60 hover:border-red-800/50'
          }`}
        >
          [A] OASIS SARIF v2.1.0
        </button>

        <button
          onClick={() => setActiveSubTab('soc2')}
          className={`px-4 py-2.5 rounded-xl text-xs font-black uppercase tracking-wider transition-all border ${
            activeSubTab === 'soc2'
              ? 'bg-gradient-to-r from-red-600 to-rose-700 text-white border-red-400/60 shadow-[0_0_20px_rgba(239,68,68,0.4)]'
              : 'text-gray-400 hover:text-red-300 bg-black/60 hover:bg-red-950/20 border-red-950/60 hover:border-red-800/50'
          }`}
        >
          [B] SOC 2 TYPE II ATTESTATION
        </button>

        <button
          onClick={() => setActiveSubTab('iso27001')}
          className={`px-4 py-2.5 rounded-xl text-xs font-black uppercase tracking-wider transition-all border ${
            activeSubTab === 'iso27001'
              ? 'bg-gradient-to-r from-red-600 to-rose-700 text-white border-red-400/60 shadow-[0_0_20px_rgba(239,68,68,0.4)]'
              : 'text-gray-400 hover:text-red-300 bg-black/60 hover:bg-red-950/20 border-red-950/60 hover:border-red-800/50'
          }`}
        >
          [C] ISO/IEC 27001:2022
        </button>

        <button
          onClick={() => setActiveSubTab('siem')}
          className={`px-4 py-2.5 rounded-xl text-xs font-black uppercase tracking-wider transition-all border ${
            activeSubTab === 'siem'
              ? 'bg-gradient-to-r from-red-600 to-rose-700 text-white border-red-400/60 shadow-[0_0_20px_rgba(239,68,68,0.4)]'
              : 'text-gray-400 hover:text-red-300 bg-black/60 hover:bg-red-950/20 border-red-950/60 hover:border-red-800/50'
          }`}
        >
          [D] MS TEAMS & SIEM WEBHOOKS
        </button>

        {onNavigateToSbom && (
          <button
            onClick={onNavigateToSbom}
            className="ml-auto px-3.5 py-2 text-xs font-bold text-red-300 hover:text-white bg-red-950/40 hover:bg-red-900/60 border border-red-800/50 hover:border-red-600 rounded-xl transition-all"
          >
            [VIEW SBOM SPDX / CYCLONEDX] ↗
          </button>
        )}
      </div>

      {/* SUB-TAB 1: SARIF v2.1.0 */}
      {activeSubTab === 'sarif' && (
        <div className="space-y-4">
          {/* Security & Intellectual Property Notice (Red Hat / Palantir Guardrail) */}
          <div className="p-5 bg-[#0e0707] border-2 border-red-900/50 rounded-2xl text-xs leading-relaxed text-red-200/90 shadow-[0_0_25px_rgba(239,68,68,0.1)]">
            <div className="flex items-center gap-2 font-black uppercase text-red-400 tracking-wider mb-2">
              <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
              <span>INTELLECTUAL PROPERTY GUARDRAIL // ENGINE PRIVACY ISOLATION</span>
            </div>
            SARIF (Static Analysis Results Interchange Format) only exports coordinate findings: file paths, line numbers, CWE classifications, and vulnerability descriptions. 
            <strong className="text-white ml-1">Your proprietary AST engine code, neural heuristics, and rule implementations remain 100% private and protected on Sentinel servers.</strong> 
            Importing this file into GitHub Code Scanning creates inline native security alerts without exposing engine algorithms.
          </div>

          <div className="flex items-center justify-between text-xs text-gray-400 bg-black/60 p-3.5 rounded-xl border border-red-950/60">
            <div className="flex items-center gap-4">
              <div>
                <span className="text-gray-500">SPECIFICATION: </span>
                <span className="text-red-300 font-bold">{sarifLog.version} (OASIS Standard)</span>
              </div>
              <span className="text-red-950">|</span>
              <div>
                <span className="text-gray-500">TOTAL FINDINGS: </span>
                <span className="text-white font-bold">{sarifLog.runs[0]?.results.length || 0}</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleCopy(JSON.stringify(sarifLog, null, 2), 'sarif')}
                className="px-3 py-1.5 bg-black/80 hover:bg-white/10 border border-white/15 hover:border-white/30 rounded-lg text-[11px] font-bold text-gray-200 transition-all"
              >
                {copied === 'sarif' ? '[✓ COPIED]' : '[COPY JSON]'}
              </button>
              <button
                onClick={() => handleDownload(JSON.stringify(sarifLog, null, 2), `sentinel_sarif_pr${event.metadata?.pr_number || 'audit'}.sarif`, 'application/json')}
                className="px-3 py-1.5 bg-red-700 hover:bg-red-600 rounded-lg text-[11px] font-bold text-white shadow transition-all border border-red-500/50"
              >
                [DOWNLOAD .SARIF]
              </button>
            </div>
          </div>

          <pre className="p-4 bg-black border-2 border-red-950/80 rounded-2xl text-xs text-red-200/90 overflow-x-auto max-h-[460px] custom-scrollbar selection:bg-red-900 selection:text-white">
            {JSON.stringify(sarifLog, null, 2)}
          </pre>
        </div>
      )}

      {/* SUB-TAB 2: SOC 2 TYPE II */}
      {activeSubTab === 'soc2' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-[#0b0606] border-2 border-red-900/40 p-5 rounded-2xl shadow-[0_0_20px_rgba(239,68,68,0.08)]">
              <div className="text-[10px] text-gray-400 uppercase font-black tracking-wider">ATTESTATION VERDICT</div>
              <div className={`text-xl font-black mt-1.5 ${
                attestation.overallVerdict === 'CERTIFIED_COMPLIANT' ? 'text-emerald-400' : 'text-red-400'
              }`}>
                [{attestation.overallVerdict}]
              </div>
              <div className="text-[10px] text-gray-500 mt-1 font-mono">AICPA TRUST CRITERIA EVALUATED</div>
            </div>

            <div className="bg-[#0b0606] border-2 border-red-900/40 p-5 rounded-2xl shadow-[0_0_20px_rgba(239,68,68,0.08)]">
              <div className="text-[10px] text-gray-400 uppercase font-black tracking-wider">ATTESTATION CERTIFICATE ID</div>
              <div className="text-xs font-bold text-white mt-1.5 font-mono truncate">{attestation.attestationId}</div>
              <div className="text-[10px] text-gray-500 mt-1 font-mono">GENERATED: {new Date(attestation.generatedAt).toLocaleString()}</div>
            </div>

            <div className="bg-[#0b0606] border-2 border-red-900/40 p-5 rounded-2xl shadow-[0_0_20px_rgba(239,68,68,0.08)]">
              <div className="text-[10px] text-gray-400 uppercase font-black tracking-wider">CRYPTOGRAPHIC FINGERPRINT</div>
              <div className="text-xs font-mono text-red-300 mt-1.5 truncate">{attestation.cryptographicFingerprint}</div>
              <div className="text-[10px] text-gray-500 mt-1 font-mono">SEALED BY SENTINEL CORE v2</div>
            </div>
          </div>

          {/* SOC 2 CONTROLS TABLE */}
          <div className="bg-[#0b0606] border-2 border-red-950/80 rounded-2xl overflow-hidden shadow-[0_0_30px_rgba(0,0,0,0.5)]">
            <div className="px-6 py-4 border-b border-red-950/80 flex flex-col sm:flex-row justify-between sm:items-center gap-3 bg-black/80">
              <span className="text-xs uppercase font-black text-white tracking-widest flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-red-600" />
                <span>SOC 2 TYPE II TRUST SERVICES CRITERIA (SECURITY & CHANGE MANAGEMENT)</span>
              </span>
              <button
                onClick={() => handleDownload(JSON.stringify(attestation, null, 2), `soc2_attestation_${attestation.attestationId}.json`, 'application/json')}
                className="text-[10px] font-black uppercase tracking-wider px-3.5 py-1.5 bg-red-950/50 hover:bg-red-900 border border-red-700/50 hover:border-red-500 rounded-lg text-red-200 hover:text-white transition-all self-start sm:self-auto"
              >
                [DOWNLOAD ATTESTATION JSON]
              </button>
            </div>

            <div className="divide-y divide-red-950/40">
              {attestation.soc2Controls.map((ctrl) => (
                <div key={ctrl.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs bg-black/30 hover:bg-red-950/10 transition-colors">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-red-950/80 border border-red-800/50 font-mono font-bold text-red-300 text-[10px]">{ctrl.id}</span>
                      <span className="font-bold text-gray-200">{ctrl.title}</span>
                    </div>
                    <p className="text-[11px] text-gray-400 max-w-2xl">{ctrl.description}</p>
                    <p className="text-[10px] text-red-400 font-mono">EVIDENCE: {ctrl.evidence}</p>
                  </div>
                  <span className={`px-2.5 py-1 rounded text-[10px] font-black uppercase tracking-wider shrink-0 ${
                    ctrl.status === 'COMPLIANT'
                      ? 'bg-emerald-950/60 border border-emerald-500/40 text-emerald-400'
                      : 'bg-red-950/80 border border-red-500/60 text-red-400 shadow-[0_0_10px_rgba(239,68,68,0.2)]'
                  }`}>
                    [{ctrl.status}]
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: ISO/IEC 27001 */}
      {activeSubTab === 'iso27001' && (
        <div className="space-y-5">
          <div className="bg-[#0b0606] border-2 border-red-950/80 rounded-2xl overflow-hidden shadow-[0_0_30px_rgba(0,0,0,0.5)]">
            <div className="px-6 py-4 border-b border-red-950/80 flex flex-col sm:flex-row justify-between sm:items-center gap-3 bg-black/80">
              <span className="text-xs uppercase font-black text-white tracking-widest flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-red-600" />
                <span>ISO/IEC 27001:2022 ANNEX A SECURITY CONTROLS STATEMENT</span>
              </span>
              <button
                onClick={() => handleDownload(JSON.stringify(attestation, null, 2), `iso27001_statement_${attestation.attestationId}.json`, 'application/json')}
                className="text-[10px] font-black uppercase tracking-wider px-3.5 py-1.5 bg-red-950/50 hover:bg-red-900 border border-red-700/50 hover:border-red-500 rounded-lg text-red-200 hover:text-white transition-all self-start sm:self-auto"
              >
                [DOWNLOAD ISO STATEMENT]
              </button>
            </div>

            <div className="divide-y divide-red-950/40">
              {attestation.iso27001Controls.map((ctrl) => (
                <div key={ctrl.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs bg-black/30 hover:bg-red-950/10 transition-colors">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-red-950/80 border border-red-800/50 font-mono font-bold text-red-300 text-[10px]">{ctrl.id}</span>
                      <span className="font-bold text-gray-200">{ctrl.title}</span>
                    </div>
                    <p className="text-[11px] text-gray-400 max-w-2xl">{ctrl.description}</p>
                    <p className="text-[10px] text-rose-300 font-mono">AUDIT TRAIL: {ctrl.evidence}</p>
                  </div>
                  <span className={`px-2.5 py-1 rounded text-[10px] font-black uppercase tracking-wider shrink-0 ${
                    ctrl.status === 'COMPLIANT'
                      ? 'bg-emerald-950/60 border border-emerald-500/40 text-emerald-400'
                      : 'bg-red-950/80 border border-red-500/60 text-red-400 shadow-[0_0_10px_rgba(239,68,68,0.2)]'
                  }`}>
                    [{ctrl.status}]
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 4: MICROSOFT TEAMS & SIEM WEBHOOKS */}
      {activeSubTab === 'siem' && (
        <div className="space-y-4">
          <div className="p-6 bg-[#0b0606] border-2 border-red-900/40 rounded-2xl space-y-5 shadow-[0_0_35px_rgba(239,68,68,0.1)]">
            <div>
              <div className="flex items-center gap-2 mb-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-red-600 animate-ping" />
                <h4 className="text-sm font-black uppercase text-white tracking-widest">
                  CHATOPS & SIEM DISPATCH GATEWAY
                </h4>
              </div>
              <p className="text-xs text-gray-400 leading-relaxed">
                Configure webhook routing to Microsoft Teams (Office 365 Connector cards), Slack (Incoming Webhooks), or generic enterprise SIEM endpoints (Splunk HEC / Datadog).
              </p>
            </div>

            <div className="space-y-2.5">
              <label className="text-[11px] font-black text-red-300 uppercase tracking-wider block">
                [WEBHOOK URL TARGET]
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  type="url"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://outlook.office.com/webhook/... or https://hooks.slack.com/..."
                  className="flex-1 bg-black/90 border-2 border-red-950 rounded-xl px-4 py-3 text-xs text-white placeholder-gray-600 focus:outline-none focus:border-red-500 transition-all font-mono"
                />
                <button
                  type="button"
                  onClick={handleTestWebhook}
                  disabled={testingWebhook || !webhookUrl.trim()}
                  className="px-5 py-3 bg-gradient-to-r from-red-700 to-rose-700 hover:from-red-600 hover:to-rose-600 disabled:opacity-40 text-white text-xs font-black uppercase tracking-wider rounded-xl shadow-[0_0_20px_rgba(239,68,68,0.35)] transition-all active:scale-95 shrink-0 border border-red-400/50"
                >
                  {testingWebhook ? '[DISPATCHING...]' : '[DISPATCH TEST PING]'}
                </button>
              </div>
            </div>

            {webhookStatus && (
              <div className={`p-4 rounded-xl text-xs font-bold flex items-center gap-2.5 border ${
                webhookStatus.success 
                  ? 'bg-emerald-950/60 border-emerald-500/50 text-emerald-300' 
                  : 'bg-red-950/80 border-red-500/60 text-red-300 shadow-[0_0_15px_rgba(239,68,68,0.25)]'
              }`}>
                <span>{webhookStatus.success ? '[OK]' : '[ALERT]'}</span>
                <span>{webhookStatus.message}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
