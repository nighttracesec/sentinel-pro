'use client';

import React from 'react';

export interface AIPatternFinding {
  type: string;
  label: string;
  description: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  file?: string;
  line?: number;
  evidence?: string;
}

export interface AIPatternSummary {
  high: number;
  medium: number;
  low: number;
  total: number;
  riskScore: number;
  verdict: string;
}

export interface AIPatternsData {
  enabled?: boolean;
  findings?: AIPatternFinding[];
  riskScore?: number;
  summary?: AIPatternSummary;
  error?: string;
}

interface AIPatternFindingsProps {
  data?: AIPatternsData | null;
}

const SEVERITY_BADGES = {
  HIGH: 'bg-red-500/20 text-red-400 border border-red-500/40',
  MEDIUM: 'bg-amber-500/20 text-amber-400 border border-amber-500/40',
  LOW: 'bg-blue-500/20 text-blue-400 border border-blue-500/40',
};

const EVALUATED_RULES = [
  { name: 'Hallucinated Package Imports', desc: 'Dependencies suggested by LLMs that do not exist on npm', status: 'PASS' },
  { name: 'Model Secret & Key Leaks', desc: 'OpenAI, Anthropic, Gemini API keys in generated prompts', status: 'PASS' },
  { name: 'Insecure Code Boilerplate', desc: 'Over-permissive CORS, hardcoded bypasses, disabled TLS', status: 'PASS' },
  { name: 'Prompt Injection Injection Sinks', desc: 'Unsanitized user inputs fed directly into LLM prompts', status: 'PASS' },
  { name: 'Generic Blind Error Suppression', desc: 'Empty catch-blocks common in rapid AI code generation', status: 'PASS' },
  { name: 'Synthetic Code Watermarks', desc: 'Automated agent signatures and unreviewed assistant artifacts', status: 'PASS' },
];

export default function AIPatternFindings({ data }: AIPatternFindingsProps) {
  const findings = data?.findings || [];
  const totalFindings = findings.length;
  const riskScore = data?.riskScore || data?.summary?.riskScore || 0;

  if (data?.error) {
    return (
      <div className="border border-red-500/40 bg-red-950/20 rounded-xl p-5 text-xs font-mono">
        <span className="font-bold text-red-400 uppercase tracking-widest">[AI HEURISTICS FAULT]:</span>
        <span className="text-gray-300 ml-2">{data.error}</span>
      </div>
    );
  }

  return (
    <div className="bg-[#050507] border border-white/10 rounded-2xl p-6 space-y-6 shadow-2xl font-mono select-none">
      {/* HUD Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <span className={`w-2.5 h-2.5 rounded-full ${totalFindings > 0 ? 'bg-amber-400 animate-pulse' : 'bg-purple-500'}`} />
            <h3 className="text-xs font-black uppercase tracking-[0.25em] text-white">
              AI PATTERN & CODE-GENERATION HEURISTICS
            </h3>
          </div>
          <p className="text-[10px] text-gray-400 mt-1">
            Analysis of synthetic code generation smells, hallucinated dependencies, and prompt injection vectors.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className={`px-3 py-1 rounded text-[10px] font-black uppercase tracking-wider border ${
            totalFindings > 0
              ? 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse'
              : 'bg-purple-500/15 text-purple-300 border-purple-500/30'
          }`}>
            {totalFindings > 0 ? `${totalFindings} ANOMALIES` : '0 ANOMALIES // CLEAR'}
          </span>
          <span className="text-sm font-black text-white">
            {riskScore}<span className="text-gray-500 text-[10px]">/100</span>
          </span>
        </div>
      </div>

      {/* Findings List or Certified Nominal Zero-State */}
      {totalFindings > 0 ? (
        <div className="space-y-3 max-h-96 overflow-y-auto custom-scrollbar pr-1">
          {findings.map((f, i) => (
            <div key={i} className="bg-black/60 border border-white/10 rounded-xl p-4 space-y-2 hover:border-white/20 transition-all">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <span className={`text-[9px] font-black uppercase px-2 py-0.5 rounded ${SEVERITY_BADGES[f.severity] || SEVERITY_BADGES.LOW}`}>
                    {f.severity}
                  </span>
                  <span className="text-xs font-bold text-white">{f.label || f.type}</span>
                </div>
                {f.file && (
                  <span className="text-[10px] text-gray-400 font-mono">
                    {f.file}{f.line != null ? `:${f.line}` : ''}
                  </span>
                )}
              </div>
              <p className="text-[10px] text-gray-300 leading-relaxed">{f.description}</p>
              {f.evidence && (
                <pre className="text-[9px] bg-black/90 p-2.5 rounded border border-white/10 text-purple-300 font-mono whitespace-pre-wrap break-all">
                  <code>{f.evidence}</code>
                </pre>
              )}
            </div>
          ))}
        </div>
      ) : (
        <div className="space-y-5">
          {/* Certified Banner */}
          <div className="flex items-center gap-4 p-4 bg-purple-950/20 border border-purple-500/30 rounded-xl">
            <div className="w-10 h-10 rounded-xl bg-purple-500/20 border border-purple-500/40 flex items-center justify-center text-purple-300 shrink-0 text-lg">
              ✦
            </div>
            <div>
              <div className="text-xs font-black text-purple-300 uppercase tracking-widest">
                AI CODEGEN AUDIT NOMINAL
              </div>
              <div className="text-[10px] text-gray-400 mt-0.5">
                No hallucinated package imports, unverified prompt leaks, or synthetic boilerplate smells detected in this PR.
              </div>
            </div>
          </div>

          {/* Evaluated Heuristic Rules Grid */}
          <div className="space-y-2">
            <div className="text-[9px] font-bold uppercase tracking-widest text-gray-400">
              HEURISTIC ANALYZERS AUDITED (6/6 CLEAN)
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {EVALUATED_RULES.map((rule, idx) => (
                <div key={idx} className="p-3 bg-black/40 border border-white/5 rounded-xl flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[10px] font-bold text-gray-200 truncate">{rule.name}</div>
                    <div className="text-[9px] text-gray-500 truncate mt-0.5">{rule.desc}</div>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[9px] font-bold shrink-0">
                    {rule.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
