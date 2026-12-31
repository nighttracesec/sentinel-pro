'use client';

import React from 'react';

export interface BuildDimension {
  name: string;
  score: number;
  weight: number;
}

export interface BuildTool {
  name: string;
  file: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
  evidence: string[];
}

export interface BuildScript {
  name: string;
  command: string;
  file: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
  containsShellExec: boolean;
  containsNetwork: boolean;
}

export interface BuildDependency {
  name: string;
  version?: string;
  file: string;
  changeType: 'added' | 'removed' | 'modified';
  risk: 'low' | 'medium' | 'high' | 'critical';
}

export interface BuildIntelligenceData {
  verdict: 'CLEAN' | 'REVIEW' | 'CRITICAL';
  trustScore: number;
  risk: 'low' | 'medium' | 'high';
  narrative: string;
  dimensions: BuildDimension[];
  tools: BuildTool[];
  scripts: BuildScript[];
  dependencies: BuildDependency[];
  deviations: string[];
}

interface BuildIntelligencePanelProps {
  data: BuildIntelligenceData;
}

const VERDICT_CONFIG = {
  CLEAN: { color: 'text-green-400', bg: 'bg-green-500/10', border: 'border-green-500/20', label: 'CLEAN' },
  REVIEW: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/20', label: 'REVIEW' },
  CRITICAL: { color: 'text-red-500', bg: 'bg-red-500/10', border: 'border-red-500/20', label: 'CRITICAL' },
};

const RISK_COLORS: Record<string, string> = {
  low: 'text-green-400 bg-green-500/10 border-green-500/20',
  medium: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
  high: 'text-orange-400 bg-orange-500/10 border-orange-500/20',
  critical: 'text-red-500 bg-red-500/10 border-red-500/20',
};

function getDimensionColor(score: number): string {
  if (score >= 70) return 'text-green-400';
  if (score >= 50) return 'text-amber-400';
  return 'text-red-400';
}

function getDimensionBarColor(score: number): string {
  if (score >= 70) return 'bg-green-400';
  if (score >= 50) return 'bg-amber-400';
  return 'bg-red-400';
}

export default function BuildIntelligencePanel({ data }: BuildIntelligencePanelProps) {
  if (!data || typeof data !== 'object') {
    return (
      <div className="text-center py-12 text-xs text-gray-500 font-bold uppercase tracking-widest">
        NO BUILD INTELLIGENCE DATA AVAILABLE
      </div>
    );
  }
  const v = (typeof data.verdict === 'string' ? data.verdict : 'CLEAN') as string;
  const verdictConfig = VERDICT_CONFIG[v as keyof typeof VERDICT_CONFIG] || VERDICT_CONFIG[v.toUpperCase() as keyof typeof VERDICT_CONFIG] || VERDICT_CONFIG.CLEAN;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-white/5 pb-4">
        <h3 className="text-[11px] font-black uppercase tracking-[0.3em] text-white/90">Build_Intelligence</h3>
        <span className="text-[9px] text-gray-600 uppercase font-bold">Supply Chain Analysis</span>
      </div>

      {/* Verdict + Trust Score + Risk */}
      <div className="grid grid-cols-3 gap-4">
        <div className={`border ${verdictConfig.border} ${verdictConfig.bg} p-4 rounded-sm text-center`}>
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Verdict</div>
          <div className={`text-[14px] font-black uppercase ${verdictConfig.color}`}>{verdictConfig.label}</div>
        </div>
        <div className="border border-white/5 bg-white/[0.02] p-4 rounded-sm text-center">
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Trust Score</div>
          <div className="text-[22px] font-light text-white tabular-nums italic">{data.trustScore}<span className="text-[10px] text-gray-600 ml-0.5">/100</span></div>
        </div>
        <div className="border border-white/5 bg-white/[0.02] p-4 rounded-sm text-center">
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Risk Level</div>
          <div className={`text-[12px] font-black uppercase ${RISK_COLORS[data.risk]?.split(' ')[0] || 'text-gray-400'}`}>{(data.risk || 'low').toUpperCase()}</div>
        </div>
      </div>

      {/* Narrative */}
      <div className="bg-white/[0.02] border border-white/5 p-4 rounded-sm">
        <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Analysis Narrative</div>
        <p className="text-[10px] text-gray-400 leading-relaxed">{data.narrative}</p>
      </div>

      {/* Trust Dimensions */}
      {(data.dimensions || []).length > 0 && (
        <div>
          <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest mb-3">Trust Dimensions</div>
          <div className="grid grid-cols-5 gap-3">
            {(data.dimensions || []).map((dim, i) => (
              <div key={i} className="border border-white/5 bg-white/[0.02] p-3 rounded-sm text-center group hover:border-white/10 transition-colors">
                <div className="text-[7px] text-gray-500 uppercase font-bold mb-2 leading-tight">{dim.name.replace(/_/g, ' ')}</div>
                <div className={`text-[16px] font-bold tabular-nums ${getDimensionColor(dim.score)}`}>{dim.score}</div>
                <div className="text-[6px] text-gray-600 uppercase font-bold mt-1">weight {(dim.weight * 100).toFixed(0)}%</div>
                <div className="mt-2 h-1 bg-white/5 rounded-full overflow-hidden">
                  <div className={`h-full rounded-full ${getDimensionBarColor(dim.score)}`} style={{ width: `${dim.score}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Build Surface — Tools */}
      {(data.tools || []).length > 0 && (
        <div>
          <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest mb-3">Build Surface — Tools ({(data.tools || []).length})</div>
          <div className="border border-white/5 rounded-sm overflow-hidden">
            <table className="w-full text-left">
              <thead className="bg-white/[0.03] text-[7px] font-bold text-gray-500 uppercase tracking-widest">
                <tr>
                  <th className="p-3">Tool</th>
                  <th className="p-3">File</th>
                  <th className="p-3">Risk</th>
                  <th className="p-3 hidden md:table-cell">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.02]">
                {(data.tools || []).map((tool, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="p-3 text-[10px] text-white font-bold">{tool.name}</td>
                    <td className="p-3 text-[9px] text-gray-500 font-mono truncate max-w-[150px]">{tool.file}</td>
                    <td className="p-3">
                      <span className={`text-[7px] font-bold uppercase px-2 py-0.5 border rounded-sm ${RISK_COLORS[tool.risk] || 'text-gray-400 bg-white/5 border-white/10'}`}>{tool.risk || 'unknown'}</span>
                    </td>
                    <td className="p-3 hidden md:table-cell">
                      <div className="text-[8px] text-gray-500 max-w-[200px] truncate">{(tool.evidence || []).slice(0, 2).join('; ')}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Build Surface — Scripts */}
      {(data.scripts || []).length > 0 && (
        <div>
          <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest mb-3">Build Surface — Scripts ({(data.scripts || []).length})</div>
          <div className="border border-white/5 rounded-sm overflow-hidden">
            <table className="w-full text-left">
              <thead className="bg-white/[0.03] text-[7px] font-bold text-gray-500 uppercase tracking-widest">
                <tr>
                  <th className="p-3">Script</th>
                  <th className="p-3">Command</th>
                  <th className="p-3">File</th>
                  <th className="p-3">Flags</th>
                  <th className="p-3">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.02]">
                {(data.scripts || []).map((script, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="p-3 text-[10px] text-white font-bold">{script.name}</td>
                    <td className="p-3 text-[9px] text-gray-400 font-mono truncate max-w-[180px]">{script.command}</td>
                    <td className="p-3 text-[9px] text-gray-500 font-mono truncate max-w-[100px]">{script.file}</td>
                    <td className="p-3">
                      <div className="flex gap-1">
                        {script.containsShellExec && <span className="text-[6px] font-bold text-red-400 bg-red-500/10 border border-red-500/20 px-1 py-0.5 rounded-sm">SHELL</span>}
                        {script.containsNetwork && <span className="text-[6px] font-bold text-amber-400 bg-amber-500/10 border border-amber-500/20 px-1 py-0.5 rounded-sm">NET</span>}
                      </div>
                    </td>
                    <td className="p-3">
                      <span className={`text-[7px] font-bold uppercase px-2 py-0.5 border rounded-sm ${RISK_COLORS[script.risk] || 'text-gray-400 bg-white/5 border-white/10'}`}>{script.risk || 'unknown'}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Build Surface — Dependencies */}
      {(data.dependencies || []).length > 0 && (
        <div>
          <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest mb-3">Build Surface — Dependencies ({(data.dependencies || []).length})</div>
          <div className="border border-white/5 rounded-sm overflow-hidden">
            <table className="w-full text-left">
              <thead className="bg-white/[0.03] text-[7px] font-bold text-gray-500 uppercase tracking-widest">
                <tr>
                  <th className="p-3">Package</th>
                  <th className="p-3">Version</th>
                  <th className="p-3">Change</th>
                  <th className="p-3">File</th>
                  <th className="p-3">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.02]">
                {(data.dependencies || []).map((dep, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="p-3 text-[10px] text-white font-bold">{dep.name}</td>
                    <td className="p-3 text-[9px] text-gray-400 font-mono">{dep.version || '—'}</td>
                    <td className="p-3">
                      <span className={`text-[7px] font-bold uppercase px-2 py-0.5 border rounded-sm ${
                        dep.changeType === 'added' ? 'text-green-400 bg-green-500/10 border-green-500/20' :
                        dep.changeType === 'removed' ? 'text-red-400 bg-red-500/10 border-red-500/20' :
                        'text-amber-400 bg-amber-500/10 border-amber-500/20'
                      }`}>{dep.changeType}</span>
                    </td>
                    <td className="p-3 text-[9px] text-gray-500 font-mono truncate max-w-[120px]">{dep.file}</td>
                    <td className="p-3">
                      <span className={`text-[7px] font-bold uppercase px-2 py-0.5 border rounded-sm ${RISK_COLORS[dep.risk] || 'text-gray-400 bg-white/5 border-white/10'}`}>{dep.risk || 'unknown'}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Build Chain Deviations */}
      {(data.deviations || []).length > 0 && (
        <div className="bg-red-500/[0.03] border border-red-500/20 p-4 rounded-sm">
          <div className="text-[9px] text-red-400 uppercase font-bold tracking-widest mb-3">⚠ Build Chain Deviations</div>
          <div className="space-y-2">
            {(data.deviations || []).map((dev, i) => (
              <div key={i} className="flex items-start gap-2">
                <span className="text-red-500 text-[10px] mt-0.5">•</span>
                <span className="text-[10px] text-gray-400 leading-relaxed">{dev}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
