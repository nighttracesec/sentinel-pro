'use client';

import React from 'react';

export interface SecurityDeltaData {
  riskDelta: number;
  newFindings: number;
  resolvedFindings: number;
  changedFindings: number;
  prevScanDate: string | null;
  modules?: Array<{ name: string; risk: string }>;
  dependsOn?: number;
  permissionsChanged?: boolean;
  endpointsAdded?: number;
  endpointsSuspicious?: number;
  authBypass?: boolean;
  trustViolations?: number;
  cryptoWeakness?: boolean;
  infraDrift?: boolean;
  secretExposure?: boolean;
}

interface SecurityDeltaPanelProps {
  data: SecurityDeltaData;
}

export default function SecurityDeltaPanel({ data }: SecurityDeltaPanelProps) {
  const riskDirection = (data.riskDelta || 0) > 0 ? 'up' : (data.riskDelta || 0) < 0 ? 'down' : 'neutral';
  const riskColor = (data.riskDelta || 0) > 0 ? 'text-red-400' : (data.riskDelta || 0) < 0 ? 'text-green-400' : 'text-gray-400';

  const pills: Array<{ label: string; active: boolean; color: string }> = [
    { label: `${data.dependsOn || 0} dependencies changed`, active: (data.dependsOn || 0) > 0, color: 'text-amber-400 bg-amber-500/10 border-amber-500/20' },
    { label: 'Permissions changed', active: !!data.permissionsChanged, color: 'text-orange-400 bg-orange-500/10 border-orange-500/20' },
    { label: `${data.endpointsAdded || 0} endpoint(s) added`, active: (data.endpointsAdded || 0) > 0, color: 'text-blue-400 bg-blue-500/10 border-blue-500/20' },
    { label: `${data.endpointsSuspicious || 0} suspicious endpoint(s)`, active: (data.endpointsSuspicious || 0) > 0, color: 'text-red-400 bg-red-500/10 border-red-500/20' },
    { label: 'Auth bypass risk', active: !!data.authBypass, color: 'text-red-500 bg-red-500/10 border-red-500/20' },
    { label: `${data.trustViolations || 0} trust violation(s)`, active: (data.trustViolations || 0) > 0, color: 'text-red-400 bg-red-500/10 border-red-500/20' },
    { label: 'Crypto changes', active: !!data.cryptoWeakness, color: 'text-purple-400 bg-purple-500/10 border-purple-500/20' },
    { label: 'Infrastructure drift', active: !!data.infraDrift, color: 'text-orange-400 bg-orange-500/10 border-orange-500/20' },
    { label: 'Secret exposure', active: !!data.secretExposure, color: 'text-red-500 bg-red-500/10 border-red-500/20' },
  ];

  const activePills = pills.filter(p => p.active);
  const inactivePills = pills.filter(p => !p.active);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-white/5 pb-4">
        <h3 className="text-[11px] font-black uppercase tracking-[0.3em] text-white/90">Security_Delta</h3>
        {data.prevScanDate && !isNaN(new Date(data.prevScanDate).getTime()) && (
          <span className="text-[8px] text-gray-600 uppercase font-bold">vs {new Date(data.prevScanDate).toLocaleDateString()}</span>
        )}
      </div>

      {/* Risk Delta + Findings Delta */}
      <div className="grid grid-cols-3 gap-4">
        <div className="border border-white/5 bg-white/[0.02] p-4 rounded-sm text-center">
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Risk Delta</div>
          <div className={`text-[20px] font-black tabular-nums ${riskColor}`}>
            {riskDirection === 'up' ? '▲' : riskDirection === 'down' ? '▼' : '—'} {Math.abs(data.riskDelta)}
          </div>
          <div className="text-[7px] text-gray-600 uppercase font-bold mt-1">
            {riskDirection === 'up' ? 'Risk increased' : riskDirection === 'down' ? 'Risk decreased' : 'No change'}
          </div>
        </div>
        <div className="border border-green-500/20 bg-green-500/[0.03] p-4 rounded-sm text-center">
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Resolved</div>
          <div className="text-[20px] font-black tabular-nums text-green-400">{data.resolvedFindings}</div>
          <div className="text-[7px] text-gray-600 uppercase font-bold mt-1">Issues fixed</div>
        </div>
        <div className="border border-red-500/20 bg-red-500/[0.03] p-4 rounded-sm text-center">
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">New</div>
          <div className="text-[20px] font-black tabular-nums text-red-400">{data.newFindings}</div>
          <div className="text-[7px] text-gray-600 uppercase font-bold mt-1">Findings introduced</div>
        </div>
      </div>

      {/* Visual Delta Gauge Meter */}
      <div className="p-4 bg-white/[0.02] border border-white/10 rounded-lg space-y-2 font-mono">
        <div className="flex justify-between items-center text-[9px] font-bold uppercase tracking-wider text-gray-400">
          <span className="text-emerald-400">FIXED: {data.resolvedFindings}</span>
          <span className="text-gray-300 font-black">DRIFT BALANCE GAUGE</span>
          <span className="text-red-400">NEW: {data.newFindings}</span>
        </div>
        <div className="w-full h-2.5 bg-black/60 rounded-full overflow-hidden flex border border-white/10">
          <div
            className="h-full bg-emerald-500 transition-all"
            style={{ width: `${(data.resolvedFindings + data.newFindings) > 0 ? (data.resolvedFindings / (data.resolvedFindings + data.newFindings)) * 100 : 50}%` }}
          />
          <div
            className="h-full bg-red-500 transition-all"
            style={{ width: `${(data.resolvedFindings + data.newFindings) > 0 ? (data.newFindings / (data.resolvedFindings + data.newFindings)) * 100 : 50}%` }}
          />
        </div>
      </div>

      {/* Active signal pills */}
      {activePills.length > 0 && (
        <div>
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Active Signals</div>
          <div className="flex flex-wrap gap-2">
            {activePills.map((pill, i) => (
              <span key={i} className={`text-[8px] font-bold uppercase px-2.5 py-1 border rounded-sm ${pill.color}`}>
                {pill.label}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Module triggers */}
      {data.modules && data.modules.length > 0 && (
        <div>
          <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Triggered Modules ({data.modules.length})</div>
          <div className="flex flex-wrap gap-2">
            {data.modules.map((mod: string | { name?: string; risk?: string }, i: number) => {
              const modName = typeof mod === 'string' ? mod : mod?.name || 'module';
              const modRisk = typeof mod === 'string' ? 'medium' : mod?.risk || 'low';
              return (
                <div key={i} className="flex items-center gap-2 px-3 py-1.5 border border-white/10 bg-white/[0.04] rounded-md shadow-sm">
                  <span className="text-[10px] text-white/90 font-bold font-mono">{modName}</span>
                  <span className={`text-[8px] font-bold uppercase px-1.5 py-0.5 border rounded ${
                    modRisk === 'critical' ? 'text-red-400 bg-red-500/20 border-red-500/40' :
                    modRisk === 'high' ? 'text-orange-400 bg-orange-500/20 border-orange-500/40' :
                    modRisk === 'medium' ? 'text-amber-400 bg-amber-500/20 border-amber-500/40' :
                    'text-green-400 bg-green-500/20 border-green-500/40'
                  }`}>{modRisk}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Inactive signals (clean) */}
      {inactivePills.length > 0 && (
        <div>
          <div className="text-[7px] text-white/20 uppercase font-bold tracking-widest mb-2">No issues detected</div>
          <div className="flex flex-wrap gap-1.5">
            {inactivePills.map((pill, i) => (
              <span key={i} className="text-[7px] text-white/25 uppercase font-bold px-2 py-0.5 border border-white/5 rounded-sm">
                {pill.label}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
