'use client';

import React from 'react';
import type { SecurityDiff } from '@/lib/security-diff';

interface SecurityDiffPanelProps {
  diff: SecurityDiff | null;
  loading?: boolean;
  onRefresh?: () => void;
}

function DiffBadge({ count, label, color }: { count: number; label: string; color: string }) {
  if (count === 0) return null;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${color}`}>
      <span className="text-base leading-none">{count > 9 ? '9+' : count}</span>
      {label}
    </span>
  );
}

function BreakdownRow({ label, data }: { label: string; data: { new: number; resolved: number; changed: number } }) {
  if (data.new === 0 && data.resolved === 0 && data.changed === 0) return null;
  return (
    <div className="flex items-center justify-between text-[10px] py-1 border-b border-gray-100 last:border-0">
      <span className="text-gray-500 uppercase tracking-wider font-bold">{label}</span>
      <div className="flex gap-3">
        {data.new > 0 && <span className="text-red-600 font-bold">+{data.new} new</span>}
        {data.resolved > 0 && <span className="text-green-600 font-bold">-{data.resolved} fixed</span>}
        {data.changed > 0 && <span className="text-yellow-600 font-bold">~{data.changed} changed</span>}
      </div>
    </div>
  );
}

function FindingList({ items, label, emptyMsg, color }: {
  items: { type: string; severity: string; file: string; description: string; line?: number; evidence?: string }[];
  label: string;
  emptyMsg: string;
  color: string;
}) {
  if (items.length === 0) return <p className="text-[10px] text-gray-400 italic">{emptyMsg}</p>;
  return (
    <div className="space-y-2">
      <h4 className={`text-[9px] font-black uppercase tracking-widest ${color}`}>{label} ({items.length})</h4>
      <div className="space-y-1.5 max-h-48 overflow-y-auto">
        {items.map((item, i) => (
          <div key={i} className="text-[10px] border-l-2 border-gray-200 pl-2 py-1">
            <div className="flex items-center gap-2">
              <span className="font-bold uppercase">{item.type}</span>
              <span className="text-gray-400 text-[8px]">{item.severity}</span>
              {item.file && <span className="text-gray-400 ml-auto truncate max-w-[150px]">{item.file}</span>}
              {item.line && <span className="text-gray-400">:{item.line}</span>}
            </div>
            <p className="text-gray-500 truncate">{item.description}</p>
            {item.evidence && (
              <pre className="mt-1 text-[8px] text-gray-400 bg-gray-50 p-1.5 rounded overflow-x-auto whitespace-pre-wrap">{item.evidence}</pre>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export default function SecurityDiffPanel({ diff, loading, onRefresh }: SecurityDiffPanelProps) {
  if (loading) {
    return (
      <div className="border border-gray-200 p-6">
        <div className="w-24 h-2 bg-gray-200 animate-pulse mb-4" />
        <div className="w-full h-20 bg-gray-100 animate-pulse" />
      </div>
    );
  }

  if (!diff) {
    return (
      <div className="border border-white/10 bg-black/40 rounded-xl p-8 text-center space-y-6">
        <div className="flex flex-col sm:flex-row items-center justify-center gap-4 sm:gap-8 font-mono">
          {/* Base Node */}
          <div className="p-4 bg-white/[0.03] border border-white/10 rounded-lg w-48 text-left space-y-1.5">
            <div className="text-[9px] font-bold text-gray-400 uppercase tracking-widest">CHECKPOINT A</div>
            <div className="text-xs font-bold text-gray-200">INITIAL BASELINE</div>
            <div className="text-[9px] text-emerald-400 font-mono">ESTABLISHED</div>
          </div>

          {/* Connection Vector */}
          <div className="flex flex-col items-center">
            <span className="text-xs text-gray-500 font-mono">────►</span>
            <span className="text-[8px] font-bold text-gray-500 uppercase tracking-widest mt-1">DELTA COMPARISON</span>
          </div>

          {/* Target Node */}
          <div className="p-4 bg-white/[0.03] border border-white/10 rounded-lg w-48 text-left space-y-1.5">
            <div className="text-[9px] font-bold text-gray-400 uppercase tracking-widest">CHECKPOINT B</div>
            <div className="text-xs font-bold text-gray-200">SUBSEQUENT PR SCAN</div>
            <div className="text-[9px] text-yellow-400 font-mono">AWAITING COMMITS</div>
          </div>
        </div>

        <div className="max-w-md mx-auto space-y-1.5">
          <p className="text-xs font-bold text-gray-200 uppercase tracking-widest">
            Baseline Calibration Recorded
          </p>
          <p className="text-[10px] text-gray-400 leading-relaxed font-mono">
            This repository has its first scan on record. Triggering a scan on future PR commits or subsequent merges will generate a comparative differential graph showing new, fixed, and modified findings.
          </p>
        </div>
      </div>
    );
  }

  const trendLabel = diff.risk_delta > 10 ? 'CRITICAL_UP' : diff.risk_delta > 3 ? 'UP' : diff.risk_delta < -10 ? 'CRITICAL_DOWN' : diff.risk_delta < -3 ? 'DOWN' : 'STABLE';
  const trendColor = trendLabel.includes('CRITICAL_UP') ? 'text-red-600' : trendLabel === 'UP' ? 'text-orange-500' : trendLabel.includes('CRITICAL_DOWN') ? 'text-green-600' : trendLabel === 'DOWN' ? 'text-green-500' : 'text-gray-500';

  return (
    <div className="border border-gray-300">
      <div className="bg-gray-50 px-4 py-3 border-b border-gray-300 flex items-center justify-between">
        <span className="text-[10px] font-bold uppercase tracking-[0.2em]">Security Diff Analysis</span>
        <div className="flex items-center gap-4">
          <span className={`text-[11px] font-bold ${trendColor}`}>
            {diff.risk_delta > 0 ? '+' : ''}{diff.risk_delta}
            <span className="text-[8px] ml-1 text-gray-400">pts</span>
          </span>
          <div className="flex items-center gap-1">
            <DiffBadge count={diff.new_findings} label="new" color="text-red-600 bg-red-50" />
            <DiffBadge count={diff.resolved_findings} label="fixed" color="text-green-600 bg-green-50" />
            <DiffBadge count={diff.changed_findings} label="changed" color="text-yellow-600 bg-yellow-50" />
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                className="ml-2 text-[9px] font-bold text-gray-500 hover:text-black uppercase tracking-wider border border-gray-200 px-1.5 py-0.5 rounded transition-colors"
                title="Recalculate diff"
              >
                REFRESH
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="p-4 space-y-4">
        <div className="flex items-center justify-between text-[10px] text-gray-500">
          <span>Comparing current scan vs <span className="font-bold text-gray-700">{new Date(diff.prev_scan_date ?? 0).toLocaleDateString()}</span></span>
          <span className="text-gray-400">
            Risk: <span className="font-bold">{diff.prev_risk_score}</span> → <span className={`font-bold ${trendColor}`}>{diff.current_risk_score}</span>
          </span>
        </div>

        <div className="bg-gray-50 p-3 space-y-1">
          <BreakdownRow label="Secrets" data={diff.breakdown.secrets} />
          <BreakdownRow label="Injections" data={diff.breakdown.injections} />
          <BreakdownRow label="Vulnerable Deps" data={diff.breakdown.vulnerable_deps} />
          <BreakdownRow label="AI Patterns" data={diff.breakdown.ai_patterns} />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <FindingList items={diff.new_items} label="New Findings" emptyMsg="No new findings" color="text-red-600" />
          <FindingList items={diff.resolved_items} label="Resolved Findings" emptyMsg="No resolved findings" color="text-green-600" />
        </div>

        {diff.changed_items.length > 0 && (
          <FindingList items={diff.changed_items} label="Changed Severity" emptyMsg="" color="text-yellow-600" />
        )}
      </div>
    </div>
  );
}
