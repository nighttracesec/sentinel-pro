'use client';

import React, { useState } from 'react';

export interface CheckItem {
  id: string;
  label: string;
  category: string;
  status: 'pass' | 'fail' | 'warn' | 'pending' | 'skip';
  detail?: string;
  value?: string | number;
  metadata?: Record<string, unknown>;
}

interface VerificationCheckTableProps {
  checks: CheckItem[];
  title?: string;
}

const STATUS_BADGES: Record<string, { label: string; textClass: string; bgClass: string; borderClass: string; icon: string }> = {
  pass: {
    label: 'NOMINAL',
    textClass: 'text-emerald-400',
    bgClass: 'bg-emerald-500/10',
    borderClass: 'border-emerald-500/30',
    icon: '✔',
  },
  fail: {
    label: 'BREACH',
    textClass: 'text-red-400',
    bgClass: 'bg-red-500/20',
    borderClass: 'border-red-500/50',
    icon: '✖',
  },
  warn: {
    label: 'ATTENTION',
    textClass: 'text-amber-400',
    bgClass: 'bg-amber-500/15',
    borderClass: 'border-amber-500/40',
    icon: '▲',
  },
  pending: {
    label: 'EVALUATING',
    textClass: 'text-cyan-400',
    bgClass: 'bg-cyan-500/10',
    borderClass: 'border-cyan-500/30',
    icon: '◌',
  },
  skip: {
    label: 'INACTIVE',
    textClass: 'text-gray-400',
    bgClass: 'bg-white/5',
    borderClass: 'border-white/10',
    icon: '—',
  },
};

export default function VerificationCheckTable({ checks, title }: VerificationCheckTableProps) {
  const [filter, setFilter] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!checks || checks.length === 0) return null;

  const categories = Array.from(new Set(checks.map(c => c.category)));
  const filtered = filter ? checks.filter(c => c.category === filter) : checks;

  const passCount = checks.filter(c => c.status === 'pass').length;
  const failCount = checks.filter(c => c.status === 'fail').length;
  const warnCount = checks.filter(c => c.status === 'warn').length;

  return (
    <div className="bg-[#050507] border border-white/10 rounded-2xl p-6 space-y-6 shadow-2xl font-mono select-none">
      {/* HUD Telemetry Top Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <div className="flex items-center gap-2.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" />
            <h3 className="text-xs font-black uppercase tracking-[0.25em] text-white">
              {title || 'SCAN VERIFICATION MATRIX'}
            </h3>
          </div>
          <p className="text-[10px] text-gray-400 mt-1">
            Automated compliance verification across AST, heuristic engines, policies, and contracts.
          </p>
        </div>

        {/* Aggregate Status Indicators */}
        <div className="flex items-center gap-2 flex-wrap text-[10px]">
          <span className="px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-bold">
            {passCount} PASSED
          </span>
          {failCount > 0 && (
            <span className="px-2.5 py-1 rounded bg-red-500/20 border border-red-500/50 text-red-400 font-bold animate-pulse">
              {failCount} FAILED
            </span>
          )}
          {warnCount > 0 && (
            <span className="px-2.5 py-1 rounded bg-amber-500/15 border border-amber-500/40 text-amber-400 font-bold">
              {warnCount} WARNINGS
            </span>
          )}
        </div>
      </div>

      {/* Category Filter Pills */}
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-[9px] text-gray-500 uppercase font-bold tracking-widest mr-1">FILTER:</span>
        <button
          onClick={() => setFilter(null)}
          className={`text-[9px] px-3 py-1 rounded-lg uppercase font-bold tracking-wider transition-all border ${
            filter === null
              ? 'bg-white text-black border-white shadow-[0_0_12px_rgba(255,255,255,0.4)]'
              : 'bg-white/5 text-gray-400 border-white/10 hover:text-white hover:border-white/20'
          }`}
        >
          ALL ({checks.length})
        </button>
        {categories.map(cat => {
          const count = checks.filter(c => c.category === cat).length;
          const isSelected = filter === cat;
          return (
            <button
              key={cat}
              onClick={() => setFilter(isSelected ? null : cat)}
              className={`text-[9px] px-3 py-1 rounded-lg uppercase font-bold tracking-wider transition-all border ${
                isSelected
                  ? 'bg-red-600 text-white border-red-500 shadow-[0_0_12px_rgba(220,38,38,0.5)]'
                  : 'bg-white/5 text-gray-400 border-white/10 hover:text-white hover:border-white/20'
              }`}
            >
              {cat.toUpperCase()} ({count})
            </button>
          );
        })}
      </div>

      {/* Modern Tactical Matrix Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
        {filtered.map(check => {
          const cfg = STATUS_BADGES[check.status] || STATUS_BADGES.pending;
          const isExpanded = expandedId === check.id;

          return (
            <div
              key={check.id}
              onClick={() => setExpandedId(isExpanded ? null : check.id)}
              className={`border rounded-xl p-4 transition-all duration-200 cursor-pointer flex flex-col justify-between group ${
                isExpanded
                  ? 'bg-white/[0.04] border-white/30 shadow-[0_0_20px_rgba(0,0,0,0.8)]'
                  : 'bg-black/50 border-white/10 hover:border-white/20 hover:bg-white/[0.02]'
              }`}
            >
              <div>
                {/* Card Top: Status Badge + Category */}
                <div className="flex items-center justify-between gap-2 mb-2.5">
                  <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[9px] font-black tracking-wider border ${cfg.bgClass} ${cfg.textClass} ${cfg.borderClass}`}>
                    <span>{cfg.icon}</span>
                    <span>{cfg.label}</span>
                  </span>

                  <span className="text-[8px] uppercase tracking-widest text-gray-500 px-1.5 py-0.5 rounded bg-white/5">
                    {check.category}
                  </span>
                </div>

                {/* Check Label */}
                <div className="text-xs font-bold text-gray-100 group-hover:text-white transition-colors">
                  {check.label}
                </div>

                {/* Telemetry Metric Value */}
                {check.value !== undefined && (
                  <div className="text-[11px] font-mono font-black text-gray-300 mt-1">
                    {check.value}
                  </div>
                )}
              </div>

              {/* Expandable Brief / Details */}
              {check.detail && (
                <div className="mt-3 pt-2.5 border-t border-white/5">
                  <div className="flex items-center justify-between text-[9px] text-gray-500 group-hover:text-gray-400">
                    <span className="truncate">{isExpanded ? 'TELEMETRY BRIEF' : check.detail}</span>
                    <span className="ml-2 font-mono">{isExpanded ? '▲' : '▼'}</span>
                  </div>

                  {isExpanded && (
                    <div className="mt-2 text-[10px] text-gray-300 leading-relaxed bg-black/70 p-2.5 rounded-lg border border-white/10">
                      <p>{check.detail}</p>
                      {check.metadata && Object.keys(check.metadata).length > 0 && (
                        <div className="flex flex-wrap gap-1.5 mt-2 pt-2 border-t border-white/10">
                          {Object.entries(check.metadata).map(([k, v]) => (
                            <span key={k} className="text-[8px] bg-white/10 text-gray-300 px-1.5 py-0.5 rounded font-mono">
                              {k}: {String(v)}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
