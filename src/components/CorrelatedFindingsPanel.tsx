'use client';

import React, { useState } from 'react';
import type { CorrelationReport, FindingCluster } from '@/lib/correlated-findings';

interface CorrelatedFindingsPanelProps {
  correlation: CorrelationReport | null;
  loading?: boolean;
  onRefresh?: () => void;
}

const CLUSTER_ICONS: Record<string, string> = {
  file_hotspot: '\u{1F4C4}',
  type_trend: '\u{1F4C8}',
  co_occurrence: '\u{1F517}',
  persistent: '\u{1F504}',
  attack_pattern: '\u{26A1}',
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'text-red-600 bg-red-50 border-red-200',
  HIGH: 'text-orange-600 bg-orange-50 border-orange-200',
  MEDIUM: 'text-yellow-600 bg-yellow-50 border-yellow-200',
  LOW: 'text-blue-600 bg-blue-50 border-blue-200',
};

const SEVERITY_LABELS: Record<string, string> = {
  CRITICAL: 'text-red-600',
  HIGH: 'text-orange-600',
  MEDIUM: 'text-yellow-600',
  LOW: 'text-blue-600',
};

function ClusterBadge({ cluster }: { cluster: FindingCluster }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className={`border rounded-lg ${SEVERITY_COLORS[cluster.severity] || 'border-gray-200 bg-white'}`}>
      <button
        onClick={() => setExpanded(!expanded)}
        className="w-full text-left px-3 py-2 flex items-center justify-between gap-2 hover:opacity-80 transition-opacity"
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-sm">{CLUSTER_ICONS[cluster.type] || '\u{1F9F0}'}</span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] font-black uppercase tracking-wider truncate">{cluster.label}</span>
              <span className={`text-[9px] font-bold ${SEVERITY_LABELS[cluster.severity] || 'text-gray-500'}`}>
                {cluster.severity}
              </span>
            </div>
            <div className="text-[9px] text-gray-500 mt-0.5">
              Score: {cluster.score}/100 &middot; {cluster.count} {cluster.count === 1 ? 'occurrence' : 'occurrences'}
            </div>
          </div>
        </div>
        <span className="text-gray-400 text-xs shrink-0">{expanded ? '\u25B2' : '\u25BC'}</span>
      </button>

      {expanded && (
        <div className="px-3 pb-3 border-t border-inherit pt-2">
          <p className="text-[10px] text-gray-600 mb-2">{cluster.description}</p>
          {cluster.findings.length > 0 && (
            <div className="space-y-1">
              <span className="text-[8px] font-bold uppercase tracking-widest text-gray-400">Related Findings</span>
              <div className="space-y-1 max-h-40 overflow-y-auto">
                {cluster.findings.map((f, i) => (
                  <div key={i} className="text-[10px] border-l-2 border-gray-200 pl-2 py-0.5">
                    <div className="flex items-center gap-1.5">
                      <span className="font-bold text-[9px] uppercase">{f.type}</span>
                      <span className={`text-[8px] ${SEVERITY_LABELS[f.severity] || 'text-gray-400'}`}>{f.severity}</span>
                    </div>
                    <div className="text-[9px] text-gray-500 truncate">
                      {f.file}{f.line ? `:${f.line}` : ''}
                    </div>
                    <p className="text-[9px] text-gray-600 truncate">{f.description}</p>
                    {f.evidence && (
                      <pre className="mt-0.5 text-[8px] text-gray-400 bg-gray-50 p-1 rounded overflow-x-auto whitespace-pre-wrap">{f.evidence}</pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
          {cluster.metadata && Object.keys(cluster.metadata).length > 0 && (
            <div className="mt-1.5">
              <span className="text-[8px] font-bold uppercase tracking-widest text-gray-400">Metadata</span>
              <div className="flex flex-wrap gap-1 mt-0.5">
                {Object.entries(cluster.metadata).map(([k, v]) => (
                  <span key={k} className="text-[8px] bg-gray-100 text-gray-500 px-1.5 py-0.5 rounded">
                    {k}: {String(v)}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function CorrelatedFindingsPanel({ correlation, loading, onRefresh }: CorrelatedFindingsPanelProps) {
  if (loading) {
    return (
      <div className="animate-pulse space-y-2">
        <div className="h-4 bg-gray-200 rounded w-1/3" />
        <div className="h-20 bg-gray-100 rounded" />
        <div className="h-20 bg-gray-100 rounded" />
      </div>
    );
  }

  if (!correlation) {
    return (
      <div className="text-center py-6">
        <p className="text-[11px] text-gray-400">No correlation data available. Run more scans to enable finding correlation.</p>
        {onRefresh && (
          <button onClick={onRefresh} className="mt-2 text-[10px] text-blue-600 hover:underline">
            Refresh
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Summary bar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <h3 className="text-[10px] font-black uppercase tracking-widest text-gray-700">Correlated Findings</h3>
          {correlation.clusters.length > 0 && (
            <span className={`text-[9px] font-bold ${correlation.risk_score >= 60 ? 'text-red-600' : correlation.risk_score >= 30 ? 'text-yellow-600' : 'text-blue-600'}`}>
              Risk: {correlation.risk_score}/100
            </span>
          )}
        </div>
        {onRefresh && (
          <button onClick={onRefresh} className="text-[9px] text-blue-600 hover:underline">
            Refresh
          </button>
        )}
      </div>

      <p className="text-[10px] text-gray-500 leading-relaxed">{correlation.summary}</p>

      {/* Stats row */}
      <div className="flex gap-3 text-[9px] text-gray-500 flex-wrap">
        <span>{correlation.total_findings} total findings</span>
        <span>{correlation.unique_types} types</span>
        <span>{correlation.clusters.length} clusters</span>
        {correlation.persistent_count > 0 && (
          <span className="text-orange-600 font-bold">{correlation.persistent_count} persistent</span>
        )}
      </div>

      {/* Hot files */}
      {correlation.hot_files.length > 0 && (
        <div className="flex flex-wrap gap-1">
          <span className="text-[8px] font-bold uppercase tracking-widest text-gray-400 self-center mr-1">Hot Files:</span>
          {correlation.hot_files.map(f => (
            <span key={f} className="text-[8px] bg-red-50 text-red-600 px-1.5 py-0.5 rounded font-mono truncate max-w-[180px]">
              {f}
            </span>
          ))}
        </div>
      )}

      {/* Cluster list */}
      <div className="space-y-1">
        {correlation.clusters.length === 0 ? (
          <p className="text-[10px] text-gray-400 italic">No significant finding correlations detected in this scan set.</p>
        ) : (
          correlation.clusters.map(cluster => (
            <ClusterBadge key={cluster.id} cluster={cluster} />
          ))
        )}
      </div>
    </div>
  );
}
