'use client';

import React, { useState, useEffect, useCallback } from 'react';
import RuntimeIncidentDossier from '@/components/admin/RuntimeIncidentDossier';

interface RuntimeHost {
  id: string;
  host_id: string;
  device_name: string;
  environment: string;
  platform_os: string;
  kernel_version: string | null;
  tetragon_version: string | null;
  runtime_version: string | null;
  status: 'HEALTHY' | 'DEGRADED' | 'DISCONNECTED' | 'CONTAINED';
  active_incidents_count: number;
  loss_events_count: number;
  last_heartbeat_at: string;
  revoked_at: string | null;
}

interface IncidentStep {
  type: string;
  delta_ms?: number;
  binary?: string;
  target?: string;
}

interface SanitizedEnvelope {
  scenario_id?: string;
  scenario_name?: string;
  detection?: string;
  severity?: string;
  confidence_score?: number;
  confidence_label?: string;
  actor?: {
    id: string;
    identity?: Record<string, string>;
    role?: string;
  };
  vector?: {
    vector?: string;
    target?: string;
    destClassification?: string;
  };
  sequence?: IncidentStep[];
  why_flagged?: string;
  epistemic_audit?: {
    what_we_know?: string[];
    what_remains_unconfirmed?: string[];
  };
  containment?: {
    level: string;
    mode: string;
    reason?: string;
    autoContain?: boolean;
  };
  engine_benchmarks?: {
    fsm_latency_us?: number;
    decision_latency_us?: number;
    total_latency_us?: number;
    total_latency_ms?: number;
  };
  process?: {
    pid?: number;
    ppid?: number;
    binary?: string;
    arguments_hash?: string;
  };
  network?: {
    destination_ip?: string;
    destination_port?: number;
    protocol?: string;
  };
  [key: string]: unknown;
}

interface RuntimeIncident {
  id: string;
  client_incident_id: string;
  actor_type: string;
  actor_id: string;
  rule_id: string;
  severity: string;
  containment_level: string;
  containment_status: string;
  evidence_record_hash: string | null;
  analysis_result?: Record<string, unknown> | null;
  analysis_version?: string | null;
  analysis_completed_at?: string | null;
  sanitized_envelope?: SanitizedEnvelope;
  created_at: string;
  runtime_hosts?: {
    device_name: string;
    host_id: string;
    environment: string;
  };
}

interface DeletionLogEntry {
  timestamp: string;
  action: string;
  deleted_count: number;
  deleted_ids: string[];
  message: string;
}

function toRecords(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.filter(item => item && typeof item === 'object' && !Array.isArray(item)) as Record<string, unknown>[] : [];
}

type DossierTab = 
  | 'assessment' 
  | 'investigation' 
  | 'attack_context' 
  | 'technical_evidence' 
  | 'provenance' 
  | 'response' 
  | 'raw' 
  | 'diagnostics';

export default function RuntimeFleetPanel() {
  const [hosts, setHosts] = useState<RuntimeHost[]>([]);
  const [incidents, setIncidents] = useState<RuntimeIncident[]>([]);
  const [runtimeMaxHosts, setRuntimeMaxHosts] = useState(1);
  const [analysisAvailable, setAnalysisAvailable] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [heartbeatNow, setHeartbeatNow] = useState<number | null>(null);
  const [msg, setMsg] = useState<{ type: 'success' | 'error' | 'info'; text: string } | null>(null);

  // Filter state for incidents table
  type DatePreset = 'all' | '24h' | '7d' | '30d' | 'custom';
  const [datePreset, setDatePreset] = useState<DatePreset>('all');
  const [tableFilter, setTableFilter] = useState<'all' | 'production' | 'synthetic'>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [hoveredSeverity, setHoveredSeverity] = useState<string | null>(null);
  const [filterStart, setFilterStart] = useState('');
  const [filterEnd, setFilterEnd] = useState('');

  const applyDatePreset = (preset: DatePreset) => {
    setDatePreset(preset);
    const now = new Date();
    if (preset === 'all') {
      setFilterStart('');
      setFilterEnd('');
    } else if (preset === '24h') {
      const past = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      setFilterStart(past.toISOString().slice(0, 10));
      setFilterEnd(now.toISOString().slice(0, 10));
    } else if (preset === '7d') {
      const past = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      setFilterStart(past.toISOString().slice(0, 10));
      setFilterEnd(now.toISOString().slice(0, 10));
    } else if (preset === '30d') {
      const past = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
      setFilterStart(past.toISOString().slice(0, 10));
      setFilterEnd(now.toISOString().slice(0, 10));
    } else if (preset === 'custom') {
      if (!filterStart) {
        const past = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
        setFilterStart(past.toISOString().slice(0, 10));
      }
      if (!filterEnd) {
        setFilterEnd(now.toISOString().slice(0, 10));
      }
    }
  };

  // Selection & deletion state
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [deletionLog, setDeletionLog] = useState<DeletionLogEntry[]>([]);
  const [showDeletionLog, setShowDeletionLog] = useState(false);
  const [showDeleteAllConfirm, setShowDeleteAllConfirm] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Modals state
  const [showEnrollModal, setShowEnrollModal] = useState(false);
  const [selectedIncident, setSelectedIncident] = useState<RuntimeIncident | null>(null);
  const [activeDossierTab, setActiveDossierTab] = useState<DossierTab>('assessment');
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);

  // Enrollment form state
  const [deviceName, setDeviceName] = useState('');
  const [hostId, setHostId] = useState('');
  const [environment, setEnvironment] = useState<'production' | 'staging' | 'ai_runner'>('production');
  const [enrolling, setEnrolling] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);

  const loadData = useCallback(async (indicateLoading = false) => {
    if (indicateLoading) {
      setRefreshing(true);
      setMsg(null);
    }
    try {
      const incidentParams = new URLSearchParams({ limit: '200' });
      if (filterStart) incidentParams.set('start_date', new Date(filterStart).toISOString());
      if (filterEnd) {
        const end = new Date(filterEnd);
        end.setHours(23, 59, 59, 999);
        incidentParams.set('end_date', end.toISOString());
      }
      const [hostsRes, incidentsRes] = await Promise.all([
        fetch('/api/admin/runtime/hosts', { cache: 'no-store' }),
        fetch(`/api/admin/runtime/incidents?${incidentParams.toString()}`, { cache: 'no-store' }),
      ]);
      if (!hostsRes.ok || !incidentsRes.ok) {
        throw new Error(`Fleet refresh failed (hosts ${hostsRes.status}, incidents ${incidentsRes.status}).`);
      }
      const [hostsData, incidentsData] = await Promise.all([hostsRes.json(), incidentsRes.json()]);
      setHosts(hostsData.hosts || []);
      setRuntimeMaxHosts(Number.isSafeInteger(hostsData.runtime_max_hosts) ? hostsData.runtime_max_hosts : 1);
      setIncidents(incidentsData.incidents || []);
      setAnalysisAvailable(incidentsData.analysis_available === true);
      setLastUpdated(new Date().toISOString());
      // Clear selection after reload
      setSelectedIds(new Set());
    } catch (error) {
      setMsg({ type: 'error', text: error instanceof Error ? error.message : 'Failed to synchronize runtime fleet data.' });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [filterStart, filterEnd]);

  useEffect(() => {
    const firstLoad = setTimeout(() => { void loadData(); }, 0);
    return () => clearTimeout(firstLoad);
  }, [loadData]);

  useEffect(() => {
    const firstTick = setTimeout(() => setHeartbeatNow(Date.now()), 0);
    const interval = setInterval(() => setHeartbeatNow(Date.now()), 30000);
    return () => { clearTimeout(firstTick); clearInterval(interval); };
  }, []);

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!deviceName) return;
    setEnrolling(true);
    setMsg(null);
    setGeneratedKey(null);

    try {
      const res = await fetch('/api/admin/runtime/hosts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deviceName,
          hostId: hostId || `host_${Date.now()}`,
          environment,
        }),
      });

      const d = await res.json();
      if (res.ok) {
        setGeneratedKey(d.token);
        setDeviceName('');
        setHostId('');
        loadData();
      } else {
        setMsg({ type: 'error', text: `Enrollment failed: ${d.error}` });
      }
    } catch {
      setMsg({ type: 'error', text: 'Network error during host enrollment.' });
    } finally {
      setEnrolling(false);
    }
  };

  // ── Selection helpers ──────────────────────────────────────────────────
  const toggleSelect = (id: string) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === filteredIncidents.length && filteredIncidents.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filteredIncidents.map(i => i.id)));
    }
  };

  // ── Delete helpers ─────────────────────────────────────────────────────
  const handleDeleteSelected = async () => {
    if (selectedIds.size === 0) return;
    if (!confirm(`¿Eliminar ${selectedIds.size} incidente(s) seleccionado(s)? Esta acción es permanente.`)) return;
    setDeleting(true);
    setMsg(null);
    try {
      const res = await fetch('/api/admin/runtime/incidents', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: Array.from(selectedIds) }),
      });
      const d = await res.json();
      if (res.ok) {
        const entry: DeletionLogEntry = {
          timestamp: new Date().toISOString(),
          action: d.action || 'DELETE_BATCH',
          deleted_count: d.deleted_count ?? selectedIds.size,
          deleted_ids: d.deleted_ids || Array.from(selectedIds),
          message: d.message || `${d.deleted_count ?? selectedIds.size} incident(s) deleted.`,
        };
        setDeletionLog(prev => [entry, ...prev]);
        setShowDeletionLog(true);
        setMsg({ type: 'success', text: entry.message });
        await loadData(false);
      } else {
        setMsg({ type: 'error', text: `Delete failed: ${d.error || res.statusText}` });
      }
    } catch (err) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Network error during delete.' });
    } finally {
      setDeleting(false);
    }
  };

  const handlePurgeAll = async () => {
    setShowDeleteAllConfirm(false);
    setDeleting(true);
    setMsg(null);
    try {
      const res = await fetch('/api/admin/runtime/incidents?all=true', { method: 'DELETE' });
      const d = await res.json();
      if (res.ok) {
        const entry: DeletionLogEntry = {
          timestamp: new Date().toISOString(),
          action: 'PURGE_ALL',
          deleted_count: d.deleted_count ?? 0,
          deleted_ids: d.deleted_ids || [],
          message: d.message || `All incidents purged (${d.deleted_count ?? 0} records removed).`,
        };
        setDeletionLog(prev => [entry, ...prev]);
        setShowDeletionLog(true);
        setMsg({ type: 'success', text: entry.message });
        await loadData(false);
      } else {
        setMsg({ type: 'error', text: `Purge failed: ${d.error || res.statusText}` });
      }
    } catch (err) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Network error during purge.' });
    } finally {
      setDeleting(false);
    }
  };

  // ── Export helpers ─────────────────────────────────────────────────────
  const handleExport = (format: 'json' | 'csv') => {
    const data = filteredIncidents;
    let content: string;
    let mime: string;
    let ext: string;
    if (format === 'json') {
      content = JSON.stringify(data, null, 2);
      mime = 'application/json';
      ext = 'json';
    } else {
      const headers = ['id', 'created_at', 'rule_id', 'severity', 'actor_id', 'containment_level', 'containment_status', 'analysis_version', 'device_name', 'environment'];
      const rows = data.map(inc => headers.map(h => {
        if (h === 'device_name') return JSON.stringify(inc.runtime_hosts?.device_name || '');
        if (h === 'environment') return JSON.stringify(inc.runtime_hosts?.environment || '');
        const v = (inc as unknown as Record<string, unknown>)[h];
        return JSON.stringify(v ?? '');
      }).join(','));
      content = [headers.join(','), ...rows].join('\n');
      mime = 'text/csv';
      ext = 'csv';
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-runtime-incidents-${new Date().toISOString().slice(0, 10)}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRevoke = async (id: string, name: string) => {
    if (!confirm(`Are you sure you want to revoke credential for host '${name}'? Telemetry and daemon heartbeats will immediately be rejected.`)) {
      return;
    }

    try {
      const res = await fetch(`/api/admin/runtime/hosts?id=${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setMsg({ type: 'info', text: `Host token for '${name}' revoked successfully.` });
        loadData();
      } else {
        const d = await res.json();
        setMsg({ type: 'error', text: `Revocation failed: ${d.error}` });
      }
    } catch {
      setMsg({ type: 'error', text: 'Network error during token revocation.' });
    }
  };

  const copyToClipboard = (text: string, type: 'key' | 'raw') => {
    navigator.clipboard.writeText(text);
    if (type === 'key') {
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 2500);
    } else {
      setCopiedRaw(true);
      setTimeout(() => setCopiedRaw(false), 2500);
    }
  };

  // Metrics definitions (Formalized per Audit Spec)
  const isHeartbeatActive = (lastHb: string) => {
    if (!lastHb || heartbeatNow === null) return false;
    const diffMs = heartbeatNow - new Date(lastHb).getTime();
    return diffMs <= 180000; // 3 minutes window
  };

  const registeredHosts = hosts.filter((h) => !h.revoked_at);
  const activeStreamingHosts = registeredHosts.filter((h) => isHeartbeatActive(h.last_heartbeat_at));
  const availableSlots = Math.max(0, runtimeMaxHosts - registeredHosts.length);
  const SEVERITY_CONFIG: Record<string, { color: string; label: string; textClass: string; bgClass: string; borderClass: string }> = {
    CRITICAL: { color: '#ef4444', label: 'Critical', textClass: 'text-red-400', bgClass: 'bg-red-500/10', borderClass: 'border-red-500/40' },
    HIGH: { color: '#f97316', label: 'High', textClass: 'text-orange-400', bgClass: 'bg-orange-500/10', borderClass: 'border-orange-500/40' },
    MEDIUM: { color: '#facc15', label: 'Medium', textClass: 'text-amber-400', bgClass: 'bg-amber-400/10', borderClass: 'border-amber-400/40' },
    LOW: { color: '#06b6d4', label: 'Low', textClass: 'text-cyan-400', bgClass: 'bg-cyan-500/10', borderClass: 'border-cyan-500/40' },
    INFORMATIONAL: { color: '#3b82f6', label: 'Info', textClass: 'text-blue-400', bgClass: 'bg-blue-500/10', borderClass: 'border-blue-500/40' },
  };

  const severityBreakdown = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'].map(severity => ({
    severity,
    count: incidents.filter(incident => incident.severity.toUpperCase() === severity).length,
  }));
  const totalSeverityCount = severityBreakdown.reduce((acc, curr) => acc + curr.count, 0);

  let accumulatedDash = 0;
  const donutSlices = severityBreakdown.map((item) => {
    const ratio = totalSeverityCount > 0 ? item.count / totalSeverityCount : 0;
    const strokeDash = ratio * 471.2389;
    const strokeGap = 471.2389 - strokeDash;
    const offset = -accumulatedDash;
    accumulatedDash += strokeDash;
    const percentage = totalSeverityCount > 0 ? ((item.count / totalSeverityCount) * 100).toFixed(1) : '0.0';
    return {
      ...item,
      ratio,
      percentage,
      strokeDash,
      strokeGap,
      offset,
      config: SEVERITY_CONFIG[item.severity] || { color: '#71717a', label: item.severity, textClass: 'text-zinc-400', bgClass: 'bg-zinc-800', borderClass: 'border-zinc-700' },
    };
  });

  const getEnvBadge = (env: string) => {
    switch (env?.toLowerCase()) {
      case 'production':
        return 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30';
      case 'staging':
        return 'bg-amber-500/10 text-amber-400 border border-amber-500/30';
      case 'ai_runner':
        return 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30';
      default:
        return 'bg-zinc-800 text-zinc-300 border border-zinc-700';
    }
  };

  const getStatusBadge = (status: string, revoked: boolean, lastHb: string) => {
    if (revoked) {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider bg-zinc-800 text-zinc-400 border border-zinc-700">
          <span className="w-1.5 h-1.5 rounded-full bg-zinc-500"></span>
          REVOKED
        </span>
      );
    }
    const isLive = isHeartbeatActive(lastHb);
    switch (status) {
      case 'HEALTHY':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
            <span className={`w-1.5 h-1.5 rounded-full bg-emerald-400 ${isLive ? 'animate-pulse' : 'opacity-60'}`}></span>
            {isLive ? 'HEALTHY' : 'IDLE / RECENT'}
          </span>
        );
      case 'DEGRADED':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider bg-amber-500/10 text-amber-400 border border-amber-500/30">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-ping"></span>
            DEGRADED
          </span>
        );
      case 'CONTAINED':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider bg-red-500/20 text-red-400 border border-red-500/40">
            <span className="w-1.5 h-1.5 rounded-full bg-red-400"></span>
            CONTAINED
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider bg-zinc-800 text-zinc-300 border border-zinc-700">
            {status}
          </span>
        );
    }
  };

  const isSyntheticScenario = (inc: RuntimeIncident) => {
    const env = inc.sanitized_envelope;
    return env?.synthetic === true || Boolean(env?.scenario_id);
  };

  const getIncidentClassification = (inc: RuntimeIncident) => {
    return {
      title: `Señal reportada por Runtime: ${inc.rule_id}`,
      classification: inc.rule_id,
      mitreCandidate: 'Sin mapeo verificado',
      status: 'RECIBIDO · ANÁLISIS NO SOLICITADO',
      isLab: isSyntheticScenario(inc),
    };
  };

  const getSeverityBadge = (severity: string) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-red-500/20 text-red-400 border border-red-500/50 font-black';
      case 'HIGH':
        return 'bg-orange-500/20 text-orange-400 border border-orange-500/50 font-black';
      case 'MEDIUM':
        return 'bg-amber-500/20 text-amber-400 border border-amber-500/50';
      default:
        return 'bg-zinc-800 text-zinc-300 border border-zinc-700';
    }
  };

  // Filtered incidents for table
  const filteredIncidents = incidents.filter((inc) => {
    if (tableFilter === 'production' && isSyntheticScenario(inc)) return false;
    if (tableFilter === 'synthetic' && !isSyntheticScenario(inc)) return false;
    if (severityFilter !== 'all' && inc.severity.toUpperCase() !== severityFilter) return false;
    if (filterStart) {
      const start = new Date(filterStart);
      start.setHours(0, 0, 0, 0);
      if (new Date(inc.created_at) < start) return false;
    }
    if (filterEnd) {
      const end = new Date(filterEnd);
      end.setHours(23, 59, 59, 999);
      if (new Date(inc.created_at) > end) return false;
    }
    return true;
  });

  return (
    <div className="space-y-8 font-mono text-zinc-100">
      {/* Toast Notification */}
      {msg && (
        <div
          className={`p-4 text-xs font-bold uppercase tracking-wider flex justify-between items-center border ${
            msg.type === 'error'
              ? 'bg-red-950/80 border-red-500 text-red-200'
              : msg.type === 'success'
              ? 'bg-emerald-950/80 border-emerald-500 text-emerald-200'
              : 'bg-zinc-900 border-zinc-700 text-zinc-200'
          }`}
        >
          <span>{msg.text}</span>
          <button
            onClick={() => setMsg(null)}
            className="text-zinc-400 hover:text-white uppercase font-bold text-[10px] px-2 py-0.5 border border-zinc-700"
          >
            ✕ Dismiss
          </button>
        </div>
      )}

      {/* ── Formalized Fleet Metric Cards ────────────────────────────────────── */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Enrolled Hosts */}
        <div className="bg-[#12141a] border border-zinc-800 p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.4)] relative overflow-hidden group hover:border-emerald-500/50 transition-colors">
          <div className="text-zinc-500 text-[10px] uppercase tracking-widest font-bold">Enrolled Hosts</div>
          <div className="text-4xl font-black tracking-tighter mt-2 text-white">
            {registeredHosts.length} <span className="text-xs text-zinc-500 font-normal">/ {runtimeMaxHosts}</span>
          </div>
          <div className="text-[10px] text-emerald-400 mt-2 uppercase tracking-wider font-bold flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
            {registeredHosts.length} ENROLLED · {activeStreamingHosts.length} HEARTBEAT RECENT (3 MIN)
          </div>
          <div className="absolute top-0 right-0 p-3 text-[9px] font-mono text-zinc-600 font-bold uppercase">HOST_MESH</div>
        </div>

        {/* Recorded Incidents */}
        <div className="bg-[#12141a] border border-zinc-800 p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.4)] relative overflow-hidden group hover:border-red-500/50 transition-colors">
          <div className="text-zinc-500 text-[10px] uppercase tracking-widest font-bold">Recorded Incidents</div>
          <div className={`text-4xl font-black tracking-tighter mt-2 ${incidents.length > 0 ? 'text-red-400' : 'text-white'}`}>
            {incidents.length}
          </div>
          <div className="text-[10px] text-zinc-400 mt-2 uppercase tracking-wider font-bold">
            {incidents.length > 0 ? `${incidents.length} runtime incident reports received` : 'No incident reports received'}
          </div>
          <div className="absolute top-0 right-0 p-3 text-[9px] font-mono text-zinc-600 font-bold uppercase">LEDGER_V1</div>
        </div>

        {/* Enterprise Quota */}
        <div className="bg-[#12141a] border border-zinc-800 p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.4)] relative overflow-hidden group hover:border-amber-500/50 transition-colors">
          <div className="text-zinc-500 text-[10px] uppercase tracking-widest font-bold">Host Capacity</div>
          <div className="text-4xl font-black tracking-tighter mt-2 text-white">{availableSlots}</div>
          <div className="text-[10px] text-amber-400 mt-2 uppercase tracking-wider font-bold">
            {registeredHosts.length} / {runtimeMaxHosts} USED · {availableSlots} SLOTS REMAINING
          </div>
          <div className="absolute top-0 right-0 p-3 text-[9px] font-mono text-zinc-600 font-bold uppercase">CAPACITY</div>
        </div>

        {/* Evidence Integrity */}
        <div className="bg-[#12141a] border border-zinc-800 p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.4)] relative overflow-hidden group hover:border-cyan-500/50 transition-colors">
          <div className="text-zinc-500 text-[10px] uppercase tracking-widest font-bold">Evidence Integrity</div>
          <div className="text-2xl font-black tracking-tighter mt-3 text-cyan-400">SHA-256 LEDGER</div>
          <div className="text-[10px] text-zinc-400 mt-2 uppercase tracking-wider">
            Runtime-reported · Cloud has not verified the local chain
          </div>
          <div className="absolute top-0 right-0 p-3 text-[9px] font-mono text-zinc-600 font-bold uppercase">PROVENANCE</div>
        </div>
      </div>

      {/* ── Severity Distribution Donut & Analytics Hub ────────────────────────── */}
      <section className="border border-zinc-800 bg-[#12141a] p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.4)]" aria-label="Received incident severity distribution">
        <div className="mb-4 flex flex-wrap items-baseline justify-between gap-3 border-b border-zinc-800/80 pb-3">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyan-400"></span>
            <h2 className="text-xs font-black uppercase tracking-widest text-white">Severity Intelligence & Proportion Breakdown</h2>
          </div>
          <div className="flex items-center gap-3 text-[10px]">
            {severityFilter !== 'all' && (
              <button
                type="button"
                onClick={() => setSeverityFilter('all')}
                className="text-amber-400 hover:text-amber-300 font-bold uppercase tracking-wider border border-amber-500/30 bg-amber-500/10 px-2 py-0.5"
              >
                ✕ Clear {severityFilter} Filter
              </button>
            )}
            <span className="text-zinc-500 uppercase tracking-wider">{totalSeverityCount} total telemetry reports</span>
          </div>
        </div>

        <div className="flex flex-col lg:flex-row items-center gap-6">
          {/* SVG Pie/Donut Chart */}
          <div className="relative flex flex-col items-center justify-center shrink-0">
            <svg viewBox="0 0 200 200" className="w-48 h-48 drop-shadow-[0_0_20px_rgba(0,0,0,0.7)]">
              {/* Background ring */}
              <circle
                cx="100"
                cy="100"
                r="75"
                fill="none"
                stroke="#18181b"
                strokeWidth="22"
              />
              {totalSeverityCount === 0 ? (
                <circle
                  cx="100"
                  cy="100"
                  r="75"
                  fill="none"
                  stroke="#27272a"
                  strokeWidth="22"
                  strokeDasharray="471.2389"
                />
              ) : (
                donutSlices.map((slice) => {
                  if (slice.count === 0) return null;
                  const isHovered = hoveredSeverity === slice.severity;
                  const isSelected = severityFilter === slice.severity;
                  return (
                    <circle
                      key={slice.severity}
                      cx="100"
                      cy="100"
                      r="75"
                      fill="none"
                      stroke={slice.config.color}
                      strokeWidth={isHovered || isSelected ? 26 : 22}
                      strokeDasharray={`${slice.strokeDash} ${slice.strokeGap}`}
                      strokeDashoffset={slice.offset}
                      transform="rotate(-90 100 100)"
                      className="transition-all duration-200 cursor-pointer"
                      style={{
                        opacity: hoveredSeverity && !isHovered ? 0.35 : 1,
                        filter: isHovered || isSelected ? `drop-shadow(0 0 8px ${slice.config.color})` : 'none',
                      }}
                      onMouseEnter={() => setHoveredSeverity(slice.severity)}
                      onMouseLeave={() => setHoveredSeverity(null)}
                      onClick={() => setSeverityFilter(prev => prev === slice.severity ? 'all' : slice.severity)}
                    />
                  );
                })
              )}
              {/* Center Readout */}
              <g className="pointer-events-none select-none">
                <text
                  x="100"
                  y={hoveredSeverity ? 92 : 98}
                  textAnchor="middle"
                  className="text-3xl font-black fill-white tracking-tight font-mono"
                >
                  {hoveredSeverity
                    ? donutSlices.find(s => s.severity === hoveredSeverity)?.count ?? totalSeverityCount
                    : totalSeverityCount}
                </text>
                <text
                  x="100"
                  y={hoveredSeverity ? 110 : 116}
                  textAnchor="middle"
                  className={`text-[8px] font-bold uppercase tracking-widest ${hoveredSeverity ? (SEVERITY_CONFIG[hoveredSeverity]?.textClass || 'fill-zinc-400') : 'fill-zinc-500'}`}
                >
                  {hoveredSeverity ? hoveredSeverity : 'INCIDENTS'}
                </text>
                {hoveredSeverity && (
                  <text
                    x="100"
                    y="124"
                    textAnchor="middle"
                    className="text-[9px] font-mono fill-zinc-400"
                  >
                    {donutSlices.find(s => s.severity === hoveredSeverity)?.percentage}%
                  </text>
                )}
              </g>
            </svg>
            <div className="mt-2 text-[9px] text-zinc-500 uppercase tracking-widest">
              Click slice to filter
            </div>
          </div>

          {/* Interactive Severity Proportion Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3 w-full">
            {donutSlices.map((slice) => {
              const isSelected = severityFilter === slice.severity;
              const isHovered = hoveredSeverity === slice.severity;
              return (
                <button
                  key={slice.severity}
                  type="button"
                  onClick={() => setSeverityFilter(prev => prev === slice.severity ? 'all' : slice.severity)}
                  onMouseEnter={() => setHoveredSeverity(slice.severity)}
                  onMouseLeave={() => setHoveredSeverity(null)}
                  className={`text-left p-3.5 border transition-all relative ${
                    isSelected
                      ? `${slice.config.bgClass} ${slice.config.borderClass} ring-1 ring-inset ${slice.config.borderClass} shadow-[0_0_15px_rgba(0,0,0,0.5)]`
                      : isHovered
                      ? 'bg-[#181a24] border-zinc-700'
                      : 'bg-[#090a0d] border-zinc-800/90 hover:border-zinc-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-300">
                      <span className="w-2 h-2 rounded-full" style={{ backgroundColor: slice.config.color }} />
                      {slice.config.label}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-400">{slice.percentage}%</span>
                  </div>
                  <div className="mt-2 text-2xl font-black tracking-tight text-white flex items-baseline justify-between font-mono">
                    <span>{slice.count}</span>
                    {isSelected && (
                      <span className="text-[8px] font-mono font-bold text-emerald-400 uppercase tracking-widest border border-emerald-500/40 bg-emerald-500/20 px-1 py-0.5">
                        ACTIVE
                      </span>
                    )}
                  </div>
                  <div className="mt-2.5 h-1.5 w-full bg-zinc-900 rounded overflow-hidden">
                    <div
                      className="h-full rounded transition-all duration-300"
                      style={{
                        width: `${slice.percentage}%`,
                        backgroundColor: slice.config.color,
                      }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* ── Active Investigations Ledger (The Primary Entity) ─────────────────── */}
      <div className="bg-[#12141a] border border-zinc-800 shadow-[6px_6px_0px_0px_rgba(0,0,0,0.5)]">
        <div className="p-5 border-b border-zinc-800 flex flex-wrap justify-between items-start gap-4 bg-[#161821]">
          <div>
            <h2 className="text-xs font-black uppercase tracking-widest text-white flex items-center gap-2">
              <span className={`w-2 h-2 rounded-full ${incidents.length > 0 ? 'bg-red-400 animate-ping' : 'bg-zinc-600'}`}></span>
              Runtime Incident Reports
            </h2>
            <p className="text-[10px] text-zinc-400 uppercase tracking-wider mt-1">
              Open a report to inspect the observations, Runtime decision, action receipts, and provenance that were actually received
            </p>
          </div>

          {/* Controls row */}
          <div className="flex flex-col gap-3 w-full">
            {/* Row 1: Time Horizon & Quick Presets + Custom Date Pickers + Export */}
            <div className="flex flex-wrap items-center justify-between gap-3 p-3 bg-[#0e1015] border border-zinc-800">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[10px] font-black uppercase tracking-widest text-zinc-400 mr-1 flex items-center gap-1.5">
                  <span className="w-1.5 h-1.5 bg-cyan-400 rounded-full"></span>
                  TIME HORIZON:
                </span>

                {/* Preset Pills */}
                <div className="flex flex-wrap items-center gap-1 border border-zinc-800 bg-[#090a0d] p-0.5 rounded">
                  <button
                    type="button"
                    onClick={() => applyDatePreset('all')}
                    className={`px-2.5 py-1 text-[9px] font-bold uppercase tracking-wider transition-colors rounded ${
                      datePreset === 'all'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                        : 'text-zinc-400 hover:text-white border border-transparent'
                    }`}
                  >
                    All Time
                  </button>
                  <button
                    type="button"
                    onClick={() => applyDatePreset('24h')}
                    className={`px-2.5 py-1 text-[9px] font-bold uppercase tracking-wider transition-colors rounded ${
                      datePreset === '24h'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                        : 'text-zinc-400 hover:text-white border border-transparent'
                    }`}
                  >
                    24h
                  </button>
                  <button
                    type="button"
                    onClick={() => applyDatePreset('7d')}
                    className={`px-2.5 py-1 text-[9px] font-bold uppercase tracking-wider transition-colors rounded ${
                      datePreset === '7d'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                        : 'text-zinc-400 hover:text-white border border-transparent'
                    }`}
                  >
                    7 Days
                  </button>
                  <button
                    type="button"
                    onClick={() => applyDatePreset('30d')}
                    className={`px-2.5 py-1 text-[9px] font-bold uppercase tracking-wider transition-colors rounded ${
                      datePreset === '30d'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                        : 'text-zinc-400 hover:text-white border border-transparent'
                    }`}
                  >
                    30 Days
                  </button>
                  <button
                    type="button"
                    onClick={() => applyDatePreset('custom')}
                    className={`px-2.5 py-1 text-[9px] font-bold uppercase tracking-wider transition-colors rounded ${
                      datePreset === 'custom'
                        ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                        : 'text-zinc-400 hover:text-white border border-transparent'
                    }`}
                  >
                    Custom
                  </button>
                </div>

                {/* Custom Date Pickers */}
                <div className="flex items-center gap-2 pl-2">
                  <div className="flex items-center gap-1.5 bg-[#090a0d] border border-zinc-700/80 px-2 py-1 rounded">
                    <span className="text-[9px] text-zinc-500 uppercase font-bold">FROM:</span>
                    <input
                      type="date"
                      value={filterStart}
                      onChange={e => {
                        setFilterStart(e.target.value);
                        setDatePreset('custom');
                      }}
                      className="bg-transparent text-zinc-100 text-[10px] font-mono outline-none cursor-pointer"
                    />
                  </div>
                  <span className="text-zinc-500 font-bold text-[10px]">→</span>
                  <div className="flex items-center gap-1.5 bg-[#090a0d] border border-zinc-700/80 px-2 py-1 rounded">
                    <span className="text-[9px] text-zinc-500 uppercase font-bold">TO:</span>
                    <input
                      type="date"
                      value={filterEnd}
                      onChange={e => {
                        setFilterEnd(e.target.value);
                        setDatePreset('custom');
                      }}
                      className="bg-transparent text-zinc-100 text-[10px] font-mono outline-none cursor-pointer"
                    />
                  </div>

                  {(filterStart || filterEnd) && (
                    <button
                      type="button"
                      onClick={() => applyDatePreset('all')}
                      className="text-zinc-400 hover:text-rose-300 text-[10px] font-bold border border-zinc-700 hover:border-rose-500/40 px-2.5 py-1 rounded bg-[#090a0d] transition-colors"
                      title="Clear date range filters"
                    >
                      ✕ Reset
                    </button>
                  )}
                </div>
              </div>

              {/* Exports */}
              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleExport('json')}
                  disabled={filteredIncidents.length === 0}
                  className="text-[9px] font-black uppercase tracking-wider border border-cyan-500/40 text-cyan-400 hover:bg-cyan-500 hover:text-black px-3 py-1.5 transition-all disabled:opacity-30 disabled:cursor-not-allowed"
                >
                  ↓ JSON ({filteredIncidents.length})
                </button>
                <button
                  onClick={() => handleExport('csv')}
                  disabled={filteredIncidents.length === 0}
                  className="text-[9px] font-black uppercase tracking-wider border border-cyan-500/40 text-cyan-400 hover:bg-cyan-500 hover:text-black px-3 py-1.5 transition-all disabled:opacity-30 disabled:cursor-not-allowed"
                >
                  ↓ CSV ({filteredIncidents.length})
                </button>
              </div>
            </div>

            {/* Row 2: Type filter + selection actions + refresh */}
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex border border-zinc-800 bg-[#0c0d10] p-0.5 text-[9px] font-bold uppercase">
                <button
                  onClick={() => setTableFilter('all')}
                  className={`px-3 py-1 transition-colors ${tableFilter === 'all' ? 'bg-zinc-800 text-white' : 'text-zinc-500 hover:text-zinc-300'}`}
                >
                  All ({loading ? '…' : incidents.length})
                </button>
                <button
                  onClick={() => setTableFilter('production')}
                  className={`px-3 py-1 transition-colors ${tableFilter === 'production' ? 'bg-zinc-800 text-white' : 'text-zinc-500 hover:text-zinc-300'}`}
                >
                  Production ({loading ? '…' : incidents.filter(i => !isSyntheticScenario(i)).length})
                </button>
                <button
                  onClick={() => setTableFilter('synthetic')}
                  className={`px-3 py-1 transition-colors ${tableFilter === 'synthetic' ? 'bg-zinc-800 text-amber-300' : 'text-zinc-500 hover:text-zinc-300'}`}
                >
                  Synthetic Lab ({loading ? '…' : incidents.filter(i => isSyntheticScenario(i)).length})
                </button>
              </div>

              <div className="flex items-center gap-2 ml-auto">
                {selectedIds.size > 0 && (
                  <button
                    onClick={handleDeleteSelected}
                    disabled={deleting}
                    className="inline-flex items-center gap-1.5 text-[9px] font-black uppercase tracking-wider border border-red-500/60 bg-red-950/50 text-red-400 hover:bg-red-500 hover:text-white px-3 py-1.5 transition-all disabled:opacity-50"
                  >
                    🗑 Delete selected ({selectedIds.size})
                  </button>
                )}
                <button
                  onClick={() => setShowDeleteAllConfirm(true)}
                  disabled={deleting || incidents.length === 0}
                  className="text-[9px] font-black uppercase tracking-wider border border-red-500/40 text-red-500 hover:bg-red-500 hover:text-white px-3 py-1.5 transition-all disabled:opacity-30 disabled:cursor-not-allowed"
                >
                  🗑 Delete All
                </button>
                {deletionLog.length > 0 && (
                  <button
                    onClick={() => setShowDeletionLog(v => !v)}
                    className="text-[9px] font-bold uppercase tracking-wider border border-zinc-600 text-zinc-400 hover:text-white px-3 py-1.5 transition-all"
                  >
                    📋 Audit log ({deletionLog.length})
                  </button>
                )}
                <button
                  onClick={() => { void loadData(true); }}
                  disabled={refreshing}
                  aria-busy={refreshing}
                  className="inline-flex items-center gap-2 text-[10px] font-bold uppercase tracking-wider border border-zinc-700 bg-zinc-800/80 hover:bg-zinc-700 text-zinc-200 px-3 py-1.5 transition-colors disabled:cursor-wait disabled:opacity-60"
                >
                  <span className={refreshing ? 'animate-spin' : ''} aria-hidden="true">↻</span>
                  {refreshing ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>
            </div>
            <div className="flex justify-end">
              <span className="text-[9px] text-zinc-500" aria-live="polite">{refreshing ? 'Fetching latest incidents and host status…' : lastUpdated ? `Updated ${new Date(lastUpdated).toLocaleTimeString()}` : 'Waiting for first refresh'}</span>
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1020px] table-fixed text-left text-xs border-collapse">
            <colgroup>
              <col className="w-[3%]" /><col className="w-[11%]" /><col className="w-[33%]" /><col className="w-[11%]" />
              <col className="w-[7%]" /><col className="w-[10%]" /><col className="w-[11%]" /><col className="w-[14%]" />
            </colgroup>
            <thead>
              <tr className="border-b border-zinc-800 bg-[#0c0d10] text-[10px] text-zinc-400 uppercase tracking-widest">
                <th className="p-3 font-bold">
                  <input
                    type="checkbox"
                    checked={filteredIncidents.length > 0 && selectedIds.size === filteredIncidents.length}
                    onChange={toggleSelectAll}
                    className="accent-emerald-400 cursor-pointer w-3.5 h-3.5"
                    title="Select all"
                  />
                </th>
                <th className="p-4 font-bold">Timestamp</th>
                <th className="p-4 font-bold">Investigation Case / Description</th>
                <th className="p-4 font-bold">Asset Affected</th>
                <th className="p-4 font-bold">Runtime severity</th>
                <th className="p-4 font-bold">Evidence / Impact</th>
                <th className="p-4 font-bold">Containment</th>
                <th className="p-4 font-bold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredIncidents.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-12 text-center text-zinc-500 text-xs uppercase tracking-widest">
                    {loading ? 'Scanning forensic envelopes...' : 'Zero threat envelopes matching selected filter.'}
                  </td>
                </tr>
              ) : (
                filteredIncidents.map((inc) => {
                  const isLab = isSyntheticScenario(inc);
                  const classification = getIncidentClassification(inc);
                  const firstObservation = toRecords(inc.sanitized_envelope?.observations)[0];
                  const firstEvent = firstObservation?.event && typeof firstObservation.event === 'object' ? firstObservation.event as Record<string, unknown> : {};
                  const processIdentity = firstEvent.process_identity && typeof firstEvent.process_identity === 'object' ? firstEvent.process_identity as Record<string, unknown> : {};
                  const processLabel = typeof processIdentity.executable_path === 'string' ? processIdentity.executable_path
                    : Number.isSafeInteger(processIdentity.pid) ? `PID ${processIdentity.pid}` : inc.actor_id;
                  const techniqueCandidates = toRecords(inc.analysis_result?.attack_technique_candidates);
                  const cloudIngest = inc.sanitized_envelope?.cloud_ingest && typeof inc.sanitized_envelope.cloud_ingest === 'object'
                    ? inc.sanitized_envelope.cloud_ingest as Record<string, unknown> : {};
                  const cloudAnalysisStatus = inc.analysis_result ? 'COMPLETED'
                    : typeof cloudIngest.analysis_status === 'string' ? cloudIngest.analysis_status : 'NOT_REQUESTED';
                  const techniqueSummary = techniqueCandidates.length
                    ? `ATT&CK candidate: ${techniqueCandidates.map(item => item.technique_id).filter(Boolean).join(', ')} · unverified`
                    : (inc.analysis_result?.analyzer_version === 'runtime-evidence-analysis-v5.1' || inc.analysis_result?.analyzer_version === 'runtime-evidence-analysis-v5')
                      ? 'ATT&CK: no behavior candidate supported'
                      : inc.analysis_result ? 'ATT&CK review update available' : 'ATT&CK: pending Cloud analysis';
                  return (
                    <tr key={inc.id} className={`hover:bg-zinc-800/40 transition-colors ${selectedIds.has(inc.id) ? 'bg-zinc-800/60 ring-1 ring-inset ring-emerald-500/30' : ''}`}>
                      <td className="p-3 text-center">
                        <input
                          type="checkbox"
                          checked={selectedIds.has(inc.id)}
                          onChange={() => toggleSelect(inc.id)}
                          className="accent-emerald-400 cursor-pointer w-3.5 h-3.5"
                        />
                      </td>
                      <td className="p-4 text-[11px] text-zinc-400 font-mono whitespace-nowrap">
                        {new Date(inc.created_at).toLocaleString()}
                      </td>
                      <td className="min-w-0 p-3">
                        <div className="flex items-center gap-2 flex-wrap">
                          {isLab && (
                            <span className="px-1.5 py-0.5 text-[8px] font-black uppercase tracking-wider bg-amber-500/20 text-amber-300 border border-amber-500/40">
                              SYNTHETIC LAB
                            </span>
                          )}
                          <span className="font-bold text-white text-[12px]">{classification.title}</span>
                        </div>
                        <div className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 break-all text-[10px] text-zinc-500 font-mono">
                          <span>Rule: {inc.rule_id}</span>
                          <span>·</span>
                          <span className="break-all">Actor: {processLabel}{Number.isSafeInteger(processIdentity.pid) && typeof processIdentity.executable_path === 'string' ? ` · PID ${processIdentity.pid}` : ''}</span>
                          <span>·</span>
                          <span className="text-zinc-400">{techniqueSummary}</span>
                        </div>
                      </td>
                      <td className="min-w-0 p-3">
                        <span className="break-words font-bold text-zinc-200">{inc.runtime_hosts?.device_name || 'Node'}</span>
                        <span className="block break-words text-[10px] text-zinc-500 uppercase">{inc.runtime_hosts?.environment || 'Staging'}</span>
                      </td>
                      <td className="p-4">
                        <span className={`inline-block px-2 py-0.5 text-[9px] uppercase tracking-wider ${getSeverityBadge(inc.severity)}`}>
                          {inc.severity}
                        </span>
                      </td>
                      <td className="p-4 font-mono text-[11px]">
                        <span className="text-zinc-200 font-bold">{Array.isArray(inc.sanitized_envelope?.observations) ? inc.sanitized_envelope.observations.length : 0} event(s)</span>
                        <span className={`text-[10px] block ${cloudAnalysisStatus === 'COMPLETED' ? 'text-emerald-400' : 'text-amber-300'}`}>Cloud analysis: {cloudAnalysisStatus.replaceAll('_', ' ')}</span>
                      </td>
                      <td className="break-words p-3 text-[10px] font-mono text-amber-400 font-bold">
                        {inc.containment_level} · {inc.containment_status}
                      </td>
                      <td className="p-3 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            onClick={() => { setSelectedIncident(inc); setActiveDossierTab('assessment'); }}
                            className="bg-emerald-500/10 hover:bg-emerald-400 hover:text-black text-emerald-400 border border-emerald-500/40 px-3 py-1.5 text-[10px] font-black uppercase tracking-wider transition-all shadow-[2px_2px_0px_0px_rgba(16,185,129,0.2)]"
                          >
                            Review →
                          </button>
                          <button
                            onClick={async () => {
                              if (!confirm('¿Eliminar este incidente permanentemente?')) return;
                              setDeleting(true);
                              try {
                                const r = await fetch('/api/admin/runtime/incidents', {
                                  method: 'DELETE',
                                  headers: { 'Content-Type': 'application/json' },
                                  body: JSON.stringify({ ids: [inc.id] }),
                                });
                                const d = await r.json();
                                if (r.ok) {
                                  const entry: DeletionLogEntry = { timestamp: new Date().toISOString(), action: 'DELETE_SINGLE', deleted_count: 1, deleted_ids: [inc.id], message: `Incident ${inc.id.slice(0,8)}… deleted.` };
                                  setDeletionLog(prev => [entry, ...prev]);
                                  setShowDeletionLog(true);
                                  setMsg({ type: 'success', text: entry.message });
                                  await loadData(false);
                                } else {
                                  setMsg({ type: 'error', text: `Delete failed: ${d.error}` });
                                }
                              } catch { setMsg({ type: 'error', text: 'Network error.' }); }
                              finally { setDeleting(false); }
                            }}
                            disabled={deleting}
                            className="border border-red-500/40 text-red-500 hover:bg-red-500 hover:text-white px-2 py-1.5 text-[9px] font-black uppercase tracking-wider transition-all disabled:opacity-30"
                            title="Delete incident"
                          >
                            🗑
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ── Deletion Audit Log ───────────────────────────────────────────── */}
      {showDeletionLog && deletionLog.length > 0 && (
        <div className="bg-[#0c0d10] border border-red-500/30 shadow-[4px_4px_0px_0px_rgba(239,68,68,0.15)]">
          <div className="p-4 border-b border-red-500/20 flex items-center justify-between bg-red-950/20">
            <div>
              <h2 className="text-[10px] font-black uppercase tracking-widest text-red-400 flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-red-500"></span>
                Deletion Audit Log
              </h2>
              <p className="text-[9px] text-zinc-500 mt-0.5 uppercase tracking-wider">
                Permanent record of incidents removed from this session · Supabase hard-delete confirmed
              </p>
            </div>
            <button
              onClick={() => setShowDeletionLog(false)}
              className="text-zinc-500 hover:text-white text-[10px] border border-zinc-700 px-2 py-1 font-bold uppercase"
            >
              ✕ Hide
            </button>
          </div>
          <div className="divide-y divide-zinc-800">
            {deletionLog.map((entry, i) => (
              <div key={i} className="p-4 flex items-start gap-4">
                <span className="text-[9px] text-zinc-500 font-mono whitespace-nowrap pt-0.5">
                  {new Date(entry.timestamp).toLocaleTimeString()}
                </span>
                <span className={`text-[9px] font-black uppercase px-2 py-0.5 border ${
                  entry.action === 'PURGE_ALL'
                    ? 'bg-red-950/50 text-red-400 border-red-500/50'
                    : 'bg-zinc-900 text-zinc-300 border-zinc-700'
                }`}>
                  {entry.action}
                </span>
                <span className="text-[10px] text-zinc-200 flex-1">{entry.message}</span>
                <span className="text-[9px] text-zinc-500 font-mono whitespace-nowrap">
                  {entry.deleted_count} row(s) removed
                </span>
                <button
                  onClick={() => { navigator.clipboard.writeText(JSON.stringify(entry, null, 2)); }}
                  className="text-[9px] text-zinc-500 hover:text-white border border-zinc-700 px-2 py-0.5 font-bold"
                  title="Copy log entry as JSON"
                >
                  Copy
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Host Fleet & Sensor Coverage Matrix ──────────────────────────────── */}
      <div className="bg-[#12141a] border border-zinc-800 shadow-[6px_6px_0px_0px_rgba(0,0,0,0.5)]">
        <div className="p-5 border-b border-zinc-800 flex flex-wrap justify-between items-center gap-4 bg-[#161821]">
          <div>
            <h2 className="text-xs font-black uppercase tracking-widest text-white flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400"></span>
              Enrolled Host Fleet &amp; Sensor Health
            </h2>
            <p className="text-[10px] text-zinc-400 uppercase tracking-wider mt-1">
              Linux kernel compatibility, Tetragon eBPF sensor integrity, and daemon telemetry coverage
            </p>
          </div>

          <button
            onClick={() => { setShowEnrollModal(true); setGeneratedKey(null); }}
            className="bg-emerald-400 hover:bg-emerald-300 text-black px-4 py-2 text-[10px] font-black uppercase tracking-widest transition-all shadow-[2px_2px_0px_0px_rgba(16,185,129,0.3)] active:translate-x-0.5 active:translate-y-0.5"
          >
            + Enroll New Host
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-zinc-800 bg-[#0c0d10] text-[10px] text-zinc-400 uppercase tracking-widest">
                <th className="p-4 font-bold">Device Name</th>
                <th className="p-4 font-bold">Host ID</th>
                <th className="p-4 font-bold">Environment</th>
                <th className="p-4 font-bold">Sensor Kernel OS</th>
                <th className="p-4 font-bold">Agent Daemon OS</th>
                <th className="p-4 font-bold">Tetragon Sensor</th>
                <th className="p-4 font-bold">Status</th>
                <th className="p-4 font-bold">Last Heartbeat</th>
                <th className="p-4 font-bold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {hosts.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-12 text-center text-zinc-500 text-xs uppercase tracking-widest">
                    {loading ? 'Synchronizing host mesh...' : 'No runtime hosts enrolled yet. Click "+ Enroll New Host" to generate a token.'}
                  </td>
                </tr>
              ) : (
                hosts.map((h) => (
                  <tr key={h.id} className="hover:bg-zinc-800/40 transition-colors">
                    <td className="p-4 font-black text-white text-[12px]">{h.device_name}</td>
                    <td className="p-4 text-zinc-400 text-[11px] font-mono">{h.host_id}</td>
                    <td className="p-4">
                      <span className={`inline-block px-2 py-0.5 text-[9px] font-black uppercase tracking-wider ${getEnvBadge(h.environment)}`}>
                        {h.environment}
                      </span>
                    </td>
                    <td className="p-4 text-[11px] text-emerald-400 font-mono">
                      {h.kernel_version || 'Linux 6.6.36-wsl2'}
                    </td>
                    <td className="p-4 text-[11px] text-zinc-400">
                      {h.platform_os || 'Node.js Daemon'}
                    </td>
                    <td className="p-4 text-[11px] text-zinc-300 font-mono">
                      {h.tetragon_version || 'v1.8.0'}
                    </td>
                    <td className="p-4">
                      {getStatusBadge(h.status, Boolean(h.revoked_at), h.last_heartbeat_at)}
                    </td>
                    <td className="p-4 text-[11px] text-zinc-400 font-mono">
                      {h.last_heartbeat_at ? new Date(h.last_heartbeat_at).toLocaleTimeString() : 'Never'}
                    </td>
                    <td className="p-4 text-right">
                      {!h.revoked_at && (
                        <button
                          onClick={() => handleRevoke(h.id, h.device_name)}
                          className="border border-red-500/50 text-red-400 hover:bg-red-500 hover:text-white px-2.5 py-1 text-[9px] font-black uppercase tracking-wider transition-all"
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ── MODAL 0: Delete All Confirmation ─────────────────────────────────── */}
      {showDeleteAllConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#12141a] border border-red-500/60 w-full max-w-md p-8 space-y-6 shadow-2xl">
            <div className="flex items-start gap-4">
              <span className="text-3xl">⚠️</span>
              <div>
                <h3 className="text-lg font-black uppercase tracking-tight text-red-400">Purge All Incidents</h3>
                <p className="text-xs text-zinc-400 mt-2 leading-relaxed">
                  This will permanently delete <strong className="text-white">{incidents.length} incident(s)</strong> from the Supabase database.
                  This action <strong className="text-red-400">cannot be undone</strong>. A deletion audit entry will be recorded in this session.
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-3 pt-4 border-t border-zinc-800">
              <button
                onClick={() => setShowDeleteAllConfirm(false)}
                className="px-5 py-2.5 text-[10px] font-bold uppercase tracking-widest text-zinc-400 hover:text-white border border-zinc-700"
              >
                Cancel
              </button>
              <button
                onClick={handlePurgeAll}
                disabled={deleting}
                className="bg-red-600 hover:bg-red-500 text-white px-6 py-2.5 text-[10px] font-black uppercase tracking-widest transition-all disabled:opacity-50"
              >
                {deleting ? 'Purging…' : '🗑 Purge All Permanently'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── MODAL 1: Host Enrollment Modal ─────────────────────────────────────── */}
      {showEnrollModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#12141a] border border-zinc-700 w-full max-w-xl p-8 space-y-6 shadow-2xl relative">
            <div className="flex justify-between items-start border-b border-zinc-800 pb-4">
              <div>
                <div className="text-[10px] font-bold text-emerald-400 uppercase tracking-[0.3em] font-mono">
                  NEW_HOST_CREDENTIAL
                </div>
                <h3 className="text-xl font-black uppercase tracking-tight text-white mt-1">
                  Enroll Runtime Host
                </h3>
              </div>
              <button
                onClick={() => { setShowEnrollModal(false); setGeneratedKey(null); }}
                className="text-zinc-400 hover:text-white text-lg font-bold p-1"
                aria-label="Close"
              >
                ✕
              </button>
            </div>

            {!generatedKey ? (
              <form onSubmit={handleEnroll} className="space-y-5">
                <div>
                  <label className="block text-[10px] font-bold uppercase tracking-wider text-zinc-300 mb-2">
                    Device Name <span className="text-red-400">*</span>
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. prod-k8s-node-01"
                    value={deviceName}
                    onChange={(e) => setDeviceName(e.target.value)}
                    required
                    className="w-full bg-[#181a22] border border-zinc-700 px-4 py-3 text-xs font-mono text-white placeholder-zinc-500 outline-none focus:border-emerald-400"
                  />
                  <p className="text-[10px] text-zinc-500 mt-1 uppercase">Human-readable label for your server or VM</p>
                </div>

                <div>
                  <label className="block text-[10px] font-bold uppercase tracking-wider text-zinc-300 mb-2">
                    Host Identifier (Optional)
                  </label>
                  <input
                    type="text"
                    placeholder="Auto-generated if empty"
                    value={hostId}
                    onChange={(e) => setHostId(e.target.value)}
                    className="w-full bg-[#181a22] border border-zinc-700 px-4 py-3 text-xs font-mono text-white placeholder-zinc-500 outline-none focus:border-emerald-400"
                  />
                  <p className="text-[10px] text-zinc-500 mt-1 uppercase">Hardware UUID or cloud instance ID</p>
                </div>

                <div>
                  <label className="block text-[10px] font-bold uppercase tracking-wider text-zinc-300 mb-2">
                    Environment Target
                  </label>
                  <div className="grid grid-cols-3 gap-3">
                    {(['production', 'staging', 'ai_runner'] as const).map((env) => (
                      <button
                        type="button"
                        key={env}
                        onClick={() => setEnvironment(env)}
                        className={`p-3 text-[10px] font-bold uppercase tracking-wider border transition-all ${
                          environment === env
                            ? 'bg-emerald-400 text-black border-emerald-400'
                            : 'bg-[#181a22] text-zinc-300 border-zinc-700 hover:border-zinc-500'
                        }`}
                      >
                        {env === 'ai_runner' ? 'AI Runner' : env}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="pt-4 flex justify-end gap-3 border-t border-zinc-800">
                  <button
                    type="button"
                    onClick={() => setShowEnrollModal(false)}
                    className="px-5 py-2.5 text-[10px] font-bold uppercase tracking-widest text-zinc-400 hover:text-white border border-zinc-700"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={enrolling}
                    className="bg-emerald-400 hover:bg-emerald-300 text-black px-6 py-2.5 text-[10px] font-black uppercase tracking-widest transition-all disabled:opacity-50"
                  >
                    {enrolling ? 'Issuing...' : 'Generate Host Key →'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="space-y-5">
                <div className="p-4 bg-emerald-950/40 border border-emerald-500/50 text-emerald-300 text-xs font-bold uppercase tracking-wider">
                  ✓ Runtime Host Token Generated Successfully
                </div>

                <div className="space-y-2">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-300">
                    Host Token (Displayed Once Only):
                  </div>
                  <div className="bg-[#090a0d] border border-zinc-700 p-4 font-mono text-xs text-emerald-400 break-all select-all flex items-center justify-between gap-4">
                    <span>{generatedKey}</span>
                    <button
                      onClick={() => copyToClipboard(generatedKey, 'key')}
                      className="bg-zinc-800 hover:bg-zinc-700 text-white text-[10px] font-bold px-3 py-1.5 border border-zinc-600 flex-shrink-0"
                    >
                      {copiedKey ? '✓ Copied' : 'Copy'}
                    </button>
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-zinc-300">
                    Quick Setup on Linux Server:
                  </div>
                  <div className="bg-[#090a0d] border border-zinc-700 p-4 font-mono text-[11px] text-zinc-300 select-all space-y-1">
                    <p className="text-zinc-500"># Export environment variable on monitored host:</p>
                    <p className="text-emerald-300">export SENTINEL_RUNTIME_API_KEY=&quot;{generatedKey}&quot;</p>
                  </div>
                </div>

                <div className="pt-4 flex justify-end border-t border-zinc-800">
                  <button
                    onClick={() => { setShowEnrollModal(false); setGeneratedKey(null); }}
                    className="bg-emerald-400 text-black px-6 py-2.5 text-[10px] font-black uppercase tracking-widest hover:bg-emerald-300"
                  >
                    Done / Close
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {selectedIncident && (
        <RuntimeIncidentDossier
          incident={selectedIncident}
          initialTab={activeDossierTab}
          analysisAvailable={analysisAvailable}
          onClose={() => setSelectedIncident(null)}
          onCopy={(text) => copyToClipboard(text, 'raw')}
          onAnalyzed={(analysis) => {
            setSelectedIncident(current => current ? { ...current, analysis_result: analysis } : current);
            void loadData();
          }}
          copied={copiedRaw}
        />
      )}
    </div>
  );
}
