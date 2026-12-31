'use client';

import { useState, useEffect, useCallback } from 'react';

export interface EventHistoryRow {
  id: string;
  user_id: string;
  machine_name: string;
  client_ip: string | null;
  module: 'cli' | 'oracle' | 'audit' | 'runtime' | 'cloud';
  event_type?: string;
  resource?: string | null;
  api_calls: number | null;
  created_at: string;
}

const MODULES = ['', 'cli', 'oracle', 'audit', 'runtime', 'cloud'] as const;

export default function EventHistoryPanel() {
  const [events, setEvents] = useState<EventHistoryRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [machine, setMachine] = useState('');
  const [ip, setIp] = useState('');
  const [mod, setMod] = useState('');
  const [search, setSearch] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [groupId, setGroupId] = useState('');
  const [limit, setLimit] = useState(50);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (machine.trim()) qs.set('machine', machine.trim());
      if (ip.trim()) qs.set('ip', ip.trim());
      if (mod) qs.set('module', mod);
      if (search.trim()) qs.set('q', search.trim());
      if (from) qs.set('from', new Date(from).toISOString());
      if (to) qs.set('to', new Date(to).toISOString());
      if (groupId.trim()) qs.set('group_id', groupId.trim());
      qs.set('limit', String(limit));

      const res = await fetch(`/api/events/history?${qs.toString()}`, {
        cache: 'no-store',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data?.error || `HTTP ${res.status}`);
      }
      setEvents(Array.isArray(data?.events) ? data.events : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load events');
      setEvents([]);
    } finally {
      setLoading(false);
    }
  }, [machine, ip, mod, search, from, to, groupId, limit]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadEvents();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [loadEvents]);

  return (
    <section className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 text-zinc-100">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">Event &amp; Machine History</h2>
          <p className="text-xs text-zinc-400">
            Live query against <code>GET /api/events/history</code> (<code>machine_activity_events</code>, fallback <code>usage_logs</code>).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadEvents()}
          className="rounded-md bg-zinc-800 px-3 py-1.5 text-xs font-medium hover:bg-zinc-700"
        >
          Refresh
        </button>
      </div>

      <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-6">
        <input
          type="text"
          placeholder="Machine name"
          value={machine}
          onChange={(e) => setMachine(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        />
        <input
          type="text"
          placeholder="Client IP"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        />
        <select
          value={mod}
          onChange={(e) => setMod(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        >
          {MODULES.map((m) => (
            <option key={m || 'all'} value={m}>
              {m ? m.toUpperCase() : 'All modules'}
            </option>
          ))}
        </select>
        <input
          type="text"
          placeholder="Search..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        />
        <input
          type="date"
          value={from}
          onChange={(e) => setFrom(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        />
        <input
          type="date"
          value={to}
          onChange={(e) => setTo(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs"
        />
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-zinc-400">
        <span>Group ID (optional):</span>
        <input
          type="text"
          placeholder="Group UUID (VIEW_ACTIVITY)"
          value={groupId}
          onChange={(e) => setGroupId(e.target.value)}
          className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-xs text-zinc-100"
        />
        <span className="ml-2">Limit:</span>
        <select
          value={limit}
          onChange={(e) => setLimit(Number(e.target.value))}
          className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-100"
        >
          {[25, 50, 100, 200].map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </select>
        <span className="ml-auto">
          {loading ? 'Loading...' : `${events.length} event(s)`}
        </span>
      </div>

      {error && (
        <div className="mb-3 rounded-md border border-red-900/60 bg-red-950/40 px-3 py-2 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-zinc-800 text-zinc-400">
            <tr>
              <th className="py-2 pr-3">Timestamp</th>
              <th className="py-2 pr-3">Machine</th>
              <th className="py-2 pr-3">IP</th>
              <th className="py-2 pr-3">Module</th>
              <th className="py-2 pr-3">Event</th>
              <th className="py-2 pr-3">Pulses</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-900">
            {events.map((ev) => (
              <tr key={ev.id} className="hover:bg-zinc-900/40">
                <td className="py-2 pr-3 font-mono text-zinc-400">
                  {new Date(ev.created_at).toLocaleString()}
                </td>
                <td className="py-2 pr-3 font-mono">{ev.machine_name}</td>
                <td className="py-2 pr-3 font-mono text-zinc-400">{ev.client_ip || 'unknown'}</td>
                <td className="py-2 pr-3 uppercase">{ev.module}</td>
                <td className="py-2 pr-3 font-mono text-zinc-400">
                  {ev.event_type ? `${ev.event_type}${ev.resource ? ` · ${ev.resource}` : ''}` : '-'}
                </td>
                <td className="py-2 pr-3">{ev.api_calls ?? 0}</td>
              </tr>
            ))}
            {!loading && events.length === 0 && (
              <tr>
                <td colSpan={6} className="py-6 text-center text-zinc-500">
                  No events match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
