'use client';

import React, { useEffect, useState, useCallback } from 'react';

interface CollaboratorsPanelProps {
  accessToken: string;
  onClose: () => void;
}

interface Collaborator {
  id: string;
  guest_user_id: string;
  guest_name: string;
  guest_avatar: string;
  isOnline: boolean;
  lastActiveAt: string;
  lastLoginAt: string;
  lockedUntil: string;
  createdAt: string;
}

interface ActivityEntry {
  guestUserId: string;
  guestName: string;
  lastAction: string | null;
  lastActionAt: string | null;
  totalViews: number;
  lastLoginAt: string;
  isOnline: boolean;
  ipAddress: string | null;
  failedAttempts: number;
  lockedUntil: string | null;
}

function relativeTime(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'ahora';
  if (mins < 60) return `hace ${mins} min`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `hace ${hrs} h`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `hace ${days} d`;
  const months = Math.floor(days / 30);
  if (months < 12) return `hace ${months} mes`;
  const years = Math.floor(months / 12);
  return `hace ${years} año`;
}

function formatDateTime(dateStr: string | null): string {
  if (!dateStr) return '—';
  return new Date(dateStr).toLocaleString('es-ES', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function actionLabel(action: string | null): string {
  const map: Record<string, string> = {
    view_repo: 'Vio el repositorio',
    view_jobs: 'Vio los escaneos',
    view_job_detail: 'Vio detalle de escaneo',
  };
  return action ? map[action] || action : '—';
}

export default function CollaboratorsPanel({ accessToken, onClose }: CollaboratorsPanelProps) {
  const [collaborators, setCollaborators] = useState<Collaborator[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activityData, setActivityData] = useState<ActivityEntry[] | null>(null);
  const [activityLoading, setActivityLoading] = useState(false);

  const fetchCollaborators = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    else setRefreshing(true);
    setError(null);
    try {
      const res = await fetch(`/api/access/${accessToken}/collaborators`);
      const data = await res.json();
      if (!res.ok) throw new Error('Error al obtener colaboradores');
      setCollaborators(Array.isArray(data) ? data : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error de red');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [accessToken]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchCollaborators();
    const interval = setInterval(() => fetchCollaborators(true), 10000);
    return () => clearInterval(interval);
  }, [fetchCollaborators]);

  const handleRevoke = async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/access/${accessToken}`, {
        method: 'DELETE',
        headers: { 'X-Sentinel-CSRF': '1' },
      });
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || 'Error al revocar');
      setCollaborators([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error al revocar');
    } finally {
      setLoading(false);
    }
  };

  const handleShowActivity = async () => {
    setActivityLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/access/${accessToken}/activity`);
      const data = await res.json();
      if (!res.ok) throw new Error('Error al obtener actividad');
      setActivityData(Array.isArray(data) ? data : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error de red');
    } finally {
      setActivityLoading(false);
    }
  };

  return (
    <div className="border-2 border-black font-mono">
      <div className="bg-black text-white px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <span className="text-[10px] font-bold uppercase tracking-widest">👥 Colaboradores</span>
          {refreshing && (
            <span className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
          )}
        </div>
        <button onClick={onClose} className="text-xl font-light hover:rotate-90 transition-transform">×</button>
      </div>

      {error && (
        <div className="m-6 border border-red-500 bg-red-50 p-4 text-[9px] font-bold uppercase tracking-widest text-red-600">
          {error}
        </div>
      )}

      {loading && !refreshing ? (
        <div className="flex items-center justify-center py-20 text-[10px] uppercase font-bold tracking-[0.5em] animate-pulse">
          Cargando Colaboradores…
        </div>
      ) : collaborators.length === 0 ? (
        <div className="border border-dashed border-gray-200 py-16 text-center text-gray-300 text-[10px] font-bold uppercase tracking-[0.3em] m-6">
          Aún no hay colaboradores
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-gray-100 text-gray-600 text-[9px] uppercase font-bold tracking-[0.2em]">
              <tr>
                <th className="px-6 py-4">Avatar</th>
                <th className="px-6 py-4">Nombre</th>
                <th className="px-6 py-4">Estado</th>
                <th className="px-6 py-4">Última Actividad</th>
                <th className="px-6 py-4">Acción</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {collaborators.map(c => (
                <tr key={c.id} className="hover:bg-gray-50 transition-colors">
                  <td className="px-6 py-4">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={c.guest_avatar}
                      alt={c.guest_name}
                      className="w-8 h-8 rounded-full border border-gray-200"
                    />
                  </td>
                  <td className="px-6 py-4 font-bold text-[11px] uppercase">{c.guest_name}</td>
                  <td className="px-6 py-4">
                    <span className={`text-[9px] font-bold uppercase tracking-widest ${c.isOnline ? 'text-green-600' : 'text-red-500'}`}>
                      {c.isOnline ? '🟢 En línea' : '🔴 Desconectado'}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-[10px] text-gray-500 uppercase tracking-wider">
                    {c.lastActiveAt ? relativeTime(c.lastActiveAt) : '—'}
                  </td>
                  <td className="px-6 py-4 flex gap-2">
                    <button
                      onClick={handleShowActivity}
                      disabled={loading}
                      className="text-[9px] font-bold uppercase tracking-widest text-blue-500 hover:text-blue-700 border border-blue-200 px-3 py-1 hover:bg-blue-50 transition-all disabled:opacity-50"
                    >
                      Actividad
                    </button>
                    <button
                      onClick={handleRevoke}
                      disabled={loading}
                      className="text-[9px] font-bold uppercase tracking-widest text-red-500 hover:text-red-700 border border-red-200 px-3 py-1 hover:bg-red-50 transition-all disabled:opacity-50"
                    >
                      Revocar
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Info: what the owner can see */}
      {collaborators.length > 0 && (
        <div className="border-t border-gray-200 bg-gray-50 px-6 py-3 text-[8px] text-gray-400 uppercase tracking-widest leading-relaxed">
          🔍 You can monitor each collaborator&apos;s activity &mdash; last login, actions performed, total views, IP address, failed login attempts, and lock status. Click &quot;Actividad&quot; next to each collaborator.
        </div>
      )}

      {/* Activity Modal */}
      {activityData !== null && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm z-[200] flex items-center justify-center p-8">
          <div className="bg-white border-2 border-black max-w-2xl w-full max-h-[80vh] flex flex-col">
            <div className="bg-black text-white px-6 py-4 flex items-center justify-between flex-shrink-0">
              <span className="text-[10px] font-bold uppercase tracking-widest">📊 Registro de Actividad</span>
              <button
                onClick={() => setActivityData(null)}
                className="text-xl font-light hover:rotate-90 transition-transform"
              >
                ×
              </button>
            </div>
            <div className="overflow-y-auto p-6">
              {activityLoading ? (
                <div className="flex items-center justify-center py-20 text-[10px] uppercase font-bold tracking-[0.5em] animate-pulse">
                  Cargando Actividad…
                </div>
              ) : activityData.length === 0 ? (
                <div className="border border-dashed border-gray-200 py-16 text-center text-gray-300 text-[10px] font-bold uppercase tracking-[0.3em]">
                  Sin actividad registrada
                </div>
              ) : (
                <div className="space-y-4">
                  {activityData.map((entry) => (
                    <div key={entry.guestUserId} className="border border-gray-200 p-4 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-[11px] uppercase">{entry.guestName || 'Anónimo'}</span>
                        <span className={`text-[9px] font-bold uppercase tracking-widest ${entry.isOnline ? 'text-green-600' : 'text-red-500'}`}>
                          {entry.isOnline ? '🟢 En línea' : '🔴 Desconectado'}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-[9px] text-gray-500 uppercase tracking-wider">
                        <div>Último login: <span className="text-black font-bold">{formatDateTime(entry.lastLoginAt)}</span></div>
                        <div>Última acción: <span className="text-black font-bold">{actionLabel(entry.lastAction)}</span></div>
                        <div>Total vistas: <span className="text-black font-bold">{entry.totalViews}</span></div>
                        <div>IP: <span className="text-black font-bold">{entry.ipAddress || '—'}</span></div>
                        <div>Intentos fallidos: <span className="text-black font-bold">{entry.failedAttempts}</span></div>
                        <div>Bloqueado: <span className={`font-bold ${entry.lockedUntil ? 'text-red-600' : 'text-green-600'}`}>{entry.lockedUntil ? `Hasta ${formatDateTime(entry.lockedUntil)}` : 'No'}</span></div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
