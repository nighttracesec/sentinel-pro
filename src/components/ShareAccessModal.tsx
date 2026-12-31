'use client';

import React, { useEffect, useState, useCallback } from 'react';

interface ShareAccessModalProps {
  repoId: string;
  repoName: string;
  onClose: () => void;
  onCountUpdate?: (count: number) => void;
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

type Group = { id: string; name: string; owner_id?: string; role: string; permissions?: string[] };
type Repo = { id: string; github_full_name: string; visibility?: string };
type Member = { user_id: string; role: string; permissions: string[]; profile?: { github_login?: string; github_avatar_url?: string } | null };
type RequestRow = { id: string; user_id: string; status: string; created_at: string; requested_permissions: string[]; github?: { github_login?: string; github_avatar_url?: string } | null };
type Activity = { id: string; event_type: string; platform: string; status: string; provenance: string; created_at: string; scan_id?: string | null; metadata?: Record<string, unknown>; actor?: { github_login?: string; github_avatar_url?: string } | null; reactions: { actor_user_id: string; reaction: string }[] };
type GroupCredential = { id: string; key_prefix: string; label: string; created_at: string; revoked_at: string | null };

const DURATIONS = [
  { value: '1d', label: '1 D+¡a' },
  { value: '1w', label: '1 Semana' },
  { value: '1m', label: '1 Mes' },
  { value: '6m', label: '6 Meses' },
  { value: '1y', label: '1 A+¦o' },
  { value: 'unlimited', label: 'Sin Expiraci+¦n' },
] as const;

const ALL_PERMISSIONS = [
  'VIEW_GROUP',
  'VIEW_REPOSITORIES',
  'VIEW_RESULTS',
  'START_SCANS',
  'USE_INTEGRATIONS',
  'VIEW_ACTIVITY',
  'VIEW_SCAN_DETAILS',
  'MANAGE_MEMBERS',
];

function generateSecurePassword(): string {
  const chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*';
  const array = new Uint8Array(12);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(array);
  } else {
    for (let i = 0; i < 12; i++) array[i] = Math.floor(Math.random() * 256);
  }
  let res = 'snt_';
  for (let i = 0; i < 12; i++) {
    res += chars[array[i] % chars.length];
  }
  return res;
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
  return `hace ${years} a+¦o`;
}

async function jsonRequest(url: string, method = 'GET', body?: unknown) {
  const headers: Record<string, string> = { 'X-Sentinel-CSRF': '1' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? 'La operaci+¦n no se pudo completar.');
  return result;
}

export default function ShareAccessModal({ repoId, repoName, onClose, onCountUpdate }: ShareAccessModalProps) {
  const [activeTab, setActiveTab] = useState<'individual' | 'groups'>('individual');

  // Individual Guest Access State
  const [step, setStep] = useState<'config' | 'created' | 'collaborators' | 'activity'>('config');
  const [duration, setDuration] = useState<string>('1d');
  const [password, setPassword] = useState<string>(() => generateSecurePassword());
  const [showPassword, setShowPassword] = useState(false);
  const [shareUrl, setShareUrl] = useState('');
  const [currentToken, setCurrentToken] = useState('');
  const [collaborators, setCollaborators] = useState<Collaborator[]>([]);
  const [activityData, setActivityData] = useState<ActivityEntry[]>([]);
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedPass, setCopiedPass] = useState(false);
  const [individualLoading, setIndividualLoading] = useState(false);

  // Groups Embedded State
  const [groups, setGroups] = useState<Group[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState('');
  const [groupDetail, setGroupDetail] = useState<Record<string, unknown> | null>(null);
  const [groupNameInput, setGroupNameInput] = useState('');
  const [newGroupName, setNewGroupName] = useState('');
  const [groupTab, setGroupTab] = useState<'repositories' | 'invitations' | 'members' | 'credentials' | 'activity'>('repositories');
  const [groupRepos, setGroupRepos] = useState<Repo[]>([]);
  const [ownedRepos, setOwnedRepos] = useState<Repo[]>([]);
  const [groupRequests, setGroupRequests] = useState<RequestRow[]>([]);
  const [groupInviteUrl, setGroupInviteUrl] = useState('');
  const [groupCredentials, setGroupCredentials] = useState<GroupCredential[]>([]);
  const [newGroupCredToken, setNewGroupCredToken] = useState('');
  const [newMemberCredToken, setNewMemberCredToken] = useState('');
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [copiedGroupToken, setCopiedGroupToken] = useState(false);
  const [copiedMemberToken, setCopiedMemberToken] = useState(false);
  const [permissionMember, setPermissionMember] = useState('');
  const [permissionRepository, setPermissionRepository] = useState('');
  const [repoSpecificPermissions, setRepoSpecificPermissions] = useState<string[]>([]);
  const [inheritedRepoPermissions, setInheritedRepoPermissions] = useState<string[]>([]);
  const [groupActivity, setGroupActivity] = useState<Activity[]>([]);
  const [activityCursor, setActivityCursor] = useState<string | null>(null);
  const [activityFilters, setActivityFilters] = useState({ member: '', platform: '', repository: '', status: '', q: '' });
  const [scanDetails, setScanDetails] = useState<Record<string, { status: string; signals: { ruleId?: string; severity?: string; detector?: string }[] }>>({});
  const [pendingRequestsMap, setPendingRequestsMap] = useState<Record<string, number>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Load Groups List and Pending Counts
  const loadGroupsList = useCallback(async () => {
    try {
      const res = await jsonRequest('/api/groups');
      const list: Group[] = res.groups || [];
      setGroups(list);

      // Check pending requests for owned groups
      let totalPending = 0;
      const countMap: Record<string, number> = {};
      for (const g of list) {
        if (g.role === 'OWNER') {
          try {
            const reqRes = await jsonRequest(`/api/groups/${g.id}/requests`);
            const count = (reqRes.requests || []).length;
            countMap[g.id] = count;
            totalPending += count;
          } catch {
            // best-effort
          }
        }
      }
      setPendingRequestsMap(countMap);
      if (onCountUpdate) onCountUpdate(totalPending);

      if (!selectedGroupId && list.length > 0) {
        setSelectedGroupId(list[0].id);
      }
    } catch (e) {
      console.error('Error fetching groups:', e);
    }
  }, [selectedGroupId, onCountUpdate]);

  useEffect(() => { const t = window.setTimeout(() => { void loadGroupsList(); }, 0); return () => window.clearTimeout(t); }, [loadGroupsList]);

  // Load Selected Group Details
  const loadSelectedGroup = useCallback(async () => {
    if (!selectedGroupId) {
      setGroupDetail(null);
      return;
    }
    setBusy(true);
    try {
      const [detail, shared, events] = await Promise.all([
        jsonRequest(`/api/groups/${selectedGroupId}`),
        jsonRequest(`/api/groups/${selectedGroupId}/repositories`),
        jsonRequest(`/api/groups/${selectedGroupId}/activity?limit=30`),
      ]);
      setGroupDetail(detail);
      setGroupNameInput((detail.group as { name: string }).name || '');
      setGroupRepos((shared.repositories ?? []).map((row: { repositories: Repo }) => row.repositories).filter(Boolean));
      setGroupActivity(events.events ?? []);
      setActivityCursor(events.nextCursor ?? null);

      if (detail.role === 'OWNER') {
        const [owned, pending, invitation, keys] = await Promise.all([
          jsonRequest(`/api/groups/${selectedGroupId}/repositories?owned=true`),
          jsonRequest(`/api/groups/${selectedGroupId}/requests`),
          jsonRequest(`/api/groups/${selectedGroupId}/invitation`).catch(() => null),
          jsonRequest(`/api/groups/${selectedGroupId}/credentials`),
        ]);
        setOwnedRepos(owned.repositories ?? []);
        setGroupRequests(pending.requests ?? []);
        setGroupInviteUrl(invitation?.invitation?.url ?? '');
        setGroupCredentials(keys.credentials ?? []);
      } else {
        setOwnedRepos([]);
        setGroupRequests([]);
        setGroupInviteUrl('');
        setGroupCredentials([]);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Error al cargar detalles del grupo');
    } finally {
      setBusy(false);
    }
  }, [selectedGroupId]);

  useEffect(() => { if (activeTab === 'groups' && selectedGroupId) { const t = window.setTimeout(() => { void loadSelectedGroup(); }, 0); return () => window.clearTimeout(t); } }, [activeTab, selectedGroupId, loadSelectedGroup]);

  // Load Per-Repo Permissions
  useEffect(() => {
    if (groupDetail?.role !== 'OWNER' || !selectedGroupId || !permissionMember || !permissionRepository) return;
    let current = true;
    jsonRequest(`/api/groups/${selectedGroupId}/members/${permissionMember}/repositories/${permissionRepository}/permissions`)
      .then((result) => {
        if (current) {
          setRepoSpecificPermissions(result.permissions ?? []);
          setInheritedRepoPermissions(result.inherited ?? []);
        }
      })
      .catch((cause) => {
        if (current) setError(cause.message);
      });
    return () => { current = false; };
  }, [groupDetail?.role, selectedGroupId, permissionMember, permissionRepository]);

  // Helper wrapper for async operations with error handling
  async function performAction(actionFn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await actionFn();
      await loadGroupsList();
      await loadSelectedGroup();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Operaci+¦n fallida');
    } finally {
      setBusy(false);
    }
  }

  // Individual Guest Access Handlers
  const handleGenerateShareLink = async () => {
    setIndividualLoading(true);
    setError(null);
    try {
      const res = await jsonRequest('/api/access/share', 'POST', {
        repoId,
        duration,
        password: password.trim() || undefined,
      });
      if (!res.success) throw new Error(res.error || 'Error al generar enlace');
      setCurrentToken(res.token);
      setShareUrl(`${window.location.origin}/guest/${res.token}`);
      setStep('created');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error al generar enlace');
    } finally {
      setIndividualLoading(false);
    }
  };

  const handleFetchCollaborators = async () => {
    setIndividualLoading(true);
    setError(null);
    try {
      const res = await jsonRequest(`/api/access/${currentToken}/collaborators`);
      setCollaborators(Array.isArray(res) ? res : []);
      setStep('collaborators');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error al obtener colaboradores');
    } finally {
      setIndividualLoading(false);
    }
  };

  const handleRevokeShareToken = async () => {
    setIndividualLoading(true);
    try {
      const res = await jsonRequest(`/api/access/${currentToken}`, 'DELETE');
      if (!res.success) throw new Error(res.error || 'Error al revocar enlace');
      setCollaborators([]);
      setStep('config');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error al revocar enlace');
    } finally {
      setIndividualLoading(false);
    }
  };

  const handleShowActivity = async () => {
    setIndividualLoading(true);
    setError(null);
    try {
      const res = await jsonRequest(`/api/access/${currentToken}/activity`);
      setActivityData(Array.isArray(res) ? res : []);
      setStep('activity');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error al obtener actividad');
    } finally {
      setIndividualLoading(false);
    }
  };

  // Groups Activity Scan Details
  async function loadScanDetails(activityId: string, scanId: string) {
    try {
      const body = await jsonRequest(`/api/groups/${selectedGroupId}/activity/${activityId}/details`);
      const signals = Array.isArray(body.result?.signals)
        ? body.result.signals.slice(0, 200).map((signal: { ruleId?: unknown; severity?: unknown; detector?: unknown }) => ({
            ruleId: typeof signal.ruleId === 'string' ? signal.ruleId.slice(0, 120) : undefined,
            severity: typeof signal.severity === 'string' ? signal.severity.slice(0, 30) : undefined,
            detector: typeof signal.detector === 'string' ? signal.detector.slice(0, 120) : undefined,
          }))
        : [];
      setScanDetails((current) => ({ ...current, [scanId]: { status: String(body.status), signals } }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'No se pudo cargar el resultado');
    }
  }

  async function filterGroupActivity() {
    if (!selectedGroupId) return;
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(activityFilters)) {
      if (value) query.set(key, value);
    }
    try {
      const result = await jsonRequest(`/api/groups/${selectedGroupId}/activity?${query.toString()}`);
      setGroupActivity(result.events ?? []);
      setActivityCursor(result.nextCursor ?? null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Error al filtrar actividad');
    }
  }

  const isOwner = groupDetail?.role === 'OWNER';
  const groupMembers = ((groupDetail?.members as Member[]) ?? []);
  const totalPendingNotifications = Object.values(pendingRequestsMap).reduce((acc, curr) => acc + curr, 0);

  return (
    <div
      className="fixed inset-0 bg-neutral-950/85 backdrop-blur-md z-[100] flex items-center justify-center p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
    >
      <div className="bg-white border-2 border-black max-w-5xl w-full max-h-[92vh] flex flex-col shadow-[12px_12px_0px_0px_rgba(0,0,0,1)] text-black font-mono overflow-hidden animate-in fade-in zoom-in-95 duration-150">
        
        {/* MODAL HEADER */}
        <div className="bg-neutral-950 text-white p-5 sm:p-6 flex justify-between items-center border-b-2 border-black">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]" />
              <h2 id="share-modal-title" className="text-lg sm:text-2xl font-black uppercase tracking-tight italic">
                Control de Acceso Externo
              </h2>
            </div>
            <p className="text-neutral-400 text-[10px] uppercase font-bold tracking-widest mt-1">
              Repositorio: <span className="text-neutral-200">{repoName}</span>
            </p>
          </div>
          <button
            onClick={onClose}
            className="text-2xl font-light hover:text-rose-400 transition-colors px-2 py-1 leading-none"
            title="Cerrar modal"
            aria-label="Cerrar"
          >
            Ô£ò
          </button>
        </div>

        {/* PRIMARY TAB NAVIGATION */}
        <div className="flex border-b-2 border-black bg-neutral-100 px-6 pt-3 gap-6">
          <button
            onClick={() => setActiveTab('individual')}
            className={`pb-3 text-xs font-bold uppercase tracking-wider transition-all border-b-2 flex items-center gap-2 ${
              activeTab === 'individual'
                ? 'border-black text-black'
                : 'border-transparent text-neutral-500 hover:text-black'
            }`}
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
            </svg>
            <span>Acceso Individual (Invitados)</span>
          </button>

          <button
            onClick={() => setActiveTab('groups')}
            className={`pb-3 text-xs font-bold uppercase tracking-wider transition-all border-b-2 flex items-center gap-2 relative ${
              activeTab === 'groups'
                ? 'border-black text-black'
                : 'border-transparent text-neutral-500 hover:text-black'
            }`}
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0zm6 3a2 2 0 11-4 0 2 2 0 014 0zM7 10a2 2 0 11-4 0 2 2 0 014 0z" />
            </svg>
            <span>Grupos de Colaboraci+¦n</span>
            {totalPendingNotifications > 0 && (
              <span className="bg-rose-600 text-white text-[9px] font-bold px-1.5 py-0.2 rounded-full animate-pulse shadow-sm">
                {totalPendingNotifications}
              </span>
            )}
          </button>
        </div>

        {/* ERROR BANNER */}
        {error && (
          <div className="mx-6 mt-4 border-2 border-rose-500 bg-rose-50 p-3 text-[11px] font-bold uppercase tracking-wider text-rose-700 flex justify-between items-center">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-rose-500" />
              <span>{error}</span>
            </div>
            <button onClick={() => setError(null)} className="text-sm font-bold hover:text-rose-950 px-1">Ô£ò</button>
          </div>
        )}

        {/* MODAL MAIN CONTENT */}
        <div className="p-6 sm:p-8 overflow-y-auto flex-1 bg-white">
          
          {/* ==================== TAB 1: INDIVIDUAL ACCESS ==================== */}
          {activeTab === 'individual' && (
            <div className="space-y-8 max-w-2xl">
              
              {/* STEP: CONFIG */}
              {step === 'config' && (
                <div className="space-y-6">
                  <div>
                    <h3 className="text-sm font-black uppercase tracking-wider text-black mb-1">
                      Generar Enlace Seguro de Solo Lectura
                    </h3>
                    <p className="text-xs text-neutral-500 font-sans">
                      Permite otorgar acceso auditado y ef+¡mero a un desarrollador o consultor externo sin agregarlo a la organizaci+¦n de GitHub.
                    </p>
                  </div>

                  {/* Duration Selection */}
                  <div>
                    <label className="text-[10px] font-bold uppercase tracking-widest text-neutral-500 block mb-2">
                      Duraci+¦n del Acceso Temporal
                    </label>
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                      {DURATIONS.map((d) => (
                        <button
                          key={d.value}
                          type="button"
                          onClick={() => setDuration(d.value)}
                          className={`border-2 px-3 py-2 text-[10px] font-bold uppercase tracking-wider transition-all ${
                            duration === d.value
                              ? 'bg-black text-white border-black shadow-[2px_2px_0px_0px_rgba(0,0,0,1)]'
                              : 'border-neutral-300 bg-neutral-50 text-neutral-700 hover:border-black'
                          }`}
                        >
                          {d.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Password Protection with Auto-generated Default */}
                  <div className="border border-neutral-200 bg-neutral-50 p-4">
                    <div className="flex items-center justify-between mb-2">
                      <label className="text-[10px] font-bold uppercase tracking-widest text-neutral-700">
                        Contrase+¦a Secreta por Defecto
                      </label>
                      <button
                        type="button"
                        onClick={() => setPassword(generateSecurePassword())}
                        className="text-[10px] font-bold uppercase tracking-wider text-emerald-700 hover:text-emerald-900 underline flex items-center gap-1"
                      >
                        <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                          <path strokeLinecap="round" strokeLinejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                        </svg>
                        Regenerar
                      </button>
                    </div>
                    <div className="flex gap-2">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Contrase+¦a secreta requerida"
                        className="flex-1 border border-neutral-300 bg-white px-3 py-2 text-xs font-mono tracking-wider focus:outline-none focus:border-black"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="border border-neutral-300 bg-white px-3 py-2 text-[10px] font-bold uppercase tracking-wider hover:border-black transition-colors"
                      >
                        {showPassword ? 'Ocultar' : 'Mostrar'}
                      </button>
                    </div>
                    <p className="text-[10px] text-neutral-500 font-sans mt-2">
                      Se ha generado una clave secreta aleatoria segura. Puedes conservarla, editarla o borrarla si no deseas requerir contrase+¦a.
                    </p>
                  </div>

                  {/* Submit Button */}
                  <button
                    onClick={handleGenerateShareLink}
                    disabled={individualLoading}
                    className="w-full bg-black text-white py-3 px-6 text-xs font-bold uppercase tracking-widest hover:bg-neutral-800 transition-all shadow-[4px_4px_0px_0px_rgba(0,0,0,1)] active:translate-x-0.5 active:translate-y-0.5 disabled:opacity-50 flex items-center justify-center gap-2"
                  >
                    <svg className="w-4 h-4 text-emerald-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                      <path strokeLinecap="round" strokeLinejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                    </svg>
                    <span>{individualLoading ? 'Generando Enlace...' : 'Generar Enlace de Acceso'}</span>
                  </button>
                </div>
              )}

              {/* STEP: CREATED */}
              {step === 'created' && (
                <div className="space-y-6">
                  <div className="bg-emerald-50 border-2 border-emerald-500 p-4">
                    <div className="flex items-center gap-2 text-emerald-900 font-black text-xs uppercase tracking-wider mb-1">
                      <span className="w-2 h-2 rounded-full bg-emerald-500" />
                      <span>Enlace de Acceso Temporal Listo</span>
                    </div>
                    <p className="text-xs text-emerald-950 font-sans">
                      Comparte esta URL con el invitado. El enlace expirar+í autom+íticamente seg+¦n la duraci+¦n seleccionada.
                    </p>
                  </div>

                  {/* Share Link Box */}
                  <div>
                    <label className="text-[10px] font-bold uppercase tracking-widest text-neutral-500 block mb-1">
                      URL del Invitado
                    </label>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={shareUrl}
                        readOnly
                        className="flex-1 border-2 border-black bg-neutral-100 px-3 py-2 text-xs font-mono select-all"
                      />
                      <button
                        onClick={() => {
                          navigator.clipboard.writeText(shareUrl).then(() => {
                            setCopiedLink(true);
                            setTimeout(() => setCopiedLink(false), 2000);
                          });
                        }}
                        className="bg-black text-white px-4 py-2 text-[10px] font-bold uppercase tracking-wider hover:bg-neutral-800 transition-all flex items-center gap-1.5"
                      >
                        {copiedLink ? 'Copiado' : 'Copiar URL'}
                      </button>
                    </div>
                  </div>

                  {/* Password Display Box */}
                  {password && (
                    <div className="border border-neutral-300 bg-neutral-50 p-3">
                      <div className="flex justify-between items-center mb-1">
                        <span className="text-[10px] font-bold uppercase tracking-widest text-neutral-600">
                          Contrase+¦a de Acceso Configurada
                        </span>
                        <button
                          onClick={() => {
                            navigator.clipboard.writeText(password).then(() => {
                              setCopiedPass(true);
                              setTimeout(() => setCopiedPass(false), 2000);
                            });
                          }}
                          className="text-[10px] font-bold uppercase tracking-wider text-black underline"
                        >
                          {copiedPass ? 'Copiada' : 'Copiar Contrase+¦a'}
                        </button>
                      </div>
                      <div className="font-mono text-xs font-bold bg-white border border-neutral-200 px-3 py-2 text-neutral-900">
                        {password}
                      </div>
                    </div>
                  )}

                  {/* Navigation Actions */}
                  <div className="flex flex-wrap gap-3 pt-4 border-t border-neutral-200">
                    <button
                      onClick={handleFetchCollaborators}
                      disabled={individualLoading}
                      className="border-2 border-black px-4 py-2 text-[10px] font-bold uppercase tracking-widest hover:bg-black hover:text-white transition-all disabled:opacity-50 flex items-center gap-1.5"
                    >
                      <span>Ver Personas con Acceso</span>
                    </button>
                    <button
                      onClick={handleShowActivity}
                      disabled={individualLoading}
                      className="border-2 border-neutral-300 px-4 py-2 text-[10px] font-bold uppercase tracking-widest hover:border-black transition-all disabled:opacity-50 flex items-center gap-1.5"
                    >
                      <span>Registro de Actividad</span>
                    </button>
                    <button
                      onClick={() => setStep('config')}
                      className="border border-neutral-300 text-neutral-600 px-4 py-2 text-[10px] font-bold uppercase tracking-widest hover:border-black hover:text-black transition-all"
                    >
                      Crear Otro Enlace
                    </button>
                  </div>
                </div>
              )}

              {/* STEP: COLLABORATORS */}
              {step === 'collaborators' && (
                <div className="space-y-4">
                  <div className="flex justify-between items-center">
                    <h3 className="text-xs font-bold uppercase tracking-widest text-neutral-700">
                      Personas que han ingresado con este enlace
                    </h3>
                    <button
                      onClick={() => setStep('created')}
                      className="text-xs font-bold uppercase tracking-wider underline hover:text-neutral-500"
                    >
                      ÔåÉ Volver al Enlace
                    </button>
                  </div>

                  {collaborators.length === 0 ? (
                    <div className="border border-dashed border-neutral-300 py-12 text-center text-neutral-400 text-xs uppercase tracking-widest">
                      A+¦n no hay visitas registradas con este enlace.
                    </div>
                  ) : (
                    <div className="border border-black overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-black text-white text-[9px] uppercase tracking-widest">
                          <tr>
                            <th className="p-3">Avatar</th>
                            <th className="p-3">Nombre</th>
                            <th className="p-3">Estado</th>
                            <th className="p-3">+Ültima Actividad</th>
                            <th className="p-3">Acci+¦n</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-neutral-200">
                          {collaborators.map((c) => (
                            <tr key={c.id} className="hover:bg-neutral-50">
                              <td className="p-3">
                                <img
                                  src={c.guest_avatar || '/sentinel-icon.png'}
                                  alt=""
                                  className="w-6 h-6 rounded-full border border-neutral-200"
                                />
                              </td>
                              <td className="p-3 font-bold uppercase">{c.guest_name}</td>
                              <td className="p-3">
                                <span className={`inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider ${
                                  c.isOnline ? 'text-emerald-600' : 'text-neutral-400'
                                }`}>
                                  <span className={`w-1.5 h-1.5 rounded-full ${c.isOnline ? 'bg-emerald-500' : 'bg-neutral-400'}`} />
                                  {c.isOnline ? 'En l+¡nea' : 'Desconectado'}
                                </span>
                              </td>
                              <td className="p-3 text-[10px] text-neutral-500">
                                {c.lastActiveAt ? relativeTime(c.lastActiveAt) : 'ÔÇö'}
                              </td>
                              <td className="p-3">
                                <button
                                  onClick={handleRevokeShareToken}
                                  disabled={individualLoading}
                                  className="text-rose-600 hover:text-rose-800 text-[10px] uppercase font-bold tracking-wider underline"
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
                </div>
              )}

              {/* STEP: ACTIVITY */}
              {step === 'activity' && (
                <div className="space-y-4">
                  <div className="flex justify-between items-center">
                    <h3 className="text-xs font-bold uppercase tracking-widest text-neutral-700">
                      Registro de Actividad de Invitados
                    </h3>
                    <button
                      onClick={() => setStep('created')}
                      className="text-xs font-bold uppercase tracking-wider underline hover:text-neutral-500"
                    >
                      ÔåÉ Volver al Enlace
                    </button>
                  </div>

                  {activityData.length === 0 ? (
                    <div className="border border-dashed border-neutral-300 py-12 text-center text-neutral-400 text-xs uppercase tracking-widest">
                      Sin eventos registrados en la sesi+¦n actual.
                    </div>
                  ) : (
                    <div className="border border-black overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-black text-white text-[9px] uppercase tracking-widest">
                          <tr>
                            <th className="p-3">Invitado</th>
                            <th className="p-3">+Ültima Acci+¦n</th>
                            <th className="p-3">Vistas</th>
                            <th className="p-3">IP</th>
                            <th className="p-3">Intentos Fallidos</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-neutral-200">
                          {activityData.map((act) => (
                            <tr key={act.guestUserId} className="hover:bg-neutral-50">
                              <td className="p-3 font-bold uppercase">{act.guestName}</td>
                              <td className="p-3 text-neutral-700">{act.lastAction || 'Visualizaci+¦n de repositorio'}</td>
                              <td className="p-3 font-mono">{act.totalViews}</td>
                              <td className="p-3 font-mono text-[10px] text-neutral-500">{act.ipAddress || 'ÔÇö'}</td>
                              <td className="p-3">
                                {act.failedAttempts > 0 ? (
                                  <span className="text-rose-600 font-bold">{act.failedAttempts}</span>
                                ) : (
                                  <span className="text-neutral-400">0</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

            </div>
          )}

          {/* ==================== TAB 2: GROUPS EMBEDDED ==================== */}
          {activeTab === 'groups' && (
            <div className="grid gap-6 lg:grid-cols-[260px_1fr]">
              
              {/* GROUPS SIDEBAR */}
              <aside className="space-y-4 border-2 border-black p-4 bg-neutral-50">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold uppercase tracking-widest text-neutral-700">
                    Grupos ({groups.length})
                  </h3>
                </div>

                {/* Groups List */}
                <div className="space-y-2 max-h-[280px] overflow-y-auto">
                  {groups.length === 0 ? (
                    <p className="text-[11px] text-neutral-400 py-3 uppercase">No tienes grupos creados.</p>
                  ) : (
                    groups.map((item) => {
                      const reqCount = pendingRequestsMap[item.id] || 0;
                      return (
                        <button
                          key={item.id}
                          onClick={() => setSelectedGroupId(item.id)}
                          className={`block w-full px-3 py-2 text-left text-xs font-bold uppercase tracking-wider transition-all border ${
                            selectedGroupId === item.id
                              ? 'bg-black text-white border-black shadow-[2px_2px_0px_0px_rgba(0,0,0,1)]'
                              : 'bg-white text-black border-neutral-300 hover:border-black'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="truncate">{item.name}</span>
                            <span className={`text-[9px] px-1.5 py-0.2 uppercase border ${
                              selectedGroupId === item.id
                                ? 'border-neutral-700 text-neutral-300'
                                : 'border-neutral-200 text-neutral-500'
                            }`}>
                              {item.role}
                            </span>
                          </div>
                          {reqCount > 0 && (
                            <div className="mt-1 flex items-center gap-1 text-[9px] font-bold text-amber-500">
                              <span className="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse" />
                              <span>{reqCount} solicitud{reqCount > 1 ? 'es' : ''}</span>
                            </div>
                          )}
                        </button>
                      );
                    })
                  )}
                </div>

                {/* Quick Create Group Form */}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!newGroupName.trim()) return;
                    performAction(async () => {
                      const res = await jsonRequest('/api/groups', 'POST', { name: newGroupName.trim() });
                      setNewGroupName('');
                      if (res.group_id) setSelectedGroupId(res.group_id);
                    });
                  }}
                  className="border-t-2 border-black pt-4"
                >
                  <label htmlFor="modal-group-name" className="text-[10px] font-bold uppercase tracking-widest text-neutral-700 block mb-1">
                    Crear Nuevo Grupo
                  </label>
                  <input
                    id="modal-group-name"
                    maxLength={80}
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    placeholder="Nombre del grupo..."
                    className="w-full border border-neutral-300 bg-white p-2 text-xs font-mono uppercase focus:outline-none focus:border-black"
                    required
                  />
                  <button
                    type="submit"
                    disabled={busy || !newGroupName.trim()}
                    className="mt-2 w-full bg-black text-white py-2 text-[10px] font-bold uppercase tracking-widest hover:bg-neutral-800 transition-all disabled:opacity-50"
                  >
                    + Crear Grupo
                  </button>
                </form>
              </aside>

              {/* GROUP DETAIL CONTENT */}
              {groupDetail ? (
                <div className="space-y-6">
                  
                  {/* Group Header Info */}
                  <div className="border-2 border-black p-4 bg-white flex flex-wrap items-center justify-between gap-3 shadow-[3px_3px_0px_0px_rgba(0,0,0,1)]">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] font-bold uppercase tracking-widest bg-neutral-100 text-neutral-800 px-2 py-0.5 border border-neutral-300">
                          {String(groupDetail.role)}
                        </span>
                        <h2 className="text-xl font-black uppercase tracking-tight">{groupNameInput}</h2>
                      </div>
                      <p className="text-[10px] text-neutral-400 font-mono mt-1">
                        ID: {selectedGroupId}
                      </p>
                    </div>

                    {isOwner && (
                      <div className="flex gap-2">
                        <input
                          value={groupNameInput}
                          onChange={(e) => setGroupNameInput(e.target.value)}
                          maxLength={80}
                          className="border border-neutral-300 px-2.5 py-1 text-xs font-mono uppercase focus:outline-none focus:border-black"
                          aria-label="Nombre del grupo"
                        />
                        <button
                          disabled={busy}
                          onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}`, 'PATCH', { name: groupNameInput }))}
                          className="border border-black bg-white hover:bg-black hover:text-white px-3 py-1 text-[10px] font-bold uppercase tracking-wider transition-all disabled:opacity-50"
                        >
                          Guardar
                        </button>
                        <button
                          disabled={busy}
                          onClick={() => performAction(async () => {
                            await jsonRequest(`/api/groups/${selectedGroupId}`, 'DELETE');
                            setSelectedGroupId('');
                          })}
                          className="border border-rose-400 bg-rose-50 text-rose-700 hover:bg-rose-600 hover:text-white px-3 py-1 text-[10px] font-bold uppercase tracking-wider transition-all disabled:opacity-50"
                        >
                          Archivar
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Sub-tab Navigation */}
                  <div className="flex border-b border-neutral-200 gap-2 overflow-x-auto text-xs font-bold uppercase tracking-wider">
                    {[
                      { key: 'repositories', label: 'Repositorios' },
                      {
                        key: 'invitations',
                        label: `Invitaci+¦n y Solicitudes${groupRequests.length > 0 ? ` (${groupRequests.length})` : ''}`,
                      },
                      { key: 'members', label: 'Miembros' },
                      { key: 'credentials', label: 'Integraciones' },
                      { key: 'activity', label: 'Auditor+¡a' },
                    ].map((tab) => (
                      <button
                        key={tab.key}
                        onClick={() => setGroupTab(tab.key as typeof groupTab)}
                        className={`pb-2 px-3 border-b-2 transition-all whitespace-nowrap ${
                          groupTab === tab.key
                            ? 'border-black text-black font-black'
                            : 'border-transparent text-neutral-400 hover:text-black'
                        }`}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>

                  {/* SUBTAB 1: REPOSITORIES */}
                  {groupTab === 'repositories' && (
                    <div className="space-y-4">
                      <div className="border border-neutral-200 p-4 bg-neutral-50">
                        <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800 mb-1">
                          Alcance de Repositorios Autorizados
                        </h4>
                        <p className="text-[11px] text-neutral-600 font-sans">
                          Solo los repositorios seleccionados ser+ín visibles y escaneables por los miembros de este grupo.
                        </p>
                      </div>

                      {isOwner ? (
                        <div>
                          <div className="grid gap-2 sm:grid-cols-2 max-h-[300px] overflow-y-auto">
                            {ownedRepos.map((repo) => (
                              <label
                                key={repo.id}
                                className={`flex items-center gap-3 p-3 text-xs border cursor-pointer transition-colors ${
                                  groupRepos.some((shared) => shared.id === repo.id)
                                    ? 'border-black bg-neutral-50 font-bold'
                                    : 'border-neutral-200 bg-white hover:border-neutral-400'
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  checked={groupRepos.some((shared) => shared.id === repo.id)}
                                  onChange={(event) => {
                                    const next = event.target.checked
                                      ? [...groupRepos, repo]
                                      : groupRepos.filter((item) => item.id !== repo.id);
                                    setGroupRepos(next);
                                  }}
                                  className="w-4 h-4 accent-black"
                                />
                                <span className="truncate">{repo.github_full_name}</span>
                              </label>
                            ))}
                          </div>
                          <button
                            disabled={busy}
                            onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/repositories`, 'PUT', {
                              repositoryIds: groupRepos.map((repo) => repo.id),
                            }))}
                            className="mt-4 bg-black text-white px-5 py-2.5 text-xs font-bold uppercase tracking-widest hover:bg-neutral-800 transition-all disabled:opacity-50"
                          >
                            Guardar Alcance de Repositorios
                          </button>
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {groupRepos.length === 0 ? (
                            <p className="text-xs text-neutral-500 py-4">No hay repositorios vinculados a+¦n.</p>
                          ) : (
                            groupRepos.map((repo) => (
                              <div key={repo.id} className="p-3 border border-neutral-200 bg-white text-xs font-mono">
                                {repo.github_full_name}
                              </div>
                            ))
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* SUBTAB 2: INVITATIONS & REQUESTS */}
                  {groupTab === 'invitations' && (
                    <div className="space-y-6">
                      {/* Invitation URL Box */}
                      {isOwner && (
                        <div className="border border-neutral-200 p-4 bg-neutral-50 space-y-3">
                          <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800">
                            Enlace de Invitaci+¦n al Grupo
                          </h4>
                          <p className="text-[11px] text-neutral-600 font-sans">
                            Cualquier desarrollador con el enlace puede solicitar unirse. La incorporaci+¦n requiere tu aprobaci+¦n expresa.
                          </p>
                          {/* Server-generated URL ÔÇö display only, never editable */}
                          {groupInviteUrl ? (
                            <div className="bg-neutral-950 border-2 border-emerald-500/60 p-3 font-mono text-xs text-emerald-300 break-all select-all rounded-sm">
                              {groupInviteUrl}
                            </div>
                          ) : (
                            <div className="border-2 border-dashed border-neutral-300 bg-neutral-100 p-3 text-xs font-mono text-neutral-400 uppercase tracking-widest text-center">
                              Sin enlace activo ÔÇö genera uno con el bot+¦n de abajo
                            </div>
                          )}
                          <div className="flex flex-wrap gap-2">
                            {groupInviteUrl && (
                              <button
                                onClick={() => {
                                  navigator.clipboard.writeText(groupInviteUrl).then(() => {
                                    setCopiedInvite(true);
                                    setTimeout(() => setCopiedInvite(false), 2000);
                                  });
                                }}
                                className="border border-black px-4 py-2 text-[10px] font-bold uppercase tracking-wider hover:bg-black hover:text-white transition-all"
                              >
                                {copiedInvite ? 'Copiado' : 'Copiar Enlace'}
                              </button>
                            )}
                            <button
                              disabled={busy}
                              onClick={() => performAction(async () => {
                                const res = await jsonRequest(`/api/groups/${selectedGroupId}/invitation`, 'POST', {});
                                setGroupInviteUrl(res.invitation.url);
                              })}
                              className="bg-black text-white px-4 py-2 text-[10px] font-bold uppercase tracking-wider hover:bg-neutral-800 transition-all disabled:opacity-50"
                            >
                              {groupInviteUrl ? 'Renovar Enlace' : 'Generar Enlace'}
                            </button>
                            {groupInviteUrl && (
                              <button
                                disabled={busy}
                                onClick={() => performAction(async () => {
                                  await jsonRequest(`/api/groups/${selectedGroupId}/invitation`, 'DELETE');
                                  setGroupInviteUrl('');
                                })}
                                className="border border-rose-400 bg-rose-50 text-rose-700 px-4 py-2 text-[10px] font-bold uppercase tracking-wider hover:bg-rose-600 hover:text-white transition-all disabled:opacity-50"
                              >
                                Revocar
                              </button>
                            )}
                          </div>
                        </div>
                      )}

                      {/* Pending Join Requests */}
                      <div className="space-y-3">
                        <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800">
                          Solicitudes Pendientes ({groupRequests.length})
                        </h4>
                        {groupRequests.length === 0 ? (
                          <div className="border border-dashed border-neutral-300 p-8 text-center text-xs uppercase tracking-widest text-neutral-400">
                            No hay solicitudes pendientes de aprobaci+¦n.
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {groupRequests.map((req) => (
                              <div
                                key={req.id}
                                className="border-2 border-black p-3.5 bg-white flex flex-wrap items-center justify-between gap-3 shadow-[2px_2px_0px_0px_rgba(0,0,0,1)]"
                              >
                                <div className="flex items-center gap-3">
                                  <img
                                    src={req.github?.github_avatar_url || '/sentinel-icon.png'}
                                    alt=""
                                    className="w-8 h-8 rounded-full border border-neutral-300"
                                  />
                                  <div>
                                    <p className="text-xs font-bold uppercase text-black">
                                      {req.github?.github_login ?? `Usuario ${req.user_id}`}
                                    </p>
                                    <p className="text-[10px] text-neutral-500 font-mono">
                                      {new Date(req.created_at).toLocaleString('en-CA', { hour12: false })} -À Permisos solicitados: {req.requested_permissions.join(', ') || 'B+ísicos'}
                                    </p>
                                  </div>
                                </div>
                                <div className="flex gap-2">
                                  <button
                                    disabled={busy}
                                    onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/requests`, 'POST', {
                                      requestId: req.id,
                                      decision: 'APPROVE',
                                    }))}
                                    className="bg-emerald-600 text-white px-3 py-1.5 text-[10px] font-bold uppercase tracking-wider hover:bg-emerald-500 transition-all disabled:opacity-50"
                                  >
                                    Aprobar
                                  </button>
                                  <button
                                    disabled={busy}
                                    onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/requests`, 'POST', {
                                      requestId: req.id,
                                      decision: 'REJECT',
                                    }))}
                                    className="border border-rose-400 bg-rose-50 text-rose-700 px-3 py-1.5 text-[10px] font-bold uppercase tracking-wider hover:bg-rose-600 hover:text-white transition-all disabled:opacity-50"
                                  >
                                    Rechazar
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* SUBTAB 3: MEMBERS & PERMISSIONS */}
                  {groupTab === 'members' && (
                    <div className="space-y-6">
                      <div>
                        <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800 mb-3">
                          Colaboradores Activos ({groupMembers.length})
                        </h4>
                        <div className="space-y-3">
                          {groupMembers.map((member) => (
                            <div
                              key={member.user_id}
                              className="border border-neutral-300 p-3 bg-white space-y-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-3">
                                <div className="flex items-center gap-3">
                                  <img
                                    src={member.profile?.github_avatar_url || '/sentinel-icon.png'}
                                    alt=""
                                    className="w-8 h-8 rounded-full border border-neutral-200"
                                  />
                                  <div>
                                    <p className="text-xs font-bold uppercase">{member.profile?.github_login ?? member.user_id}</p>
                                    <p className="text-[10px] text-neutral-500 font-mono">{member.role}</p>
                                  </div>
                                </div>
                                {isOwner && member.role !== 'OWNER' && (
                                  <button
                                    disabled={busy}
                                    onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/members/${member.user_id}`, 'DELETE'))}
                                    className="text-rose-600 hover:text-rose-800 text-[10px] font-bold uppercase tracking-wider underline disabled:opacity-50"
                                  >
                                    Revocar Miembro
                                  </button>
                                )}
                              </div>

                              {isOwner && (
                                <details className="text-xs pt-2 border-t border-neutral-100">
                                  <summary className="cursor-pointer font-bold text-neutral-600 hover:text-black uppercase text-[10px]">
                                    Modificar Permisos Globales del Grupo
                                  </summary>
                                  <div className="mt-2 grid grid-cols-2 sm:grid-cols-4 gap-2 bg-neutral-50 p-2.5">
                                    {ALL_PERMISSIONS.map((perm) => (
                                      <label key={perm} className="flex items-center gap-2 text-[10px] font-mono">
                                        <input
                                          type="checkbox"
                                          checked={member.permissions.includes(perm)}
                                          onChange={(e) => {
                                            const next = e.target.checked
                                              ? [...member.permissions, perm]
                                              : member.permissions.filter((p) => p !== perm);
                                            performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/members/${member.user_id}`, 'PATCH', { permissions: next }));
                                          }}
                                          className="accent-black"
                                        />
                                        <span>{perm}</span>
                                      </label>
                                    ))}
                                  </div>
                                </details>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Per-Repository Granular Permissions */}
                      {isOwner && (
                        <div className="border border-neutral-200 p-4 bg-neutral-50 space-y-4">
                          <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800">
                            Permisos Espec+¡ficos por Repositorio
                          </h4>
                          <p className="text-[11px] text-neutral-600 font-sans">
                            Permite acotar los privilegios de un miembro en un repositorio concreto. El l+¡mite est+í dado por los permisos de grupo.
                          </p>
                          <div className="grid gap-3 sm:grid-cols-2">
                            <div>
                              <label className="text-[10px] font-bold uppercase tracking-widest text-neutral-500 block mb-1">
                                Miembro
                              </label>
                              <select
                                value={permissionMember}
                                onChange={(e) => setPermissionMember(e.target.value)}
                                className="w-full border border-neutral-300 bg-white p-2 text-xs font-mono"
                              >
                                <option value="">Selecciona miembro...</option>
                                {groupMembers.map((m) => (
                                  <option key={m.user_id} value={m.user_id}>
                                    {m.profile?.github_login ?? m.user_id}
                                  </option>
                                ))}
                              </select>
                            </div>

                            <div>
                              <label className="text-[10px] font-bold uppercase tracking-widest text-neutral-500 block mb-1">
                                Repositorio
                              </label>
                              <select
                                value={permissionRepository}
                                onChange={(e) => setPermissionRepository(e.target.value)}
                                className="w-full border border-neutral-300 bg-white p-2 text-xs font-mono"
                              >
                                <option value="">Selecciona repositorio...</option>
                                {groupRepos.map((r) => (
                                  <option key={r.id} value={r.id}>
                                    {r.github_full_name}
                                  </option>
                                ))}
                              </select>
                            </div>
                          </div>

                          {permissionMember && permissionRepository && (
                            <div className="space-y-3 pt-3 border-t border-neutral-200">
                              <p className="text-[10px] font-bold uppercase tracking-widest text-emerald-800">
                                Permisos M+íximos Heredados: {inheritedRepoPermissions.join(', ') || 'Ninguno'}
                              </p>
                              <div className="grid gap-2 sm:grid-cols-2">
                                {[
                                  'VIEW_REPOSITORY',
                                  'VIEW_SCAN_RESULTS',
                                  'START_SCANS',
                                  'VIEW_ACTIVITY',
                                  'USE_INTEGRATIONS',
                                ].map((perm) => {
                                  const parent = ({
                                    VIEW_REPOSITORY: 'VIEW_REPOSITORIES',
                                    VIEW_SCAN_RESULTS: 'VIEW_RESULTS',
                                    START_SCANS: 'START_SCANS',
                                    VIEW_ACTIVITY: 'VIEW_ACTIVITY',
                                    USE_INTEGRATIONS: 'USE_INTEGRATIONS',
                                  } as Record<string, string>)[perm];
                                  const capped = inheritedRepoPermissions.includes(parent);
                                  return (
                                    <label
                                      key={perm}
                                      className={`flex items-center gap-2 p-2 border text-xs font-mono ${
                                        capped ? 'border-neutral-300 bg-white' : 'border-neutral-200 bg-neutral-100 text-neutral-400'
                                      }`}
                                    >
                                      <input
                                        type="checkbox"
                                        disabled={!capped}
                                        checked={repoSpecificPermissions.includes(perm)}
                                        onChange={(e) => {
                                          setRepoSpecificPermissions(
                                            e.target.checked
                                              ? [...repoSpecificPermissions, perm]
                                              : repoSpecificPermissions.filter((item) => item !== perm)
                                          );
                                        }}
                                        className="accent-black"
                                      />
                                      <span>{perm}</span>
                                    </label>
                                  );
                                })}
                              </div>
                              <button
                                disabled={busy}
                                onClick={() => performAction(() => jsonRequest(
                                  `/api/groups/${selectedGroupId}/members/${permissionMember}/repositories/${permissionRepository}/permissions`,
                                  'PUT',
                                  { permissions: repoSpecificPermissions }
                                ))}
                                className="bg-black text-white px-4 py-2 text-[10px] font-bold uppercase tracking-widest hover:bg-neutral-800 transition-all disabled:opacity-50"
                              >
                                Guardar Permisos de Repositorio
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* SUBTAB 4: CREDENTIALS & INTEGRATIONS */}
                  {groupTab === 'credentials' && (
                    <div className="space-y-6">
                      <div className="border border-neutral-200 p-4 bg-neutral-50 space-y-2">
                        <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800">
                          Credenciales de Integraci+¦n (CLI y Oracle)
                        </h4>
                        <p className="text-[11px] text-neutral-600 font-sans">
                          Para escanear mediante Sentinel CLI o Sentinel Oracle consumiendo la cuota del grupo, se requiere tanto la Clave de Grupo como la Credencial Personal de miembro.
                        </p>
                      </div>

                      <div className="flex flex-wrap gap-3">
                        {isOwner && (
                          <button
                            disabled={busy}
                            onClick={() => performAction(async () => {
                              const res = await jsonRequest(`/api/groups/${selectedGroupId}/credentials`, 'POST', {
                                label: 'Integraci+¦n de Grupo',
                              });
                              setNewGroupCredToken(res.credential.token);
                            })}
                            className="bg-black text-white px-4 py-2 text-xs font-bold uppercase tracking-widest hover:bg-neutral-800 transition-all disabled:opacity-50"
                          >
                            + Generar Clave de Grupo
                          </button>
                        )}
                        <button
                          disabled={busy}
                          onClick={() => performAction(async () => {
                            const res = await jsonRequest(`/api/groups/${selectedGroupId}/member-credential`, 'POST', {});
                            setNewMemberCredToken(res.credential.token);
                          })}
                          className="border-2 border-black px-4 py-2 text-xs font-bold uppercase tracking-widest hover:bg-black hover:text-white transition-all disabled:opacity-50"
                        >
                          + Generar Mi Credencial Individual
                        </button>
                      </div>

                      {/* Display newly created tokens */}
                      {newGroupCredToken && (
                        <div className="border-2 border-emerald-500 bg-emerald-50 p-4 space-y-1">
                          <p className="text-[10px] font-bold uppercase tracking-widest text-emerald-900">
                            Clave de Grupo Creada (Guardar ahora, no se volver+í a mostrar):
                          </p>
                          <div className="flex gap-2">
                            <input
                              readOnly
                              value={newGroupCredToken}
                              className="flex-1 bg-white border border-emerald-300 p-2 font-mono text-xs select-all"
                            />
                            <button
                              onClick={() => {
                                navigator.clipboard.writeText(newGroupCredToken).then(() => {
                                  setCopiedGroupToken(true);
                                  setTimeout(() => setCopiedGroupToken(false), 2000);
                                });
                              }}
                              className="bg-emerald-700 text-white px-3 text-[10px] font-bold uppercase"
                            >
                              {copiedGroupToken ? 'Copiado' : 'Copiar'}
                            </button>
                          </div>
                        </div>
                      )}

                      {newMemberCredToken && (
                        <div className="border-2 border-emerald-500 bg-emerald-50 p-4 space-y-1">
                          <p className="text-[10px] font-bold uppercase tracking-widest text-emerald-900">
                            Credencial Individual Creada (Guardar ahora, no se volver+í a mostrar):
                          </p>
                          <div className="flex gap-2">
                            <input
                              readOnly
                              value={newMemberCredToken}
                              className="flex-1 bg-white border border-emerald-300 p-2 font-mono text-xs select-all"
                            />
                            <button
                              onClick={() => {
                                navigator.clipboard.writeText(newMemberCredToken).then(() => {
                                  setCopiedMemberToken(true);
                                  setTimeout(() => setCopiedMemberToken(false), 2000);
                                });
                              }}
                              className="bg-emerald-700 text-white px-3 text-[10px] font-bold uppercase"
                            >
                              {copiedMemberToken ? 'Copiado' : 'Copiar'}
                            </button>
                          </div>
                        </div>
                      )}

                      {/* Active Group Credentials Table */}
                      {isOwner && (
                        <div className="space-y-3">
                          <h4 className="text-xs font-bold uppercase tracking-widest text-neutral-800">
                            Claves de Grupo Activas ({groupCredentials.length})
                          </h4>
                          {groupCredentials.length === 0 ? (
                            <p className="text-xs text-neutral-400 py-3">No hay claves de grupo configuradas.</p>
                          ) : (
                            <div className="border border-neutral-300 divide-y divide-neutral-200">
                              {groupCredentials.map((key) => (
                                <div key={key.id} className="p-3 flex items-center justify-between text-xs font-mono">
                                  <div>
                                    <span className="font-bold">{key.key_prefix}ÔÇª</span>
                                    <span className="text-neutral-500 ml-3">{key.label}</span>
                                    <span className={`ml-3 text-[10px] font-bold uppercase px-1.5 py-0.2 border ${
                                      key.revoked_at ? 'text-rose-600 border-rose-300' : 'text-emerald-600 border-emerald-300'
                                    }`}>
                                      {key.revoked_at ? 'Revocada' : 'Activa'}
                                    </span>
                                  </div>
                                  {!key.revoked_at && (
                                    <button
                                      disabled={busy}
                                      onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/credentials/${key.id}`, 'DELETE'))}
                                      className="text-rose-600 hover:text-rose-800 font-bold text-[10px] uppercase underline"
                                    >
                                      Revocar
                                    </button>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* SUBTAB 5: ACTIVITY & FORENSICS */}
                  {groupTab === 'activity' && (
                    <div className="space-y-4">
                      {/* Filter Bar */}
                      <div className="grid gap-2 sm:grid-cols-3 md:grid-cols-5 bg-neutral-50 p-3 border border-neutral-300">
                        <select
                          aria-label="Miembro"
                          value={activityFilters.member}
                          onChange={(e) => setActivityFilters({ ...activityFilters, member: e.target.value })}
                          className="bg-white border border-neutral-300 p-1.5 text-xs font-mono"
                        >
                          <option value="">Todos los miembros</option>
                          {groupMembers.map((m) => (
                            <option key={m.user_id} value={m.user_id}>
                              {m.profile?.github_login ?? m.user_id}
                            </option>
                          ))}
                        </select>

                        <select
                          aria-label="Plataforma"
                          value={activityFilters.platform}
                          onChange={(e) => setActivityFilters({ ...activityFilters, platform: e.target.value })}
                          className="bg-white border border-neutral-300 p-1.5 text-xs font-mono"
                        >
                          <option value="">Todas las plataformas</option>
                          {['CLOUD', 'CLI', 'ORACLE', 'AUDIT', 'SYSTEM'].map((p) => (
                            <option key={p} value={p}>{p}</option>
                          ))}
                        </select>

                        <select
                          aria-label="Repositorio"
                          value={activityFilters.repository}
                          onChange={(e) => setActivityFilters({ ...activityFilters, repository: e.target.value })}
                          className="bg-white border border-neutral-300 p-1.5 text-xs font-mono"
                        >
                          <option value="">Todos los repositorios</option>
                          {groupRepos.map((r) => (
                            <option key={r.id} value={r.id}>{r.github_full_name}</option>
                          ))}
                        </select>

                        <input
                          aria-label="Buscar actividad"
                          value={activityFilters.q}
                          onChange={(e) => setActivityFilters({ ...activityFilters, q: e.target.value })}
                          placeholder="Buscar evento..."
                          className="bg-white border border-neutral-300 p-1.5 text-xs font-mono"
                        />

                        <button
                          onClick={filterGroupActivity}
                          className="bg-black text-white px-3 py-1.5 text-xs font-bold uppercase tracking-wider hover:bg-neutral-800 transition-all"
                        >
                          Filtrar
                        </button>
                      </div>

                      {/* Activity List */}
                      <div className="space-y-3">
                        {groupActivity.length === 0 ? (
                          <div className="border border-dashed border-neutral-300 p-8 text-center text-xs uppercase tracking-widest text-neutral-400">
                            No hay actividad registrada con los filtros actuales.
                          </div>
                        ) : (
                          groupActivity.map((event) => (
                            <article
                              key={event.id}
                              className="border border-neutral-300 p-3 bg-white space-y-2 hover:border-black transition-colors"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-3">
                                <div className="flex items-center gap-3">
                                  <img
                                    src={event.actor?.github_avatar_url || '/sentinel-icon.png'}
                                    alt=""
                                    className="w-7 h-7 rounded-full border border-neutral-200"
                                  />
                                  <div>
                                    <p className="text-xs font-bold uppercase">
                                      {event.event_type.replaceAll('_', ' ')} -À <span className="font-mono text-neutral-600">{event.status}</span>
                                    </p>
                                    <p className="text-[10px] text-neutral-500 font-mono">
                                      {event.actor?.github_login ?? 'Sentinel'} -À {event.platform} -À {new Date(event.created_at).toLocaleString('en-CA', { hour12: false })}
                                    </p>
                                  </div>
                                </div>

                                {/* Status Reactions Buttons (NO EMOJIS) */}
                                <div className="flex gap-1.5">
                                  {(['GREEN', 'AMBER', 'RED'] as const).map((reaction) => {
                                    const styleMap = {
                                      GREEN: 'border-emerald-500 text-emerald-700 hover:bg-emerald-50',
                                      AMBER: 'border-amber-500 text-amber-700 hover:bg-amber-50',
                                      RED: 'border-rose-500 text-rose-700 hover:bg-rose-50',
                                    };
                                    const labelMap = {
                                      GREEN: 'SEGURO',
                                      AMBER: 'ALERTA',
                                      RED: 'CR+ìTICO',
                                    };
                                    return (
                                      <button
                                        key={reaction}
                                        aria-label={reaction}
                                        onClick={() => performAction(() => jsonRequest(`/api/groups/${selectedGroupId}/activity`, 'PUT', {
                                          eventId: event.id,
                                          reaction,
                                        }))}
                                        className={`border px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider transition-all ${styleMap[reaction]}`}
                                      >
                                        {labelMap[reaction]}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>

                              {/* Scan details expandable */}
                              {event.scan_id && (
                                <div className="pt-2 border-t border-neutral-100 flex items-center justify-between">
                                  <span className="font-mono text-[10px] text-neutral-400">
                                    Escaneo: {event.scan_id}
                                  </span>
                                  <button
                                    onClick={() => loadScanDetails(event.id, String(event.scan_id))}
                                    className="text-[10px] font-bold uppercase underline hover:text-neutral-500"
                                  >
                                    Ver Resultado
                                  </button>
                                </div>
                              )}

                              {event.scan_id && scanDetails[event.scan_id] && (
                                <div className="bg-neutral-50 p-2.5 border border-neutral-200 text-xs font-mono space-y-1">
                                  <p className="font-bold text-black">
                                    Estado: {scanDetails[event.scan_id].status} -À {scanDetails[event.scan_id].signals.length} se+¦ales detectadas
                                  </p>
                                  {scanDetails[event.scan_id].signals.slice(0, 5).map((sig, idx) => (
                                    <p key={`${sig.ruleId}-${idx}`} className="text-neutral-600 text-[10px]">
                                      [{sig.severity || 'INFO'}] {sig.detector || sig.ruleId || 'Detecci+¦n'}
                                    </p>
                                  ))}
                                </div>
                              )}
                            </article>
                          ))
                        )}
                      </div>

                      {/* Pagination */}
                      {activityCursor && (
                        <button
                          onClick={() => {
                            const query = new URLSearchParams({ cursor: activityCursor, ...activityFilters });
                            jsonRequest(`/api/groups/${selectedGroupId}/activity?${query.toString()}`)
                              .then((res) => {
                                setGroupActivity((current) => [...current, ...(res.events ?? [])]);
                                setActivityCursor(res.nextCursor ?? null);
                              })
                              .catch((cause) => setError(cause.message));
                          }}
                          className="w-full border-2 border-black py-2 text-xs font-bold uppercase tracking-widest hover:bg-black hover:text-white transition-all"
                        >
                          Cargar Actividad Anterior
                        </button>
                      )}
                    </div>
                  )}

                </div>
              ) : (
                <div className="border border-neutral-200 p-12 text-center text-xs uppercase tracking-widest text-neutral-400">
                  Selecciona un grupo o crea uno nuevo para ver su configuraci+¦n completa.
                </div>
              )}

            </div>
          )}

        </div>

        {/* MODAL FOOTER */}
        <div className="bg-neutral-100 p-4 border-t-2 border-black flex justify-between items-center text-[10px] text-neutral-500 uppercase tracking-widest">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            <span>Sentinel Security Intelligence // External Access Console</span>
          </div>
          <button
            onClick={onClose}
            className="border-2 border-black bg-white hover:bg-black hover:text-white px-5 py-1.5 font-bold uppercase tracking-wider transition-all shadow-[2px_2px_0px_0px_rgba(0,0,0,1)] active:translate-x-0.5 active:translate-y-0.5"
          >
            Cerrar
          </button>
        </div>

      </div>
    </div>
  );
}
