'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';

type Group = { id: string; name: string; owner_id: string; role: string; permissions: string[] };
type Repo = { id: string; github_full_name: string; visibility?: string };
type Member = { user_id: string; role: string; permissions: string[]; profile?: { github_login?: string; github_avatar_url?: string } | null };
type RequestRow = { id: string; user_id: string; status: string; created_at: string; requested_permissions: string[]; github?: { github_login?: string; github_avatar_url?: string } | null };
type Activity = { id: string; event_type: string; platform: string; status: string; provenance: string; created_at: string; scan_id?: string | null; metadata?: Record<string, unknown>; actor?: { github_login?: string; github_avatar_url?: string } | null; reactions: { actor_user_id: string; reaction: string }[] };
type GroupCredential = { id: string; key_prefix: string; label: string; created_at: string; revoked_at: string | null };

async function jsonRequest(url: string, method = 'GET', body?: unknown) {
  const response = await fetch(url, { method, headers: body === undefined ? undefined : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store' });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? 'La operaciÃÂ³n no se pudo completar.');
  return result;
}

const ALL_PERMISSIONS = ['VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','USE_INTEGRATIONS','VIEW_ACTIVITY','VIEW_SCAN_DETAILS','MANAGE_MEMBERS'];

export default function GroupsPage() {
  const [groups, setGroups] = useState<Group[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [group, setGroup] = useState<Record<string, unknown> | null>(null);
  const [name, setName] = useState('');
  const [newName, setNewName] = useState('');
  const [repos, setRepos] = useState<Repo[]>([]);
  const [ownedRepos, setOwnedRepos] = useState<Repo[]>([]);
  const [requests, setRequests] = useState<RequestRow[]>([]);
  const [activity, setActivity] = useState<Activity[]>([]);
  const [activityCursor, setActivityCursor] = useState<string | null>(null);
  const [activityFilters, setActivityFilters] = useState({ member: '', platform: '', repository: '', status: '', q: '' });
  const [invite, setInvite] = useState('');
  const [credential, setCredential] = useState('');
  const [memberCredential, setMemberCredential] = useState('');
  const [permissionMember, setPermissionMember] = useState('');
  const [permissionRepository, setPermissionRepository] = useState('');
  const [repositoryPermissions, setRepositoryPermissions] = useState<string[]>([]);
  const [inheritedRepositoryPermissions, setInheritedRepositoryPermissions] = useState<string[]>([]);
  const [groupCredentials, setGroupCredentials] = useState<GroupCredential[]>([]);
  const [scanDetails, setScanDetails] = useState<Record<string, { status: string; signals: { ruleId?: string; severity?: string; detector?: string }[] }>>({});
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const loadGroups = useCallback(async () => {
    const result = await jsonRequest('/api/groups');
    setGroups(result.groups ?? []);
    if (!selectedId && result.groups?.length) setSelectedId(result.groups[0].id);
  }, [selectedId]);

  const loadGroup = useCallback(async () => {
    if (!selectedId) { setGroup(null); return; }
    const [detail, shared, events] = await Promise.all([
      jsonRequest(`/api/groups/${selectedId}`),
      jsonRequest(`/api/groups/${selectedId}/repositories`),
      jsonRequest(`/api/groups/${selectedId}/activity?limit=30`),
    ]);
    setGroup(detail);
    setName((detail.group as { name: string }).name);
    setRepos((shared.repositories ?? []).map((row: { repositories: Repo }) => row.repositories).filter(Boolean));
    setActivity(events.events ?? []);
    setActivityCursor(events.nextCursor ?? null);
    if (detail.role === 'OWNER') {
      const [owned, pending, invitation, keys] = await Promise.all([
        jsonRequest(`/api/groups/${selectedId}/repositories?owned=true`),
        jsonRequest(`/api/groups/${selectedId}/requests`),
        jsonRequest(`/api/groups/${selectedId}/invitation`).catch(() => null),
        jsonRequest(`/api/groups/${selectedId}/credentials`),
      ]);
      setOwnedRepos(owned.repositories ?? []);
      setRequests(pending.requests ?? []);
      setInvite(invitation?.invitation?.url ?? '');
      setGroupCredentials(keys.credentials ?? []);
    } else {
      setOwnedRepos([]); setRequests([]); setInvite(''); setGroupCredentials([]);
    }
  }, [selectedId]);

  useEffect(() => { const t = window.setTimeout(() => { void loadGroups().catch((cause) => setError(cause instanceof Error ? cause.message : String(cause))); }, 0); return () => window.clearTimeout(t); }, [loadGroups]);
  useEffect(() => { const t = window.setTimeout(() => { void loadGroup().catch((cause) => setError(cause instanceof Error ? cause.message : String(cause))); }, 0); return () => window.clearTimeout(t); }, [loadGroup]);

  useEffect(() => {
    if (group?.role !== 'OWNER' || !selectedId || !permissionMember || !permissionRepository) return;
    let current = true;
    void jsonRequest(`/api/groups/${selectedId}/members/${permissionMember}/repositories/${permissionRepository}/permissions`).then((result) => {
      if (current) { setRepositoryPermissions(result.permissions ?? []); setInheritedRepositoryPermissions(result.inherited ?? []); }
    }).catch((cause) => { if (current) setError(cause.message); });
    return () => { current = false; };
  }, [group?.role, selectedId, permissionMember, permissionRepository]);

  async function action(run: () => Promise<unknown>) {
    setBusy(true); setError('');
    try { await run(); await loadGroups(); await loadGroup(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'OperaciÃÂ³n fallida.'); }
    finally { setBusy(false); }
  }

  async function filterActivity() {
    if (!selectedId) return;
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(activityFilters)) if (value) query.set(key, value);
    const result = await jsonRequest(`/api/groups/${selectedId}/activity?${query.toString()}`);
    setActivity(result.events ?? []); setActivityCursor(result.nextCursor ?? null);
  }

  async function loadScanDetails(activityId: string, scanId: string) {
    const response = await fetch(`/api/groups/${selectedId}/activity/${activityId}/details`, { cache: 'no-store' });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error ?? 'No se pudo cargar el resultado.');
    const signals = Array.isArray(body.result?.signals) ? body.result.signals.slice(0, 200).map((signal: { ruleId?: unknown; severity?: unknown; detector?: unknown }) => ({ ruleId: typeof signal.ruleId === 'string' ? signal.ruleId.slice(0, 120) : undefined, severity: typeof signal.severity === 'string' ? signal.severity.slice(0, 30) : undefined, detector: typeof signal.detector === 'string' ? signal.detector.slice(0, 120) : undefined })) : [];
    setScanDetails((current) => ({ ...current, [scanId]: { status: String(body.status), signals } }));
  }

  const owner = group?.role === 'OWNER';
  const members = (group?.members as Member[] | undefined) ?? [];

  return <main className="min-h-screen bg-neutral-950 px-6 py-10 text-white">
    <div className="mx-auto max-w-6xl">
      <div className="flex items-center justify-between"><div><p className="font-mono text-xs uppercase tracking-[0.3em] text-emerald-400">Sentinel Cloud</p><h1 className="mt-2 text-3xl font-bold">Grupos de colaboraciÃÂ³n</h1><p className="mt-2 text-sm text-white/60">Los colaboradores acceden solo a repositorios seleccionados y consumen la cuota del titular.</p></div><Link href="/dashboard" className="text-xs uppercase underline">Dashboard</Link></div>
      {error && <p role="alert" className="mt-5 border border-red-500/50 p-3 text-sm text-red-200">{error}</p>}
      <div className="mt-8 grid gap-8 lg:grid-cols-[280px_1fr]">
        <aside className="space-y-4 border border-white/20 p-4">
          <h2 className="text-xs font-bold uppercase tracking-widest">Tus grupos</h2>
          <div className="space-y-2">{groups.map((item) => <button key={item.id} onClick={() => setSelectedId(item.id)} className={`block w-full px-3 py-2 text-left text-sm ${selectedId === item.id ? 'bg-emerald-400 text-black' : 'bg-white/5'}`}>{item.name}<span className="float-right text-[10px] uppercase">{item.role}</span></button>)}</div>
          <form onSubmit={(event) => { event.preventDefault(); void action(async () => { const result = await jsonRequest('/api/groups', 'POST', { name: newName }); setNewName(''); setSelectedId(result.group_id); }); }} className="border-t border-white/20 pt-4">
            <label htmlFor="group-name" className="text-xs uppercase">Crear grupo</label><input id="group-name" maxLength={80} value={newName} onChange={(event) => setNewName(event.target.value)} className="mt-2 w-full bg-white/10 p-2 text-sm" placeholder="Nombre del grupo" required />
            <button disabled={busy} className="mt-2 w-full bg-emerald-400 p-2 text-xs font-bold uppercase text-black disabled:opacity-50">Crear</button>
          </form>
        </aside>

        {group ? <section className="space-y-6">
          <section className="border border-white/20 p-5"><div className="flex flex-wrap items-center justify-between gap-3"><div><p className="text-xs uppercase tracking-widest text-white/50">{String(group.role)}</p><h2 className="mt-1 text-2xl font-bold">{name}</h2></div>{owner && <div className="flex gap-2"><input value={name} onChange={(event) => setName(event.target.value)} maxLength={80} className="border border-white/20 bg-transparent px-3 py-2 text-sm" aria-label="Nombre del grupo"/><button disabled={busy} onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}`, 'PATCH', { name }))} className="border border-white/30 px-3 py-2 text-xs uppercase">Guardar</button><button disabled={busy} onClick={() => void action(async () => { await jsonRequest(`/api/groups/${selectedId}`, 'DELETE'); setSelectedId(''); })} className="border border-red-400/50 px-3 py-2 text-xs uppercase text-red-200">Archivar</button></div>}</div></section>

          {owner && <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Repositorios autorizados</h3><p className="mt-1 text-xs text-white/60">Solo los repositorios marcados son visibles para el grupo.</p><div className="mt-4 grid gap-2 md:grid-cols-2">{ownedRepos.map((repo) => <label key={repo.id} className="flex items-center gap-3 bg-white/5 p-3 text-sm"><input type="checkbox" checked={repos.some((shared) => shared.id === repo.id)} onChange={(event) => { const next = event.target.checked ? [...repos, repo] : repos.filter((item) => item.id !== repo.id); setRepos(next); }} />{repo.github_full_name}</label>)}</div><button disabled={busy} onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/repositories`, 'PUT', { repositoryIds: repos.map((repo) => repo.id) }))} className="mt-4 bg-emerald-400 px-4 py-2 text-xs font-bold uppercase text-black">Guardar alcance</button></section>}

          {owner && <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">InvitaciÃÂ³n</h3><p className="mt-1 text-xs text-white/60">El enlace solo permite solicitar acceso. Las solicitudes requieren aprobaciÃÂ³n.</p><div className="mt-4 flex gap-2"><input readOnly value={invite} className="min-w-0 flex-1 bg-white/10 p-3 text-xs" aria-label="URL de invitaciÃÂ³n"/><button onClick={() => void navigator.clipboard.writeText(invite)} disabled={!invite} className="border border-white/30 px-3 text-xs uppercase">Copiar</button><button disabled={busy} onClick={() => void action(async () => { const result = await jsonRequest(`/api/groups/${selectedId}/invitation`, 'POST', {}); setInvite(result.invitation.url); })} className="bg-emerald-400 px-3 text-xs font-bold uppercase text-black">Crear / renovar</button><button disabled={busy || !invite} onClick={() => void action(async () => { await jsonRequest(`/api/groups/${selectedId}/invitation`, 'DELETE'); setInvite(''); })} className="border border-red-400/50 px-3 text-xs uppercase text-red-200">Revocar</button></div></section>}

          {owner && <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Solicitudes pendientes</h3><div className="mt-4 space-y-3">{requests.map((item) => <div key={item.id} className="flex flex-wrap items-center gap-3 border-t border-white/10 pt-3"><img src={item.github?.github_avatar_url || '/sentinel-icon.png'} alt="" className="h-9 w-9 rounded-full"/><div className="min-w-0 flex-1"><p className="text-sm">{item.github?.github_login ?? `GitHub ${item.user_id}`}</p><p className="text-xs text-white/50">{new Date(item.created_at).toLocaleString()} ÃÂ· {item.requested_permissions.join(', ')}</p></div><button onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/requests`, 'POST', { requestId: item.id, decision: 'APPROVE' }))} className="bg-emerald-400 px-3 py-2 text-xs font-bold uppercase text-black">Aprobar</button><button onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/requests`, 'POST', { requestId: item.id, decision: 'REJECT' }))} className="border border-red-400/50 px-3 py-2 text-xs uppercase text-red-200">Rechazar</button></div>)}{requests.length === 0 && <p className="text-sm text-white/50">No hay solicitudes pendientes.</p>}</div></section>}

          <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Colaboradores activos</h3><div className="mt-4 space-y-3">{members.map((member) => <div key={member.user_id} className="flex flex-wrap items-center gap-3 border-t border-white/10 pt-3"><img src={member.profile?.github_avatar_url || '/sentinel-icon.png'} alt="" className="h-9 w-9 rounded-full"/><div className="min-w-0 flex-1"><p className="text-sm">{member.profile?.github_login ?? `GitHub ${member.user_id}`}</p><p className="text-xs text-white/50">{member.role} ÃÂ· {member.permissions.join(', ')}</p></div>{owner && <><details className="text-xs"><summary className="cursor-pointer">Permisos</summary><div className="mt-2 max-w-xs space-y-1">{ALL_PERMISSIONS.map((permission) => <label key={permission} className="flex gap-2"><input type="checkbox" checked={member.permissions.includes(permission)} onChange={(event) => { const next = event.target.checked ? [...member.permissions, permission] : member.permissions.filter((item) => item !== permission); void action(() => jsonRequest(`/api/groups/${selectedId}/members/${member.user_id}`, 'PATCH', { permissions: next })); }} />{permission}</label>)}</div></details><button onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/members/${member.user_id}`, 'DELETE'))} className="border border-red-400/50 px-3 py-2 text-xs uppercase text-red-200">Revocar</button></>}</div>)}</div></section>

          {owner && <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Permisos por repositorio</h3><p className="mt-1 text-xs text-white/60">Los permisos especÃÂ­ficos restringen el mÃÂ¡ximo permitido a nivel de grupo. Sin configuraciÃÂ³n explÃÂ­cita, el acceso al repositorio queda denegado.</p><div className="mt-4 grid gap-3 md:grid-cols-2"><label className="text-xs">Colaborador<select value={permissionMember} onChange={(event) => setPermissionMember(event.target.value)} className="mt-1 block w-full bg-neutral-900 p-2"><option value="">Selecciona miembro</option>{members.map((member) => <option key={member.user_id} value={member.user_id}>{member.profile?.github_login ?? member.user_id}</option>)}</select></label><label className="text-xs">Repositorio<select value={permissionRepository} onChange={(event) => setPermissionRepository(event.target.value)} className="mt-1 block w-full bg-neutral-900 p-2"><option value="">Selecciona repositorio</option>{repos.map((repo) => <option key={repo.id} value={repo.id}>{repo.github_full_name}</option>)}</select></label></div>{permissionMember && permissionRepository && <><p className="mt-3 text-xs text-emerald-200">Permisos mÃÂ¡ximos del grupo: {inheritedRepositoryPermissions.join(', ') || 'ninguno'}</p><div className="mt-3 grid gap-2 md:grid-cols-2">{['VIEW_REPOSITORY','VIEW_SCAN_RESULTS','START_SCANS','VIEW_ACTIVITY','USE_INTEGRATIONS'].map((permission) => { const parent = ({ VIEW_REPOSITORY: 'VIEW_REPOSITORIES', VIEW_SCAN_RESULTS: 'VIEW_RESULTS', START_SCANS: 'START_SCANS', VIEW_ACTIVITY: 'VIEW_ACTIVITY', USE_INTEGRATIONS: 'USE_INTEGRATIONS' } as Record<string,string>)[permission]; const capped = inheritedRepositoryPermissions.includes(parent); return <label key={permission} className={`flex gap-2 text-xs ${capped ? '' : 'text-white/40'}`}><input type="checkbox" disabled={!capped} checked={repositoryPermissions.includes(permission)} onChange={(event) => setRepositoryPermissions(event.target.checked ? [...repositoryPermissions, permission] : repositoryPermissions.filter((item) => item !== permission))}/>{permission} {capped ? '(disponible por grupo)' : '(restringido por grupo)'}</label>; })}</div><button disabled={busy} onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/members/${permissionMember}/repositories/${permissionRepository}/permissions`, 'PUT', { permissions: repositoryPermissions }))} className="mt-4 bg-emerald-400 px-4 py-2 text-xs font-bold uppercase text-black">Guardar permisos del repositorio</button></>}</section>}

          <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Integraciones</h3><p className="mt-1 text-xs text-white/60">La clave de grupo y la credencial individual se muestran una sola vez. La operaciÃÂ³n exige ambas.</p>{owner && <button onClick={() => void action(async () => { const result = await jsonRequest(`/api/groups/${selectedId}/credentials`, 'POST', { label: 'Group integration' }); setCredential(result.credential.token); })} className="mt-4 border border-white/30 px-4 py-2 text-xs uppercase">Crear clave de grupo</button>}<button onClick={() => void action(async () => { const result = await jsonRequest(`/api/groups/${selectedId}/member-credential`, 'POST', {}); setMemberCredential(result.credential.token); })} className="ml-2 mt-4 border border-white/30 px-4 py-2 text-xs uppercase">Crear mi credencial individual</button>{credential && <p className="mt-3 break-all bg-white/10 p-3 font-mono text-xs">Clave de grupo (mostrar ahora): {credential}</p>}{memberCredential && <p className="mt-3 break-all bg-white/10 p-3 font-mono text-xs">Credencial individual (mostrar ahora): {memberCredential}</p>}{owner && <div className="mt-4 space-y-2">{groupCredentials.map((key) => <div key={key.id} className="flex items-center gap-3 border-t border-white/10 pt-2 text-xs"><code>{key.key_prefix}Ã¢â¬Â¦</code><span className="flex-1">{key.label} ÃÂ· {key.revoked_at ? 'Revoked' : 'Active'}</span>{!key.revoked_at && <button onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/credentials/${key.id}`, 'DELETE'))} className="text-red-200 underline">Revoke</button>}</div>)}</div>}</section>

            <section className="border border-white/20 p-5"><h3 className="font-bold uppercase tracking-widest">Actividad</h3><div className="mt-4 grid gap-2 md:grid-cols-6"><select aria-label="Miembro" value={activityFilters.member} onChange={(event) => setActivityFilters({ ...activityFilters, member: event.target.value })} className="bg-neutral-900 p-2 text-xs"><option value="">Todos los miembros</option>{members.map((member) => <option key={member.user_id} value={member.user_id}>{member.profile?.github_login ?? member.user_id}</option>)}</select><select aria-label="Plataforma" value={activityFilters.platform} onChange={(event) => setActivityFilters({ ...activityFilters, platform: event.target.value })} className="bg-neutral-900 p-2 text-xs"><option value="">Todas las plataformas</option>{['CLOUD','CLI','ORACLE','AUDIT','SYSTEM'].map((value) => <option key={value}>{value}</option>)}</select><select aria-label="Repositorio" value={activityFilters.repository} onChange={(event) => setActivityFilters({ ...activityFilters, repository: event.target.value })} className="bg-neutral-900 p-2 text-xs"><option value="">Todos los repositorios</option>{(group.repositories as { repositories: Repo }[] | undefined)?.map((row) => <option key={row.repositories.id} value={row.repositories.id}>{row.repositories.github_full_name}</option>)}</select><input aria-label="Estado" value={activityFilters.status} onChange={(event) => setActivityFilters({ ...activityFilters, status: event.target.value })} placeholder="Estado" className="bg-white/10 p-2 text-xs"/><input aria-label="Buscar actividad" value={activityFilters.q} onChange={(event) => setActivityFilters({ ...activityFilters, q: event.target.value })} placeholder="Buscar evento" className="bg-white/10 p-2 text-xs"/><button onClick={() => void filterActivity().catch((cause) => setError(cause.message))} className="bg-emerald-400 px-3 text-xs font-bold uppercase text-black">Filtrar</button></div><div className="mt-4 space-y-3">{activity.map((event) => { const actor = event.actor as { github_avatar_url?: string; github_login?: string } | null | undefined; const meta = (event.metadata ?? {}) as Record<string, unknown>; const scan = scanDetails[String(event.scan_id ?? '')] as { status?: string; signals?: Array<Record<string, unknown>> } | undefined; const findings = typeof meta.findings === 'object' && meta.findings !== null ? (meta.findings as Record<string, unknown>) : null; return <article key={event.id} className="border-t border-white/10 pt-3"><div className="flex items-center justify-between gap-4"><div className="flex items-center gap-3"><img src={actor?.github_avatar_url || '/sentinel-icon.png'} alt="" className="h-8 w-8 rounded-full"/><div><p className="text-sm">{(event.event_type as string).replaceAll('_',' ')} {'\u2022'} {String(event.status ?? "")}</p><p className="text-xs text-white/50">{actor?.github_login ?? 'Sentinel'} {'\u2022'} {String(event.platform ?? "")} {'\u2022'} {String(event.provenance ?? "")} {'\u2022'} {new Date(String(String(event.created_at))).toLocaleString()}</p>{String(event.platform ?? "") === 'ORACLE' && meta.source === 'ORACLE_LOCAL' && <p className="mt-1 text-xs text-amber-200">Local Oracle scan {'\u2022'} client reported {'\u2022'} {String(meta.execution_id ?? 'run')} {'\u2022'} {String(meta.commit_sha ?? '')} {'\u2022'} {String(meta.duration_ms ?? 0)} ms {'\u2022'} quota {String(meta.quota ?? 'unknown')}</p>}{String(event.platform ?? "") === 'ORACLE' && findings && <p className="text-xs text-white/60">Findings reported: {Object.entries(findings).map(([severity, count]) => `${severity} ${String(count)}`).join(` ${'\u2022'} `)}</p>}{(String(event.scan_id ?? "") || event.event_type === 'REMOTE_MANIFEST_SCAN_COMPLETED') && <>{String(event.scan_id ?? "") && <p className="font-mono text-[10px] text-white/40">Scan {String(event.scan_id ?? "")}</p>}<button onClick={() => void loadScanDetails(event.id, String(event.scan_id ?? "") ?? event.id).catch((cause) => setError(cause.message))} className="mt-1 text-xs underline">Ver resultado</button>{scan && <div className="mt-2 text-xs"><p>{scan.status} {'\u2022'} {scan.signals?.length ?? 0} señales</p>{(scan.signals ?? []).slice(0, 10).map((signal, index) => <p key={`${String(signal.ruleId ?? '')}-${index}`} className="text-white/60">{String(signal.severity ?? 'UNSPECIFIED')} {'\u2022'} {String(signal.detector ?? signal.ruleId ?? 'Finding')}</p>)}</div>}</>}</div></div><div className="flex gap-1">{(['GREEN','AMBER','RED'] as const).map((reaction) => <button key={reaction} aria-label={reaction} onClick={() => void action(() => jsonRequest(`/api/groups/${selectedId}/activity`, 'PUT', { eventId: event.id, reaction }))} className="border border-white/20 px-2 py-1 text-xs">{reaction === 'GREEN' ? '??' : reaction === 'AMBER' ? '??' : '??'}</button>)}</div></div></article>; })}</div>{activityCursor && <button onClick={() => { const query = new URLSearchParams({ cursor: activityCursor, ...activityFilters }); void jsonRequest(`/api/groups/${selectedId}/activity?${query.toString()}`).then((result) => { setActivity((current) => [...current, ...(result.events ?? [])]); setActivityCursor(result.nextCursor ?? null); }).catch((cause) => setError(cause.message)); }} className="mt-4 border border-white/30 px-4 py-2 text-xs uppercase">Cargar anteriores</button>}</section>
        </section> : <div className="border border-white/20 p-8 text-sm text-white/60">Crea un grupo o selecciona uno para administrarlo.</div>}
      </div>
    </div>
  </main>;
}



