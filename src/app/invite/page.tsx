'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';

type AccessRequest = { id: string; status: string; created_at: string; decided_at: string | null; collaboration_groups?: { name: string } | null };

export default function InvitePage() {
  const [url, setUrl] = useState('');
  const [message, setMessage] = useState('');
  const [requests, setRequests] = useState<AccessRequest[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const params = new URL(window.location.href).searchParams;
    const fromLink = params.get('token');
    const initial = fromLink ? `${window.location.origin}/invite?token=${encodeURIComponent(fromLink)}` : params.get('url') ?? '';
    const timer = window.setTimeout(() => setUrl(initial), 0);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (!requests.some((item) => item.status === 'PENDING')) return;
    const timer = window.setInterval(() => { void loadRequests(); }, 15000);
    return () => window.clearInterval(timer);
  }, [requests]);

  async function submit() {
    setBusy(true); setMessage('');
    try {
      const response = await fetch('/api/group-invitations/request', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ invitationUrl: url }) });
      const body = await response.json();
      if (response.status === 401) {
        const next = `/invite?token=${encodeURIComponent(new URL(url).searchParams.get('token') ?? '')}`;
        window.location.assign(`/api/auth/login?next=${encodeURIComponent(next)}`);
        return;
      }
      setMessage(response.ok ? `Solicitud ${body.status === 'PENDING' ? 'enviada' : 'registrada'}: ${body.request_id}` : body.error ?? 'No se pudo enviar la solicitud.');
      if (response.ok) await loadRequests();
    } catch { setMessage('La URL de invitación no es válida.'); }
    finally { setBusy(false); }
  }

  async function loadRequests() {
    setBusy(true);
    try {
      const response = await fetch('/api/group-invitations/request', { cache: 'no-store' });
      if (response.status === 401) { setMessage('Inicia sesión para consultar tus solicitudes.'); return; }
      const body = await response.json();
      if (response.ok) setRequests(body.requests ?? []);
      else setMessage(body.error ?? 'No se pudo consultar el estado.');
    } catch { setMessage('No se pudo consultar el estado.'); }
    finally { setBusy(false); }
  }

  return <main className="min-h-screen bg-neutral-950 text-white px-6 py-20">
    <section className="mx-auto max-w-xl border border-white/20 p-8">
      <p className="font-mono text-xs uppercase tracking-[0.3em] text-emerald-400">Sentinel Cloud · Collaborate</p>
      <h1 className="mt-4 text-3xl font-bold">¿Te han invitado a colaborar?</h1>
      <p className="mt-3 text-sm text-white/70">Pega el enlace oficial. Enviar una solicitud no concede acceso; el propietario del grupo debe aprobarla.</p>
      <label className="mt-8 block text-xs uppercase tracking-widest" htmlFor="invite-url">URL de invitación</label>
      <input id="invite-url" type="url" value={url} onChange={(event) => setUrl(event.target.value)} className="mt-2 w-full border border-white/30 bg-transparent p-3 text-sm" placeholder="https://…/invite?token=…" autoComplete="url" />
      <div className="mt-4 flex flex-wrap gap-3">
        <button disabled={busy || !url} onClick={submit} className="bg-emerald-400 px-4 py-3 text-xs font-bold uppercase text-black disabled:opacity-50">Continuar y solicitar acceso</button>
        <button disabled={busy} onClick={loadRequests} className="border border-white/30 px-4 py-3 text-xs uppercase disabled:opacity-50">Consultar estado</button>
      </div>
      {message && <p role="status" className="mt-4 break-words text-sm text-emerald-200">{message}</p>}
      {requests.length > 0 && <ul className="mt-6 space-y-3 border-t border-white/20 pt-4">{requests.map((item) => <li key={item.id} className="text-sm">{item.collaboration_groups?.name ?? 'Grupo'} · <strong>{item.status}</strong><span className="ml-2 text-xs text-white/50">{new Date(item.created_at).toLocaleString()}</span></li>)}</ul>}
      <Link href="/" className="mt-8 inline-block text-xs uppercase text-white/60 underline">Volver a Sentinel Cloud</Link>
    </section>
  </main>;
}
