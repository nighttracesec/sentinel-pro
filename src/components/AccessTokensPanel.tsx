'use client';

import React, { useEffect, useState } from 'react';

interface TokenListItem {
  id: string;
  label: string | null;
  scopes: string[];
  expiresAt: number;
  createdAt: number;
  lastUsedAt: number | null;
}

const SCOPE_LABELS: Record<string, string> = {
  consumer: 'Todo (CLI + Oracle + scans)',
  scan: 'Escaneo remoto de manifests',
  lookup: 'Consulta de intelligence',
  contribute: 'Contribuir intelligence',
  oracle: 'Integración Oracle (merge authority)',
};

const EXPIRY_CHOICES = [30, 90, 180, 365];

const LABEL_PATTERN = /^[A-Za-z0-9_-]+$/;

function fmtDate(ts: number): string {
  return new Date(ts).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
}

export default function AccessTokensPanel() {
  const [tokens, setTokens] = useState<TokenListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [label, setLabel] = useState('');
  const [scopes, setScopes] = useState<string[]>(['consumer']);
  const [expiresInDays, setExpiresInDays] = useState(90);
  const [busy, setBusy] = useState(false);
  const [createdRaw, setCreatedRaw] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await fetch('/api/access/tokens', { headers: { 'X-Sentinel-CSRF': '1' } });
      if (!res.ok) {
        setError('No se pudieron cargar los tokens.');
        return;
      }
      const data = await res.json();
      setTokens(data.tokens ?? []);
      setError(null);
    } catch {
      setError('Error de red al cargar tokens.');
    }
  };

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, []);

  const toggleScope = (scope: string) => {
    setScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]));
  };

  const create = async () => {
    setBusy(true);
    setCreatedRaw(null);
    setCopied(false);
    setCopyError(null);
    setError(null);
    try {
      const res = await fetch('/api/access/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Sentinel-CSRF': '1' },
        body: JSON.stringify({ label, scopes, expiresInDays }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setError(data.error || 'No se pudo crear el token.');
        return;
      }
      const created = await res.json();
      setCreatedRaw(created.token);
      setLabel('');
      setScopes(['consumer']);
      setExpiresInDays(90);
      await load();
    } catch {
      setError('Error de red al crear token.');
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: string, name: string) => {
    if (!confirm(`Revocar token "${name}"?\nLos dispositivos conectados perderán acceso.`)) return;
    try {
      const res = await fetch(`/api/access/tokens/${id}`, {
        method: 'DELETE',
        headers: { 'X-Sentinel-CSRF': '1' },
      });
      if (!res.ok) {
        setError('No se pudo revocar el token.');
        return;
      }
      await load();
    } catch {
      setError('Error de red al revocar token.');
    }
  };

  return (
    <section className="border border-black p-8">
      <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-400 mb-1">
        Conectar CLI y Oracle Star
      </h2>
      <p className="text-[11px] text-gray-500 mb-6">
        Crea un token para autenticar <span className="font-mono">sentinel-cli</span> o{' '}
        <span className="font-mono">sentinel-hub</span> contra tu suscripción. El token se ve una sola vez;
        sí se filtra, revócalo aquí. Cada token tiene un alcance mínimo: si se comparte, no da más de
        lo que elegiste.
      </p>

      <div className="space-y-4 mb-8">
        <div>
          <label className="text-[10px] font-bold uppercase tracking-[0.2em] text-gray-500 block mb-1">
            Etiqueta (ej. laptop-dev, CI / GitHub Actions)
          </label>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="laptop_dev"
            maxLength={80}
            className="w-full border border-black px-3 py-2 text-xs font-mono focus:outline-none"
          />
          <p className="text-[10px] text-gray-500 font-mono mt-1">
            {label.trim().length === 0
              ? 'Requerido. Solo letras, digitos, guion y guion bajo.'
              : LABEL_PATTERN.test(label.trim())
                ? 'OK'
                : 'Sin espacios. Solo letras, digitos, guion y guion bajo.'}
          </p>
        </div>

        <div>
          <span className="text-[10px] font-bold uppercase tracking-[0.2em] text-gray-500 block mb-2">
            Alcance (menos es mejor)
          </span>
          <div className="space-y-1.5">
            {Object.entries(SCOPE_LABELS).map(([scope, desc]) => (
              <label key={scope} className="flex items-start gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={scopes.includes(scope)}
                  onChange={() => toggleScope(scope)}
                  className="mt-0.5 accent-black"
                />
                <span className="font-mono">{scope}</span>
                <span className="text-gray-500">{desc}</span>
              </label>
            ))}
          </div>
        </div>

        <div>
          <label className="text-[10px] font-bold uppercase tracking-[0.2em] text-gray-500 block mb-1">
            Expira en
          </label>
          <div className="flex gap-2">
            {EXPIRY_CHOICES.map((d) => (
              <button
                key={d}
                onClick={() => setExpiresInDays(d)}
                className={`px-3 py-1.5 text-[11px] font-mono border transition-colors ${
                  expiresInDays === d
                    ? 'bg-black text-white border-black'
                    : 'border-black text-black hover:bg-gray-100'
                }`}
              >
                {d}d
              </button>
            ))}
          </div>
        </div>

        <button
          onClick={create}
          disabled={busy || !scopes.length || !LABEL_PATTERN.test(label.trim())}
          className="bg-black text-white px-6 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 disabled:opacity-40 transition-all"
        >
          {busy ? 'Creando...' : 'Crear token'}
        </button>
      </div>

      {createdRaw && (
        <div className="border border-green-500 bg-green-50 p-4 mb-6">
          <p className="text-[10px] font-bold uppercase tracking-[0.2em] text-green-700 mb-1">
            Token creado — cópialo ahora, no se mostrará otra vez
          </p>
          <div className="flex items-start justify-between gap-2">
            <code className="text-xs font-mono break-all">{createdRaw}</code>
            <button
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(createdRaw);
                  setCopyError(null);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 2000);
                } catch {
                  setCopied(false);
                  setCopyError('No se pudo copiar al portapapeles. Seleccioná el token y copialo a mano.');
                }
              }}
              className="text-[10px] font-mono text-green-700 hover:text-green-900 shrink-0 w-16 text-center"
            >
              {copied ? 'copiado' : 'copiar'}
            </button>
          </div>
          {copyError && (
            <p className="text-[10px] font-mono text-red-600 mt-2">{copyError}</p>
          )}
        </div>
      )}

      {error && (
        <div className="border border-red-400 bg-red-50 p-3 text-xs font-mono text-red-700 mb-6">
          {error}
        </div>
      )}

      <div>
        <span className="text-[10px] font-bold uppercase tracking-[0.2em] text-gray-500 block mb-3">
          Tokens activos
        </span>
        {tokens === null ? (
          <p className="text-xs text-gray-400">Cargando...</p>
        ) : tokens.length === 0 ? (
          <p className="text-xs text-gray-500">Todavía no tienes tokens. Crea uno arriba y usa:</p>
        ) : (
          <div className="divide-y divide-gray-200 border border-gray-200">
            {tokens.map((t) => (
              <div key={t.id} className="px-4 py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-mono truncate">{t.label ?? 'sin etiqueta'}</p>
                  <p className="text-[10px] text-gray-500 font-mono">
                    {t.scopes.join(', ')} · expira {fmtDate(t.expiresAt)} · creado {fmtDate(t.createdAt)}
                    {t.lastUsedAt ? ` · última vez ${fmtDate(t.lastUsedAt)}` : ' · sin uso'}
                  </p>
                </div>
                <button
                  onClick={() => revoke(t.id, t.label ?? t.id)}
                  className="text-[10px] font-mono text-red-600 hover:text-red-800 shrink-0 uppercase tracking-widest"
                >
                  revocar
                </button>
              </div>
            ))}
          </div>
        )}
        <p className="text-[11px] text-gray-500 mt-3">
          En tu máquina: <span className="font-mono">sentinel-cli login</span> y pega el token; para Oracle,
          configúralo en <span className="font-mono">config.json</span> (SENTINEL_CLOUD_URL / SENTINEL_CLOUD_API_TOKEN).
        </p>
      </div>
    </section>
  );
}