/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
// Guest permissions: READ-ONLY
// - View repo metadata (name, owner)
// - View recent scan jobs (up to 10)
// - View findings per job (up to 5)
// - NO write access (no scan triggers, no feedback, no settings)
// - NO access to other repos

'use client';

import React, { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { createClient } from '@/utils/supabase/client';
import { User } from '@supabase/supabase-js';

type PageState = 'loading' | 'unauthenticated' | 'password_form' | 'blocked' | 'error';

interface AccessInfo {
  repo: { github_full_name: string | null };
  owner: string;
  requiresPassword: boolean;
}

interface VerifyResponse {
  success: boolean;
  guestToken: string;
  repoId: string;
}

interface VerifyError {
  error: string;
  remaining?: number;
  lockedUntil?: string;
}

export default function GuestAccessPage() {
  const params = useParams();
  const router = useRouter();
  const token = params.token as string;
  const supabase = createClient();

  const [user, setUser] = useState<User | null>(null);
  const [pageState, setPageState] = useState<PageState>('loading');
  const [accessInfo, setAccessInfo] = useState<AccessInfo | null>(null);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [remainingAttempts, setRemainingAttempts] = useState<number | null>(null);
  const [lockedUntil, setLockedUntil] = useState<string | null>(null);
  const [is404, setIs404] = useState(false);
  const [isExpired, setIsExpired] = useState(false);

  useEffect(() => {
    const init = async () => {
      const { data: { session } } = await supabase.auth.getSession();
      const currentUser = session?.user ?? null;

      if (!currentUser) {
        setPageState('unauthenticated');
        setUser(null);
        return;
      }

      setUser(currentUser);

      try {
        const res = await fetch(`/api/access/${token}`);
        if (res.status === 404) {
          setIs404(true);
          setPageState('error');
          return;
        }
        if (res.status === 403) {
          setIsExpired(true);
          setPageState('error');
          return;
        }
        if (!res.ok) {
          setErrorMessage('Error al verificar el enlace.');
          setPageState('error');
          return;
        }

        const data: AccessInfo = await res.json();
        setAccessInfo(data);
        setPageState('password_form');
      } catch {
        setErrorMessage('Error de conexión.');
        setPageState('error');
      }
    };

    init();
  }, [token, supabase]);

  const handleGitHubLogin = async () => {
    await supabase.auth.signInWithOAuth({
      provider: 'github',
      options: { redirectTo: window.location.href, scopes: 'repo read:user' },
    });
  };

  const handleSubmitPassword = async () => {
    if (!password.trim()) return;
    setErrorMessage('');
    setRemainingAttempts(null);
    setLockedUntil(null);

    try {
      const res = await fetch(`/api/access/${token}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          password,
          guestUserId: user!.id,
          guestName: user!.user_metadata?.full_name || user!.email,
          guestAvatar: user!.user_metadata?.avatar_url,
        }),
      });

      if (res.status === 200) {
        const data: VerifyResponse = await res.json();
        router.push(`/guest/${token}/repo/${data.repoId}`);
        return;
      }

      if (res.status === 401) {
        const err: VerifyError = await res.json();
        setErrorMessage(`Contraseña incorrecta. Te quedan ${err.remaining ?? 0} intentos.`);
        setRemainingAttempts(err.remaining ?? 0);
        return;
      }

      if (res.status === 429) {
        const err: VerifyError = await res.json();
        const until = err.lockedUntil
          ? new Date(err.lockedUntil).toLocaleString('es-ES')
          : 'más tarde';
        setErrorMessage(`Demasiados intentos. Bloqueado hasta ${until}.`);
        setLockedUntil(err.lockedUntil ?? null);
        setPageState('blocked');
        return;
      }

      if (res.status === 404 || res.status === 403) {
        setErrorMessage('Enlace no válido o eliminado.');
        setPageState('error');
        return;
      }

      setErrorMessage('Error inesperado. Intenta de nuevo.');
    } catch {
      setErrorMessage('Error de conexión.');
    }
  };

  if (pageState === 'loading') {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]">
        <div className="flex flex-col items-center gap-4">
          <div className="w-12 h-[2px] bg-black animate-pulse"></div>
          <span>Verificando_Acceso...</span>
        </div>
      </div>
    );
  }

  if (pageState === 'unauthenticated') {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8">
        <div className="max-w-md text-center space-y-8">
          <div className="text-6xl">🔗</div>
          <h1 className="text-3xl font-bold uppercase tracking-tighter italic">Acceso Compartido</h1>
          <p className="text-gray-500 text-[10px] uppercase tracking-widest">
            Debes iniciar sesión con GitHub para acceder a este repositorio.
          </p>
          <button
            onClick={handleGitHubLogin}
            className="bg-black text-white border border-black px-10 py-4 text-[10px] font-bold uppercase tracking-widest hover:bg-white hover:text-black transition-all italic shadow-[6px_6px_0px_0px_rgba(0,0,0,0.1)]"
          >
            Login with GitHub
          </button>
        </div>
      </div>
    );
  }

  if (pageState === 'error') {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8">
        <div className="max-w-md text-center space-y-6">
          <div className="text-6xl">{is404 || isExpired ? '🔗' : '⚠️'}</div>
          <h1 className="text-2xl font-bold uppercase tracking-tighter italic">Acceso Compartido</h1>
          <p className="text-gray-500 text-[10px] uppercase tracking-widest">
            {is404 ? 'Enlace no válido o eliminado' : isExpired ? 'Este enlace ha expirado' : errorMessage}
          </p>
        </div>
      </div>
    );
  }

  if (pageState === 'blocked') {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8">
        <div className="max-w-md text-center space-y-6">
          <div className="text-6xl">🔒</div>
          <h1 className="text-2xl font-bold uppercase tracking-tighter italic">Acceso Bloqueado</h1>
          <p className="text-red-600 text-[10px] uppercase tracking-widest font-bold">
            Demasiados intentos. Espera 6 horas.
          </p>
        </div>
      </div>
    );
  }

  const repoName = accessInfo?.repo?.github_full_name ?? 'Repositorio';

  return (
    <div className="min-h-screen bg-white text-black font-mono p-8 selection:bg-black selection:text-white">
      <div className="max-w-md mx-auto mt-24 space-y-10">
        <div className="text-center space-y-4">
          <div className="text-4xl">🔗</div>
          <h1 className="text-3xl font-bold uppercase tracking-tighter italic">Acceso Compartido</h1>
          <p className="text-gray-400 text-[9px] uppercase tracking-widest font-bold">{repoName}</p>
        </div>

        <div className="border border-black p-8 space-y-6">
          <p className="text-[10px] text-gray-500 uppercase tracking-widest font-bold text-center">
            Ingresa la contraseña proporcionada por el dueño del repositorio
          </p>

          <div className="relative">
            <input
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') handleSubmitPassword(); }}
              placeholder="Contraseña"
              className="w-full border border-black px-4 py-3 text-[12px] font-mono uppercase tracking-wider outline-none focus:ring-2 focus:ring-black bg-transparent"
            />
            <button
              type="button"
              onClick={() => setShowPassword(!showPassword)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-[10px] text-gray-400 uppercase font-bold tracking-widest hover:text-black transition-colors"
            >
              {showPassword ? 'Ocultar' : 'Ver'}
            </button>
          </div>

          {errorMessage && (
            <p className="text-red-600 text-[9px] uppercase tracking-widest font-bold text-center">{errorMessage}</p>
          )}

          <button
            onClick={handleSubmitPassword}
            disabled={!password.trim()}
            className="w-full bg-black text-white border border-black px-6 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-white hover:text-black transition-all italic disabled:opacity-30 disabled:cursor-not-allowed"
          >
            Ingresar
          </button>
        </div>
      </div>
    </div>
  );
}
