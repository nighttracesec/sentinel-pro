'use client';

import React, { Suspense, useEffect } from 'react';
import Link from 'next/link';
import { useSearchParams, useRouter } from 'next/navigation';
import { createClient } from '@/utils/supabase/client';

const ERROR_MESSAGES: Record<string, string> = {
  auth_code_exchange_failed: 'Error al completar la autenticación. Intenta de nuevo.',
  session_not_found: 'Sesión no encontrada. Inicia sesión nuevamente.',
  missing_code: 'Falta el código de autenticación.',
};

function LoginForm() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const supabase = createClient();
  const errParam = searchParams.get('error');
  const error = errParam ? (ERROR_MESSAGES[errParam] || 'Error de autenticación.') : null;

  useEffect(() => {
    supabase.auth.getSession().then(({ data: { session } }) => {
      if (session) router.push('/dashboard');
    });
  }, [supabase, router]);

  const handleLogin = async () => {
    await supabase.auth.signInWithOAuth({
      provider: 'github',
      options: { redirectTo: `${window.location.origin}/auth/callback`, scopes: 'repo read:user' },
    });
  };

  return (
    <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8">
      <div className="max-w-md text-center space-y-8">
        <div className="text-6xl">{error ? '⚠️' : '🔐'}</div>
        <h1 className="text-3xl font-bold uppercase tracking-tighter italic">
          {error ? 'Error de Autenticación' : 'Iniciar Sesión'}
        </h1>
        {error && (
          <p className="text-red-600 text-[10px] uppercase tracking-widest font-bold">{error}</p>
        )}
        <button
          onClick={handleLogin}
          className="bg-black text-white border border-black px-10 py-4 text-[10px] font-bold uppercase tracking-widest hover:bg-white hover:text-black transition-all italic"
        >
          Login with GitHub
        </button>
        <Link href="/" className="block text-[10px] text-gray-400 uppercase tracking-widest hover:text-black transition-colors">
          ← Volver al inicio
        </Link>
      </div>
    </div>
  );
}

export default function AuthLoginPage() {
  return (
    <Suspense fallback={
      <div className="min-h-screen bg-white flex items-center justify-center font-mono">
        <div className="w-12 h-[2px] bg-black animate-pulse"></div>
      </div>
    }>
      <LoginForm />
    </Suspense>
  );
}
