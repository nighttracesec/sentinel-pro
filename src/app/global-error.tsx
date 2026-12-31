'use client';

import React, { useEffect } from 'react';
import Link from 'next/link';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset?: () => void;
}) {
  useEffect(() => {
    console.error('[Sentinel GlobalError Caught]:', error);
  }, [error]);

  return (
    <html lang="es">
      <body className="min-h-screen bg-neutral-950 text-white font-mono antialiased p-6 flex items-center justify-center selection:bg-red-500 selection:text-white">
        <div className="w-full max-w-2xl border-2 border-red-500/40 bg-black/80 backdrop-blur-md p-8 md:p-12 shadow-[0_0_60px_rgba(239,68,68,0.25)] relative overflow-hidden">
          <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-red-600 via-amber-500 to-red-600" />
          
          <div className="flex items-center gap-3 mb-6">
            <span className="inline-block w-3 h-3 bg-red-500 animate-ping rounded-full" />
            <span className="text-[11px] font-bold tracking-[0.3em] uppercase text-red-400">
              FATAL_SYSTEM_EXCEPTION // SEC_LVL_0
            </span>
          </div>

          <h1 className="text-3xl md:text-4xl font-extrabold uppercase italic tracking-tighter mb-4 text-white">
            Error Inesperado del Sistema
          </h1>

          <p className="text-neutral-400 text-xs md:text-sm leading-relaxed mb-6 font-sans">
            La operación solicitada encontró una condición no recuperable o el nodo solicitado no está disponible.
          </p>

          <div className="bg-neutral-900/90 border border-neutral-800 p-4 rounded mb-8 font-mono text-[11px] text-red-300 break-all leading-normal">
            <span className="text-neutral-500 select-none mr-2">$ ERR_TRACE:</span>
            {error.message || 'Error no especificado / Internal Server Error'}
            {error.digest && (
              <div className="mt-2 text-neutral-500 text-[10px]">
                DIGEST_ID: <span className="text-neutral-300">{error.digest}</span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap gap-4 items-center">
            {reset && (
              <button
                onClick={() => reset()}
                className="bg-red-600 hover:bg-red-500 text-white font-bold text-xs uppercase px-6 py-3 tracking-widest transition-all shadow-[4px_4px_0px_0px_rgba(0,0,0,1)] active:translate-x-0.5 active:translate-y-0.5"
              >
                🔄 Reintentar
              </button>
            )}
            <Link
              href="/dashboard"
              className="border border-neutral-700 hover:border-white text-white font-bold text-xs uppercase px-6 py-3 tracking-widest transition-all hover:bg-white hover:text-black"
            >
              ← Volver al Dashboard
            </Link>
            <button
              onClick={() => window.location.reload()}
              className="text-neutral-500 hover:text-neutral-300 text-xs uppercase tracking-widest underline ml-auto"
            >
              Recargar Página
            </button>
          </div>
        </div>
      </body>
    </html>
  );
}
