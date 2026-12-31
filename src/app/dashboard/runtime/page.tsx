'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { createClient } from '@/utils/supabase/client';
import { getCapabilities } from '@/utils/planFeatures';
import RuntimeFleetPanel from '@/components/admin/RuntimeFleetPanel';

export default function RuntimeConsolePage() {
  const [tier, setTier] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [loading, setLoading] = useState(true);
  const supabase = createClient();
  const router = useRouter();

  useEffect(() => {
    const init = async () => {
      const { data: { user } } = await supabase.auth.getUser();
      if (!user) { router.replace('/'); return; }

      const [profileRes, adminRes] = await Promise.all([
        supabase.from('profiles').select('tier').eq('id', user.id).single(),
        fetch('/api/auth/status').then(r => r.json()).catch(() => ({})),
      ]);

      const profileData = profileRes.data as { tier?: string } | null;
      setTier(profileData?.tier ?? null);
      if (adminRes?.isAdmin) setIsAdmin(true);
      setLoading(false);
    };
    init();
  }, [supabase, router]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#0c0d10] text-zinc-100 flex items-center justify-center font-mono">
        <div className="flex flex-col items-center gap-4">
          <div className="w-8 h-8 border-2 border-emerald-400 border-t-transparent animate-spin rounded-full"></div>
          <div className="text-[11px] font-bold uppercase tracking-[0.4em] text-emerald-400 animate-pulse">
            CONNECTING_TO_RUNTIME_MESH...
          </div>
        </div>
      </div>
    );
  }

  const capabilities = getCapabilities(tier);

  if (!isAdmin && !capabilities.runtimeFleetEnabled) {
    return (
      <div className="min-h-screen bg-[#0c0d10] text-zinc-100 flex flex-col items-center justify-center gap-8 p-12 font-mono">
        <div className="text-center space-y-4 max-w-lg border border-zinc-800 bg-[#12141a] p-8 shadow-[8px_8px_0px_0px_rgba(0,0,0,0.5)]">
          <div className="text-[10px] font-black uppercase tracking-[0.4em] text-amber-400 border border-amber-500/40 bg-amber-500/10 inline-block px-3 py-1">
            ACCESS_RESTRICTED // SIGN_IN_REQUIRED
          </div>
          <h1 className="text-3xl font-black uppercase tracking-tighter italic text-white">
            Runtime Fleet Console
          </h1>
          <p className="text-[11px] text-zinc-400 uppercase tracking-widest leading-relaxed">
            Sentinel Runtime collection and evidence submission are free. A requested Cloud evidence analysis consumes one API pulse; host response remains operator-controlled. Host limits depend on your plan.
          </p>
          <div className="flex justify-center gap-4 pt-4">
            <button
              onClick={() => router.push('/dashboard')}
              className="border border-zinc-700 text-zinc-300 px-6 py-3 text-[10px] font-black uppercase tracking-widest hover:border-white hover:text-white transition-all"
            >
              ← Back to Dashboard
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#0c0d10] text-zinc-100 font-mono">
      {/* Tactical Top Command Header */}
      <header className="border-b border-zinc-800 bg-[#090a0d] px-8 py-4 sticky top-0 z-30 flex items-center justify-between">
        <div className="flex items-center gap-4">
          <button
            onClick={() => router.push('/dashboard')}
            className="text-zinc-400 hover:text-white text-[11px] font-bold uppercase tracking-widest transition-colors flex items-center gap-2"
          >
            ← <span className="underline decoration-zinc-700 underline-offset-4">Dashboard</span>
          </button>
          <span className="text-zinc-700">/</span>
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping"></span>
            <span className="text-[12px] font-black uppercase tracking-wider text-white">
              Runtime Security Operations Console
            </span>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-emerald-400 text-[10px] font-bold uppercase tracking-widest">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
            RUNTIME_FLEET
          </div>
          <div className="text-[10px] text-zinc-500 uppercase tracking-widest hidden sm:block">
            COLLECTION: <span className="text-zinc-300 font-bold">LOCAL_DETECTION + EVIDENCE_RECEIPT</span>
          </div>
        </div>
      </header>

      {/* Main Container */}
      <main className="mx-auto w-full max-w-none space-y-8 px-4 py-6 lg:px-6 xl:px-8">
        <RuntimeFleetPanel />
      </main>
    </div>
  );
}
