'use client';

import React, { useEffect, useState } from 'react';
import { createClient } from '@/utils/supabase/client';
import Dashboard from '@/components/Dashboard';
import EventHistoryPanel from '@/components/EventHistoryPanel';
import { User } from '@supabase/supabase-js';
import Link from 'next/link';

export default function DashboardPage() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const supabase = createClient();

  useEffect(() => {
    const checkUser = async () => {
      const { data: { user: currentUser } } = await supabase.auth.getUser();
      setUser(currentUser);
      setLoading(false);
    };
    checkUser();

    const { data: { subscription } } = supabase.auth.onAuthStateChange((_event, session) => {
      setUser(session?.user ?? null);
      setLoading(false);
    });

    return () => subscription.unsubscribe();
  }, [supabase]);

  if (loading) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]">
        <div className="flex flex-col items-center gap-4">
           <div className="w-12 h-[2px] bg-black animate-pulse"></div>
           <span>Loading_Dashboard_Session...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8 text-center">
        <h1 className="text-2xl font-bold uppercase mb-4 tracking-tighter">Authentication Required</h1>
        <p className="text-gray-500 mb-8 uppercase text-[10px] tracking-widest">You must be logged in to access the Sentinel Dashboard.</p>
        <Link href="/api/auth/login" className="bg-black text-white px-8 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 transition-all">
          Authorize Session
        </Link>
      </div>
    );
  }

  return (
    <>
      <Dashboard user={user} />
      <div className="mx-auto max-w-7xl px-4 pb-12">
        <EventHistoryPanel />
      </div>
    </>
  );
}
