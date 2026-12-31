'use client';

import React, { useEffect, useState } from 'react';
import { createClient } from '@/utils/supabase/client';
import { User } from '@supabase/supabase-js';
import RepoDetailView from '@/components/RepoDetailView';
import { useParams, useRouter } from 'next/navigation';
import Link from 'next/link';

export default function RepoPage() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const supabase = createClient();
  const params = useParams();
  const router = useRouter();
  const repoId = (params?.id as string) || '';

  useEffect(() => {
    let isMounted = true;

    const checkUser = async () => {
      try {
        const { data: { user: currentUser } } = await supabase.auth.getUser();
        if (isMounted) {
          setUser(currentUser);
          setLoading(false);
        }
      } catch (err) {
        console.error('[RepoPage] Auth check failed:', err);
        if (isMounted) setLoading(false);
      }
    };
    checkUser();

    const { data: { subscription } } = supabase.auth.onAuthStateChange((_event, session) => {
      if (isMounted) {
        setUser(session?.user ?? null);
        setLoading(false);
      }
    });

    return () => {
      isMounted = false;
      subscription.unsubscribe();
    };
  }, [supabase]);

  if (loading) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]">
        <div className="flex flex-col items-center gap-4">
           <div className="w-12 h-[2px] bg-black animate-pulse"></div>
           <span>Authenticating_Elite_Operator...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8 text-center">
        <h1 className="text-2xl font-bold uppercase mb-4 tracking-tighter">Authentication Required</h1>
        <p className="text-gray-500 mb-8 uppercase text-[10px] tracking-widest">You must be logged in to access this repository node.</p>
        <Link href="/api/auth/login" className="bg-black text-white px-8 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 transition-all">
          Authorize Session
        </Link>
      </div>
    );
  }

  if (!repoId) {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8 text-center">
        <h1 className="text-2xl font-bold uppercase mb-4 tracking-tighter">Invalid Node ID</h1>
        <p className="text-gray-500 mb-8 uppercase text-[10px] tracking-widest">No valid repository identifier was provided.</p>
        <Link href="/dashboard" className="bg-black text-white px-8 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 transition-all">
          Return to Dashboard
        </Link>
      </div>
    );
  }

  return <RepoDetailView user={user} repoId={repoId} />;
}
