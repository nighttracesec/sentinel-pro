'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { User } from '@supabase/supabase-js';
import { createClient } from '@/utils/supabase/client';
import SecurityContractPanel from '@/components/SecurityContractPanel';
import AIPatternSettings from '@/components/AIPatternSettings';
import AccessTokensPanel from '@/components/AccessTokensPanel';

export default function SettingsPage() {
  const supabase = createClient();
  const router = useRouter();
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    supabase.auth.getSession().then(({ data: { session } }) => {
      if (!session) { router.push('/'); return; }
      setUser(session.user);
      setLoading(false);
    });
  }, [supabase, router]);

  const handleDeleteAccount = async () => {
    // The API requires a POST whose body echoes the caller's own address. This
    // button used to issue a bodyless DELETE, which matched no method and sent
    // no confirmation, so account deletion could never succeed from here.
    // Prompt for the address rather than auto-confirming it: the confirmation
    // exists to prove the user read what they are destroying, and echoing the
    // session email back for them defeats that entirely.
    const typed = window.prompt(
      `This permanently deletes your account and all its data.\n\nType your email to confirm:\n${user?.email ?? ''}`,
    );
    if (typed === null) return;
    if (typed.trim().toLowerCase() !== (user?.email ?? '').trim().toLowerCase()) {
      alert('Email does not match. Account was not deleted.');
      return;
    }

    try {
      const res = await fetch('/api/account/delete', {
        method: 'POST',
        headers: { 'X-Sentinel-CSRF': '1', 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmationEmail: typed.trim() }),
      });
      if (res.ok) {
        await supabase.auth.signOut();
        router.push('/');
      } else {
        const data = await res.json().catch(() => ({}));
        alert(data.error || 'Failed to delete account');
      }
    } catch {
      alert('Network error. Please try again.');
    }
  };

  if (loading) return (
    <div className="min-h-screen bg-white flex items-center justify-center font-mono">
      <div className="w-12 h-[2px] bg-black animate-pulse"></div>
    </div>
  );

  return (
    <div className="min-h-screen bg-white text-black font-mono p-8">
      <h1 className="text-4xl font-bold uppercase tracking-tighter italic mb-12">Settings</h1>
      <div className="max-w-2xl space-y-10">
        <section className="border border-black p-8">
          <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-400 mb-6">Account</h2>
          <p className="text-[11px] mb-2">Email: {user?.email}</p>
          <p className="text-[11px] mb-6">ID: {user?.id}</p>
        </section>
        <section>
          <SecurityContractPanel />
        </section>
        <section>
          <AccessTokensPanel />
        </section>
        <section>
          <AIPatternSettings />
        </section>
        <section className="border border-red-200 p-8">
          <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-red-500 mb-6">Danger Zone</h2>
          <button onClick={handleDeleteAccount} className="bg-red-600 text-white px-6 py-3 text-[10px] font-bold uppercase tracking-widest hover:bg-red-700 transition-all">
            Delete Account
          </button>
        </section>
      </div>
    </div>
  );
}
