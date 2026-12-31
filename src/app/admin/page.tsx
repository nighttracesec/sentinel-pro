'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import RuntimeFleetPanel from '@/components/admin/RuntimeFleetPanel';

interface Stats {
  totalUsers: number;
  byPlan: Record<string, number>;
  activeSubscriptions: number;
  delinquent: number;
  dailySignups: Record<string, number>;
}

interface UserProfile {
  id: string;
  email: string | null;
  username: string | null;
  tier: string;
  subscription_start: string | null;
  subscription_end: string | null;
  scheduled_tier: string | null;
  paypal_subscription_id: string | null;
  created_at: string | null;
}

interface AuditEntry {
  id: string;
  user_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  metadata: Record<string, unknown>;
  ip_address: string;
  user_agent: string;
  integrity_hash: string;
  previous_hash: string;
  created_at: string;
}

type Tab = 'overview' | 'users' | 'audit' | 'runtime';

const PLAN_OPTIONS = ['PRO', 'PRO_QUANTUM', 'ENTERPRISE'];

export default function AdminPage() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [adminEmail, setAdminEmail] = useState<string>('');
  const [tab, setTab] = useState<Tab>('overview');
  const [stats, setStats] = useState<Stats | null>(null);
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [userSearch, setUserSearch] = useState('');
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [auditSearch, setAuditSearch] = useState('');
  const [changingTier, setChangingTier] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/auth/status')
      .then(r => r.json())
      .then(d => {
        if (d.authenticated && d.isAdmin) {
          setAdminEmail(d.email || '');
          setAuthed(true);
        } else setAuthed(false);
      })
      .catch(() => setAuthed(false));
  }, []);

  useEffect(() => {
    if (!authed) return;
    if (tab === 'overview') {
      fetch('/api/admin/stats').then(r => r.json()).then(setStats).catch(() => setMsg('Failed to load stats'));
    }
    if (tab === 'users') {
      fetch('/api/admin/users').then(r => r.json()).then(setUsers).catch(() => setMsg('Failed to load users'));
    }
    if (tab === 'audit') {
      fetch('/api/admin/audit').then(r => r.json()).then(setAuditLogs).catch(() => setMsg('Failed to load audit logs'));
    }
  }, [authed, tab]);

  const handleChangeTier = async (userId: string, tier: string) => {
    setChangingTier(userId);
    setMsg(null);
    try {
      const res = await fetch(`/api/admin/users/${userId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-Sentinel-CSRF': '1' },
        body: JSON.stringify({ tier, confirmationEmail: adminEmail }),
      });
      const data = await res.json();
      if (res.ok) {
        setMsg(`Tier changed to ${tier}`);
        setUsers(prev => prev.map(u => u.id === userId ? { ...u, tier } : u));
      } else {
        setMsg(`Error: ${data.error}`);
      }
    } catch {
      setMsg('Network error');
    }
    setChangingTier(null);
  };

  const filteredUsers = users.filter(u =>
    !userSearch ||
    u.email?.toLowerCase().includes(userSearch.toLowerCase()) ||
    u.username?.toLowerCase().includes(userSearch.toLowerCase())
  );

  const filteredAudit = auditLogs.filter(l =>
    !auditSearch ||
    l.user_id?.toLowerCase().includes(auditSearch.toLowerCase()) ||
    l.action?.toLowerCase().includes(auditSearch.toLowerCase()) ||
    l.resource_type?.toLowerCase().includes(auditSearch.toLowerCase())
  );

  if (authed === null) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono">
        <div className="w-12 h-[2px] bg-black animate-pulse"></div>
      </div>
    );
  }

  if (authed === false) {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center font-mono p-8 text-center">
        <h1 className="text-2xl font-bold uppercase mb-4 tracking-tighter">Access Denied</h1>
        <p className="text-gray-500 mb-8 uppercase text-[10px] tracking-widest">Admin privileges required.</p>
        <Link href="/dashboard" className="bg-black text-white px-8 py-3 text-[10px] font-bold uppercase tracking-widest">
          Back to Dashboard
        </Link>
      </div>
    );
  }

  const tabClass = (t: Tab) =>
    `px-6 py-3 text-[10px] font-bold uppercase tracking-widest transition-all cursor-pointer ${
      tab === t ? 'bg-black text-white' : 'text-gray-500 hover:text-black'
    }`;

  return (
    <div className="min-h-screen bg-white text-black font-mono">
      <header className="border-b border-gray-100 p-6 flex justify-between items-center">
        <div className="flex items-center gap-6">
          <h1 className="text-xl font-bold uppercase tracking-tighter">Admin Panel</h1>
          <div className="flex border border-gray-200">
            <button onClick={() => setTab('overview')} className={tabClass('overview')}>Overview</button>
            <button onClick={() => setTab('users')} className={tabClass('users')}>Users</button>
            <button onClick={() => setTab('audit')} className={tabClass('audit')}>Audit</button>
            <button onClick={() => setTab('runtime')} className={tabClass('runtime')}>Runtime Fleet</button>
          </div>
        </div>
        <Link href="/dashboard" className="text-[10px] text-gray-400 hover:text-black uppercase tracking-widest font-bold transition-colors">
          ← Dashboard
        </Link>
      </header>

      <main className="max-w-7xl mx-auto p-8">
        {msg && (
          <div className="mb-6 p-4 bg-gray-50 border border-gray-200 text-[10px] font-bold uppercase tracking-widest">
            {msg}
          </div>
        )}

        {tab === 'overview' && stats && (
          <div className="space-y-12">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-6">
              <div className="border-2 border-black p-6">
                <div className="text-[11px] font-bold uppercase tracking-widest text-gray-400 mb-2">Total Users</div>
                <div className="text-4xl font-black tabular-nums">{stats.totalUsers}</div>
              </div>
              <div className="border-2 border-black p-6">
                <div className="text-[11px] font-bold uppercase tracking-widest text-gray-400 mb-2">Active Subs</div>
                <div className="text-4xl font-black tabular-nums">{stats.activeSubscriptions}</div>
              </div>
              <div className="border-2 border-black p-6">
                <div className="text-[11px] font-bold uppercase tracking-widest text-gray-400 mb-2">By Plan</div>
                <div className="space-y-1 mt-2">
                  {Object.entries(stats.byPlan).map(([plan, count]) => (
                    <div key={plan} className="flex justify-between text-[10px] font-bold">
                      <span>{plan}</span>
                      <span>{count}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div className="border-2 border-black p-6">
                <div className="text-[11px] font-bold uppercase tracking-widest text-gray-400 mb-2">Delinquent</div>
                <div className="text-4xl font-black tabular-nums">{stats.delinquent}</div>
              </div>
            </div>

            <div className="border-2 border-black p-6">
              <div className="text-[11px] font-bold uppercase tracking-widest text-gray-400 mb-6">Signups Per Day</div>
              {Object.keys(stats.dailySignups).length > 0 ? (
                <div className="space-y-2">
                  {Object.entries(stats.dailySignups)
                    .sort(([a], [b]) => a.localeCompare(b))
                    .slice(-30)
                    .map(([day, count]) => (
                      <div key={day} className="flex items-center gap-4 text-[10px] font-bold">
                        <span className="w-24 text-gray-500">{day}</span>
                        <div className="flex-1 h-5 bg-gray-50 relative">
                          <div
                            className="h-full bg-black transition-all"
                            style={{ width: `${Math.min((count / Math.max(...Object.values(stats.dailySignups))) * 100, 100)}%` }}
                          />
                        </div>
                        <span className="w-8 text-right">{count}</span>
                      </div>
                    ))}
                </div>
              ) : (
                <p className="text-[10px] text-gray-400 uppercase tracking-widest">No signup data yet.</p>
              )}
            </div>
          </div>
        )}

        {tab === 'users' && (
          <div className="space-y-6">
            <input
              type="text"
              placeholder="Search by email or username..."
              value={userSearch}
              onChange={e => setUserSearch(e.target.value)}
              className="w-full border-2 border-black p-4 text-[10px] font-bold uppercase tracking-widest outline-none focus:bg-gray-50"
            />
            <div className="overflow-x-auto border-2 border-black">
              <table className="w-full text-[11px] font-mono border-collapse">
                <thead>
                  <tr className="border-b-2 border-black bg-gray-50">
                    <th className="text-left p-3 font-black uppercase tracking-wider">Email</th>
                    <th className="text-left p-3 font-black uppercase tracking-wider">Username</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">Tier</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">Sub ID</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">Ends</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredUsers.map(u => (
                    <tr key={u.id} className="border-b border-gray-100 hover:bg-gray-50">
                      <td className="p-3 font-bold">{u.email || '—'}</td>
                      <td className="p-3">{u.username || '—'}</td>
                      <td className="p-3 text-center font-black">{u.tier}</td>
                      <td className="p-3 text-center text-[11px]">{u.paypal_subscription_id ? u.paypal_subscription_id.slice(0, 16) + '…' : '—'}</td>
                      <td className="p-3 text-center">{u.subscription_end ? new Date(u.subscription_end).toLocaleDateString() : '—'}</td>
                      <td className="p-3 text-center">
                        <select
                          defaultValue=""
                          onChange={e => {
                            if (e.target.value) handleChangeTier(u.id, e.target.value);
                            e.target.value = '';
                          }}
                          disabled={changingTier === u.id}
                          className="border border-black px-2 py-1 text-[11px] font-bold uppercase tracking-wider cursor-pointer"
                        >
                          <option value="" disabled>Change tier</option>
                          {PLAN_OPTIONS.filter(p => p !== u.tier).map(p => (
                            <option key={p} value={p}>{p}</option>
                          ))}
                        </select>
                      </td>
                    </tr>
                  ))}
                  {filteredUsers.length === 0 && (
                    <tr>
                      <td colSpan={6} className="p-8 text-center text-[10px] text-gray-400 uppercase tracking-widest">
                        No users found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'runtime' && <RuntimeFleetPanel />}

        {tab === 'audit' && (
          <div className="space-y-6">
            <input
              type="text"
              placeholder="Search by user ID, action, or resource..."
              value={auditSearch}
              onChange={e => setAuditSearch(e.target.value)}
              className="w-full border-2 border-black p-4 text-[10px] font-bold uppercase tracking-widest outline-none focus:bg-gray-50"
            />
            <div className="overflow-x-auto border-2 border-black">
              <table className="w-full text-[11px] font-mono border-collapse">
                <thead>
                  <tr className="border-b-2 border-black bg-gray-50">
                    <th className="text-left p-3 font-black uppercase tracking-wider">Action</th>
                    <th className="text-left p-3 font-black uppercase tracking-wider">Type</th>
                    <th className="text-left p-3 font-black uppercase tracking-wider">Resource</th>
                    <th className="text-left p-3 font-black uppercase tracking-wider">User ID</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">IP</th>
                    <th className="text-center p-3 font-black uppercase tracking-wider">Date</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAudit.map(l => (
                    <tr key={l.id} className="border-b border-gray-100 hover:bg-gray-50">
                      <td className="p-3 font-bold">{l.action}</td>
                      <td className="p-3">{l.resource_type}</td>
                      <td className="p-3 text-[11px]">{l.resource_id?.slice(0, 24)}…</td>
                      <td className="p-3 text-[11px]">{l.user_id?.slice(0, 16)}…</td>
                      <td className="p-3 text-center text-[11px]">{l.ip_address}</td>
                      <td className="p-3 text-center text-[11px]">{new Date(l.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && (
                    <tr>
                      <td colSpan={6} className="p-8 text-center text-[10px] text-gray-400 uppercase tracking-widest">
                        No audit logs found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
