'use client';

import React, { useEffect, useState, useCallback, useRef } from 'react';
import { useRouter } from 'next/navigation';
import Image from 'next/image';
import Link from 'next/link';
import { createClient } from '@/utils/supabase/client';
import { User } from '@supabase/supabase-js';
import ShareAccessModal from '@/components/ShareAccessModal';
import RepoCard from '@/components/RepoCard';
import { getCapabilities } from '@/utils/planFeatures';



interface GitHubRepo {
  id: number;
  name: string;
  full_name: string;
  private: boolean;
}

interface TrackedRepo {
  id: string;
  github_id: number;
  github_full_name: string;
  created_at: string;
  baseline_risk?: number;
}

interface DashboardProps {
  user: User;
}

export default function Dashboard({ user }: DashboardProps) {
  const [trackedRepos, setTrackedRepos] = useState<TrackedRepo[]>([]);
  const [stats, setStats] = useState({ processed: 0, blocked: 0, activeNodes: 0 });
  const [loading, setLoading] = useState(true);
  const [isSyncing, setIsSyncing] = useState(false);
  
  const [showImporter, setShowImporter] = useState(false);
  const [githubRepos, setGithubRepos] = useState<GitHubRepo[]>([]);
  const [importLoading, setImportLoading] = useState(false);
  const [tier, setTier] = useState<string>('PRO');
  const [scheduledTier, setScheduledTier] = useState<string | null>(null);
  const [subscriptionEnd, setSubscriptionEnd] = useState<string | null>(null);
  const [tokenExpired, setTokenExpired] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [cancelMsg, setCancelMsg] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [shareModalRepo, setShareModalRepo] = useState<{ id: string; name: string } | null>(null);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [pulseUsage, setPulseUsage] = useState<{ used: number; limit: number; remaining: number; ratio: number } | null>(null);
  const [scanUsage, setScanUsage] = useState<{ used: number; limit: number; remaining: number; ratio: number; period: string } | null>(null);

  const supabase = createClient();
  const router = useRouter();
  const isNavigatingRef = useRef(false);

  const handleOpenRepo = useCallback((repoId: string) => {
    if (isNavigatingRef.current) return;
    isNavigatingRef.current = true;
    router.push(`/dashboard/repo/${repoId}`);
    setTimeout(() => {
      isNavigatingRef.current = false;
    }, 1500);
  }, [router]);

  const refreshData = useCallback(async () => {
    try {
      // Apply any scheduled downgrade + fetch fresh state
      await fetch('/api/billing/subscription');

      // Fetch user tier + subscription info
      let currentTier: string | undefined;
      let scheduled: string | null = null;
      let subEnd: string | null = null;

      const { data: profile } = await supabase
        .from('profiles')
        .select('tier, scheduled_tier, subscription_end')
        .eq('id', user.id)
        .single();
      const profileData = profile as { tier?: string; scheduled_tier?: string | null; subscription_end?: string | null } | null;
      if (profileData?.tier) currentTier = profileData.tier;
      if (profileData?.scheduled_tier) scheduled = profileData.scheduled_tier;
      if (profileData?.subscription_end) subEnd = profileData.subscription_end;

      if (currentTier) setTier(currentTier);
      if (scheduled) setScheduledTier(scheduled);
      else setScheduledTier(null);
      if (subEnd) setSubscriptionEnd(subEnd);
      else setSubscriptionEnd(null);

      const { data: userInstallations } = await supabase
        .from('app_installations')
        .select('id')
        .eq('billing_user_id', user.id);
      const installationIds = ((userInstallations || []) as Array<{ id: number }>).map(i => i.id);

      let allRepos: TrackedRepo[] = [];
      let reposError: unknown = null;

      const { data: ownedRepos, error: ownedErr } = await supabase
        .from('repositories')
        .select('*')
        .eq('owner_id', user.id);
      if (ownedErr) reposError = ownedErr;
      else if (ownedRepos) allRepos = ownedRepos as unknown as TrackedRepo[];

      if (installationIds.length > 0) {
        const { data: installRepos, error: installErr } = await supabase
          .from('repositories')
          .select('*')
          .in('installation_id', installationIds);
        if (installErr && !reposError) reposError = installErr;
        else if (installRepos) {
          const seen = new Set(allRepos.map(r => r.id));
          for (const repo of installRepos) {
            const r = repo as unknown as TrackedRepo;
            if (!seen.has(r.id)) {
              allRepos.push(r);
              seen.add(r.id);
            }
          }
        }
      }

      allRepos.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
      const repos = allRepos;

      if (reposError) throw reposError;
      const repoList = repos || [];
      const reposWithRisk = await Promise.all(repoList.map(async (r) => {
        // Fetch latest scan of ANY type for this repo to determine current status
        const { data: latestJob } = await supabase
          .from('scan_jobs')
          .select('metadata')
          .eq('repo_hash', r.id)
          .is('deleted_at', null)
          .order('created_at', { ascending: false })
          .limit(1)
          .maybeSingle();
        
        const jobData = latestJob as { metadata?: { risk_score?: number } } | null;
        return {
          ...r,
          baseline_risk: jobData ? (jobData.metadata?.risk_score ?? 0) : undefined
        };
      }));

      setTrackedRepos(reposWithRisk);

      const repoIds = repoList.map(r => r.id);
      const { data: logs } = await supabase
        .from('scan_jobs')
        .select('id, status, repo_full_name, pr_number, created_at, metadata')
        .in('repo_hash', repoIds.length > 0 ? repoIds : ['00000000-0000-0000-0000-0000-000000000000'])
        .is('deleted_at', null)
        .order('created_at', { ascending: false })
        .limit(10);

      const typedLogs = (logs || []) as Record<string, unknown>[];


      setStats({ 
        processed: typedLogs.length,
        blocked: typedLogs.filter(l => {
          const meta = l.metadata as { risk_score?: number } | undefined;
          return (meta?.risk_score || 0) > 40;
        }).length, 
        activeNodes: repoList.length 
      });

    } catch (e) {
      console.error('[Dashboard] Data load failed:', e);
      if (typeof window !== 'undefined') {
        (window as unknown as Record<string, unknown>).__sentinel_dashboard_error = 'Data load failed. Some info may be stale.';
      }
    } finally {
      setLoading(false);
    }
  }, [supabase, user.id]);

  useEffect(() => {
    let isMounted = true;
    const init = async () => {
      if (isMounted) await refreshData();
    };
    init();
    return () => { isMounted = false; };
  }, [refreshData]);

  useEffect(() => {
    fetch('/api/auth/status')
      .then(r => r.json())
      .then(d => setIsAdmin(!!d.isAdmin))
      .catch(() => console.warn('[Dashboard] Admin status check failed'));
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/auth/usage')
      .then(r => (r.ok ? r.json() : null))
      .then(d => {
        if (active && d && typeof d.used === 'number' && typeof d.limit === 'number') {
          setPulseUsage({ used: d.used, limit: d.limit, remaining: d.remaining ?? 0, ratio: d.ratio ?? 0 });
          if (d.scans && typeof d.scans.used === 'number' && typeof d.scans.limit === 'number') {
            setScanUsage({ used: d.scans.used, limit: d.scans.limit, remaining: d.scans.remaining ?? 0, ratio: d.scans.ratio ?? 0, period: typeof d.scans.period === 'string' ? d.scans.period : '' });
          }
        }
      })
      .catch(() => console.warn('[Dashboard] Pulse usage fetch failed'));
    return () => { active = false; };
  }, []);

  const reconnectGitHub = async () => {
    // Reconnect directly
    await supabase.auth.signInWithOAuth({
      provider: 'github',
      options: { redirectTo: `${window.location.origin}/auth/callback`, scopes: 'repo read:user' }
    });
  };

  const openImporter = async () => {
    setShowImporter(true);
    setImportLoading(true);
    setTokenExpired(false);
    try {
      const { data: { session } } = await supabase.auth.getSession();
      const token = session?.provider_token;

      if (!token) {
        setTokenExpired(true);
        setImportLoading(false);
        return;
      }

      const res = await fetch('https://api.github.com/user/repos?sort=updated&per_page=100', {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.status === 401) {
        setTokenExpired(true);
        setImportLoading(false);
        return;
      }

      const data = await res.json();
      setGithubRepos(Array.isArray(data) ? data : []);
    } catch {
      setTokenExpired(true);
    } finally {
      setImportLoading(false);
    }
  };

  const trackRepo = async (repo: GitHubRepo) => {
    setIsSyncing(true);
    try {
      const { data: existing } = await supabase
        .from('repositories')
        .select('id')
        .eq('github_id', repo.id)
        .eq('owner_id', user.id)
        .maybeSingle();

      if (existing) {
        alert(`Already tracking: ${repo.full_name}`);
        setShowImporter(false);
        return;
      }

      const { error: insertError } = await supabase.from('repositories').insert({
        github_id: repo.id,
        github_full_name: repo.full_name,
        owner_id: user.id
      });
      
      if (insertError) throw insertError;

      await refreshData();
      setShowImporter(false);
    } catch (e) {
      const err = e as Error;
      alert(`Infrastructure error: ${err.message}. Check RLS policies in Supabase.`);
    } finally {
      setIsSyncing(false);
    }
  };

  const untrackRepo = async (id: string) => {
    if (!confirm("Stop monitoring this repository? Logs will be retained.")) return;
    setIsSyncing(true);
    try {
      const { error: deleteError } = await supabase.from('repositories').delete().eq('id', id).eq('owner_id', user.id);
      if (deleteError) throw deleteError;
      await refreshData();
    } catch (e) {
      const err = e as Error;
      alert(`Delete error: ${err.message}`);
    } finally {
      setIsSyncing(false);
    }
  };

  const handleLogout = async () => {
    await supabase.auth.signOut();
    window.location.href = '/';
  };

  if (loading) {
     return (
         <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]" aria-live="polite" aria-busy="true">
          <span>Syncing_Elite_Infrastructure...</span>
        </div>
     );
  }

  return (
    <div className="min-h-screen bg-white text-black font-mono p-8 selection:bg-black selection:text-white" translate="no">
      <header className="flex justify-between items-end border-b border-gray-100 pb-8 mb-12">
        <div className="flex items-end gap-4">
          <Image src="/brand/logo.png" alt="Sentinel Logo" width={48} height={48} className="object-contain pb-1 mix-blend-multiply" />
          <div>
            <div className="text-[10px] font-bold text-gray-400 mb-2 uppercase tracking-widest">
              Operator Status: <span className="text-green-600 pulse-dot inline-block ml-1 text-[12px]">ONLINE</span>
              <span className="mx-4 text-gray-200">|</span>
              Plan Level: <span className="text-black bg-yellow-400 px-2 py-0.5 ml-1 text-[11px] italic uppercase">{tier}</span>
            </div>
            <h1 className="text-5xl font-bold tracking-tighter uppercase italic glitch-text">{tier}</h1>
            {scheduledTier && subscriptionEnd && (
              <div className="mt-2 text-[11px] font-bold text-blue-600 uppercase tracking-widest">
                📅 Scheduled → {scheduledTier} after {new Date(subscriptionEnd).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}
              </div>
            )}
            {tier && tier !== 'FREE' ? (
              <button
                onClick={async () => {
                  setCancelling(true);
                  setCancelMsg(null);
                  try {
                    const res = await fetch('/api/billing/cancel-subscription', { method: 'POST', headers: { 'X-Sentinel-CSRF': '1' } });
                    const data = await res.json();
                    if (res.ok) {
                      setTier('FREE');
                      setCancelMsg('Subscription cancelled. Downgraded to FREE.');
                    } else {
                      setCancelMsg(data.error || 'Cancel failed');
                    }
                  } catch {
                    setCancelMsg('Network error');
                  }
                  setCancelling(false);
                }}
                disabled={cancelling}
                className="mt-3 text-[11px] font-bold text-red-500 uppercase tracking-widest hover:text-red-700 transition-colors underline underline-offset-4 cursor-pointer disabled:opacity-50"
              >
                {cancelling ? 'Cancelling…' : cancelMsg || 'Cancel Subscription'}
              </button>
            ) : (
              <div className="mt-3 text-[11px] font-bold text-gray-500 uppercase tracking-widest">
                No active subscription. <Link href="/#pricing" className="underline underline-offset-4 hover:text-black">Subscribe now.</Link>
              </div>
            )}
          </div>
        </div>
        <div className="flex gap-4 items-center">
            <div className="text-right mr-4">
                <div className="text-[10px] font-bold uppercase truncate max-w-[200px]">{user.email}</div>
                <div className="text-[11px] text-gray-400 uppercase tracking-tighter">Status: Authenticated</div>
            </div>
            {isAdmin && (
              <Link href="/admin" className="bg-red-600 text-white border border-red-600 px-4 py-2 text-[10px] font-bold hover:bg-white hover:text-red-600 transition-all uppercase italic shadow-[4px_4px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none">
                Admin
              </Link>
            )}
            <Link href="/dashboard/runtime" className="bg-emerald-400 text-black border-2 border-emerald-500 px-4 py-2 text-[10px] font-black hover:bg-emerald-300 transition-all uppercase italic shadow-[3px_3px_0px_0px_rgba(0,0,0,1)]">
              🛡️ Runtime Fleet
            </Link>
            <Link href="/dashboard/groups" className="border border-black px-4 py-2 text-[10px] font-bold hover:bg-black hover:text-white transition-all uppercase italic">
              Groups
            </Link>
            <Link href="/settings" className="border border-black px-4 py-2 text-[10px] font-bold hover:bg-black hover:text-white transition-all uppercase italic">
              Settings
            </Link>
            <Link href="/#pricing" className="bg-black text-white border border-black px-4 py-2 text-[10px] font-bold hover:bg-white hover:text-black transition-all uppercase italic shadow-[4px_4px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none">
              Upgrade Arsenal
            </Link>
            <button onClick={handleLogout} className="border border-black px-4 py-2 text-[10px] font-bold hover:bg-black hover:text-white transition-all uppercase italic">Logout</button>
        </div>
      </header>

      {pulseUsage && pulseUsage.limit > 0 && (
        <div
          className="border border-black mb-12 p-4 bg-white flex flex-wrap items-center gap-4 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.1)]"
          role="region"
          aria-label="Monthly pulse usage"
        >
          <div className="text-[10px] font-bold uppercase tracking-widest text-gray-500">
            Monthly Pulses <span className="text-gray-300">·</span> <span className="text-gray-400">shared across all repositories</span>
          </div>
          <div className="flex-1 min-w-[220px]">
            <div className="h-2 bg-gray-100 border border-gray-200 overflow-hidden">
              <div
                className={`h-full ${pulseUsage.remaining === 0 ? 'bg-red-600' : pulseUsage.ratio > 0.8 ? 'bg-yellow-500' : 'bg-green-600'}`}
                style={{ width: `${Math.min(100, Math.round(pulseUsage.ratio * 100))}%` }}
              />
            </div>
          </div>
          <div className="text-[11px] font-bold uppercase tracking-wide">
            {pulseUsage.remaining === 0 ? (
              <span className="text-red-600">No pulses left — upgrade or wait for reset</span>
            ) : (
              <span>
                {pulseUsage.remaining.toLocaleString('en-US')} <span className="text-gray-400">restantes</span>
                <span className="text-gray-400 ml-2">{pulseUsage.used.toLocaleString('en-US')} / {pulseUsage.limit.toLocaleString('en-US')} usados</span>
              </span>
            )}
          </div>
        </div>
      )}

      {scanUsage && scanUsage.limit > 0 && (
        <div className="border border-black mb-12 p-4 bg-white flex flex-wrap items-center gap-4 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.1)]" role="region" aria-label="Monthly hosted scan usage">
          <div className="text-[10px] font-bold uppercase tracking-widest text-gray-500">Hosted scans <span className="text-gray-300">·</span> {scanUsage.period} UTC</div>
          <div className="flex-1 min-w-[220px]">
            <div className="h-2 bg-gray-100 border border-gray-200 overflow-hidden">
              <div className={`h-full ${scanUsage.remaining === 0 ? 'bg-red-600' : scanUsage.ratio > 0.8 ? 'bg-yellow-500' : 'bg-green-600'}`} style={{ width: `${Math.min(100, Math.round(scanUsage.ratio * 100))}%` }} />
            </div>
          </div>
          <div className="text-[11px] font-bold uppercase tracking-wide">
            {scanUsage.remaining === 0 ? <span className="text-red-600">Hosted scan allowance exhausted; it resets next month</span> : <span>{scanUsage.remaining.toLocaleString('en-US')} remaining <span className="text-gray-400 ml-2">{scanUsage.used.toLocaleString('en-US')} / {scanUsage.limit.toLocaleString('en-US')} runs</span></span>}
          </div>
        </div>
      )}

      <main className="max-w-7xl mx-auto space-y-16">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mb-12" role="region" aria-label="Dashboard metrics">
            {/* Monitored Nodes */}
            <div className="border border-black p-8 relative overflow-hidden bg-white group hover:bg-black hover:text-white transition-all shadow-[8px_8px_0px_0px_rgba(0,0,0,1)] hover:shadow-none hover:translate-x-1 hover:translate-y-1">
              <div className="absolute top-0 right-0 p-3 text-[8px] font-bold text-gray-400 uppercase tracking-widest font-mono">NODE_CLUSTER</div>
              <h3 className="text-[11px] text-gray-400 group-hover:text-gray-500 mb-4 uppercase tracking-[0.3em] font-black">Monitored Nodes</h3>
              <div className="flex items-baseline justify-between">
                <p className="text-7xl font-black tabular-nums tracking-tighter italic">{stats.activeNodes}</p>
                <div className="flex items-center gap-3">
                  <Link href="/dashboard/runtime" className="text-[10px] font-bold uppercase tracking-wider text-emerald-600 group-hover:text-emerald-400 hover:underline">Fleet →</Link>
                  <button onClick={() => refreshData()} className="text-[10px] font-bold uppercase tracking-wider hover:underline decoration-2 underline-offset-4 text-gray-500 group-hover:text-amber-400">↻ Sync</button>
                </div>
              </div>
            </div>

            {/* Scans Processed */}
            <div className="border border-black p-8 relative overflow-hidden bg-white group hover:bg-black hover:text-white transition-all shadow-[8px_8px_0px_0px_rgba(0,0,0,1)] hover:shadow-none hover:translate-x-1 hover:translate-y-1">
              <div className="absolute top-0 right-0 p-3 text-[8px] font-bold text-gray-400 uppercase tracking-widest font-mono">TELEMETRY</div>
              <h3 className="text-[11px] text-gray-400 group-hover:text-gray-500 mb-4 uppercase tracking-[0.3em] font-black">Scans Processed</h3>
              <div className="flex items-baseline justify-between">
                <p className="text-7xl font-black tabular-nums tracking-tighter italic">{stats.processed}</p>
                <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-emerald-600 group-hover:text-emerald-400">ACTIVE PIPELINE</span>
              </div>
            </div>

            {/* Threats Intercepted */}
            <div className="border border-black p-8 relative overflow-hidden bg-white group hover:bg-black hover:text-white transition-all shadow-[8px_8px_0px_0px_rgba(0,0,0,1)] hover:shadow-none hover:translate-x-1 hover:translate-y-1">
              <div className="absolute top-0 right-0 p-3 text-[8px] font-bold text-gray-400 uppercase tracking-widest font-mono">MITIGATION</div>
              <h3 className="text-[11px] text-gray-400 group-hover:text-gray-500 mb-4 uppercase tracking-[0.3em] font-black">Threats Intercepted</h3>
              <div className="flex items-baseline justify-between">
                <p className={`text-7xl font-black tabular-nums tracking-tighter italic ${stats.blocked > 0 ? 'text-red-600 group-hover:text-red-400' : ''}`}>{stats.blocked}</p>
                <span className={`text-[10px] font-mono font-bold uppercase tracking-wider ${stats.blocked > 0 ? 'text-red-500 group-hover:text-red-300' : 'text-gray-400 group-hover:text-gray-300'}`}>
                  {stats.blocked > 0 ? 'HIGH RISK DETECTED' : 'PERIMETER SECURE'}
                </span>
              </div>
            </div>
          </div>


{/* ── Runtime Fleet Console ────────────────────────────────────────── */}
{true && (
  <section
    className="mb-12 border-2 border-black bg-black text-white p-8 shadow-[8px_8px_0px_0px_rgba(0,0,0,0.3)] relative overflow-hidden"
    role="region"
    aria-label="Runtime Fleet Console"
  >
    {/* Background grid decoration */}
    <div className="absolute inset-0 opacity-5 pointer-events-none"
      style={{ backgroundImage: 'repeating-linear-gradient(0deg,#fff 0,#fff 1px,transparent 1px,transparent 32px),repeating-linear-gradient(90deg,#fff 0,#fff 1px,transparent 1px,transparent 32px)' }}
    />
    <div className="relative z-10 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
      <div className="space-y-2">
        <div className="flex items-center gap-3">
          <span className="text-[10px] font-black uppercase tracking-[0.4em] text-emerald-400 font-mono border border-emerald-400 px-2 py-0.5">RUNTIME_FLEET</span>
          <span className="text-[10px] font-bold uppercase tracking-widest text-gray-400">Enterprise</span>
        </div>
        <h2 className="text-2xl font-black uppercase tracking-tighter italic">
          Runtime Security Console
        </h2>
        <p className="text-[11px] text-gray-400 uppercase tracking-widest max-w-xl">
          Live process telemetry · Host enrollment · Incident intelligence · Evidence custody
        </p>
        <div className="flex items-center gap-6 pt-1">
          <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest">
            <span className="text-white font-black">{stats.activeNodes}</span> hosts monitored
          </div>
          <div className="text-[10px] font-mono text-gray-500 uppercase tracking-widest">
            Observe-only mode active
          </div>
        </div>
      </div>
      <div className="flex flex-col sm:flex-row gap-3 flex-shrink-0">
        <button
          onClick={() => router.push('/dashboard/runtime')}
          className="bg-white text-black px-8 py-4 text-[11px] font-black uppercase tracking-widest hover:bg-emerald-400 hover:text-black transition-all shadow-[4px_4px_0px_0px_rgba(255,255,255,0.2)] active:shadow-none active:translate-x-1 active:translate-y-1 whitespace-nowrap"
        >
          Open Fleet Console →
        </button>
        <a
          href="https://docs.sentinel-runtime.dev/enrollment"
          target="_blank"
          rel="noopener noreferrer"
          className="border border-gray-600 text-gray-400 px-6 py-4 text-[11px] font-black uppercase tracking-widest hover:border-white hover:text-white transition-all whitespace-nowrap text-center"
        >
          Enroll a Host
        </a>
      </div>
    </div>
  </section>
)}
<div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-8" role="grid" aria-label="Tracked repositories">
            {trackedRepos.map((repo) => (
              <div key={repo.id}>
                <RepoCard
                  name={repo.github_full_name.split('/')[1]}
                  fullName={repo.github_full_name}
                  baselineRisk={repo.baseline_risk}
                  onOpen={() => handleOpenRepo(repo.id)}
                  onShare={() => { setShareModalRepo({ id: repo.id, name: repo.github_full_name }); setShareModalOpen(true); }}
                  onDecommission={() => untrackRepo(repo.id)}
                />
              </div>
            ))}
            {trackedRepos.length === 0 && (
              <div className="col-span-full border border-dashed border-gray-200 py-20 text-center text-gray-300 text-[10px] font-bold uppercase tracking-[0.3em]">
                No active nodes detected. Import a signal source to start forensics.
              </div>
            )}
            <button
              onClick={openImporter}
              className="border-2 border-dashed border-gray-200 p-8 hover:border-black hover:bg-black hover:text-white transition-all text-gray-400 hover:text-white flex flex-col items-center justify-center gap-4 group"
            >
              <span className="text-4xl">+</span>
              <span className="text-[10px] font-bold uppercase tracking-widest">Add Node</span>
            </button>
          </div>
      </main>

      {showImporter && (
        <div className="fixed inset-0 bg-white/95 backdrop-blur-sm z-[100] flex flex-col p-12 overflow-y-auto">
          <div className="flex justify-between items-center mb-12 border-b border-black pb-8">
            <div>
               <h2 className="text-4xl font-bold uppercase tracking-tighter italic glitch-text">Source Selector</h2>
               <p className="text-gray-400 text-[10px] uppercase font-bold tracking-widest mt-2">Connecting to GitHub API v3 // Intercepting available endpoints</p>
            </div>
            <button onClick={() => setShowImporter(false)} className="text-6xl font-light hover:rotate-90 transition-transform" aria-label="Close importer">×</button>
          </div>
          
          {importLoading ? (
            <div className="flex-1 flex items-center justify-center text-[10px] uppercase font-bold tracking-[0.5em] animate-pulse">
               Scanning_GitHub_Namespace...
            </div>
          ) : tokenExpired ? (
            <div className="flex-1 flex flex-col items-center justify-center gap-8">
              <div className="text-center space-y-4">
                <div className="text-4xl">🔑</div>
                <div className="text-[12px] font-black uppercase tracking-widest">GitHub Token Expired</div>
                <div className="text-[10px] text-gray-500 uppercase tracking-widest max-w-md">
                  Your GitHub access token has expired. Click below to reconnect — you will NOT be charged again.
                </div>
              </div>
              <button
                onClick={reconnectGitHub}
                className="bg-black text-white px-10 py-4 text-[10px] font-black uppercase tracking-widest hover:bg-gray-800 transition-all shadow-[6px_6px_0px_0px_rgba(0,0,0,0.1)]"
              >
                🔗 Reconnect GitHub →
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-8 pb-12">
              {githubRepos.map(repo => (
                <RepoCard
                  key={repo.id}
                  name={repo.name}
                  fullName={repo.full_name}
                  isPrivate={repo.private}
                  mode="picker"
                  onAdd={() => trackRepo(repo)}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {shareModalOpen && shareModalRepo && (
        <ShareAccessModal
          repoId={shareModalRepo.id}
          repoName={shareModalRepo.name}
          onClose={() => { setShareModalOpen(false); setShareModalRepo(null); }}
        />
      )}

      {isSyncing && (
        <div className="fixed bottom-8 right-8 bg-black text-white p-6 font-bold text-[10px] uppercase tracking-widest flex items-center gap-4 shadow-2xl z-[200]">
           <div className="w-4 h-4 border-2 border-white border-t-transparent animate-spin"></div>
           Orchestrating_Database_Changes...
        </div>
      )}

      <footer className="mt-32 pt-8 border-t border-gray-100 text-[11px] text-gray-300 flex justify-between uppercase font-bold tracking-[0.4em] italic">
        <div>Sentinel Elite Infrastructure // Distributed Forensic Mesh</div>
        <div>All Systems Nominal // Secure Channel Active</div>
      </footer>
    </div>
  );
}
