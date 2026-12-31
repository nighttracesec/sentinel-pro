/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import Image from 'next/image';

import { getCapabilities, PLAN_SUMMARIES, UPGRADE_PLANS, type PlanCapabilities, type PlanSummary } from '@/utils/planFeatures';
import PlanDetailsModal from '@/components/PlanDetailsModal';
import { createClient } from '@/utils/supabase/client';

const supabase = createClient();

const PLAN_COMPARISON_ROWS: Array<{ label: string; value: (capabilities: PlanCapabilities) => string }> = [
  { label: 'Manual PR and baseline scans', value: () => 'Included' },
  { label: 'GitHub App PR auto-scan', value: (c) => c.githubAppAutoScan ? 'Included' : 'Not included' },
  { label: 'Tracked repositories', value: (c) => `Up to ${c.MAX_REPOS.toLocaleString()}` },
  { label: 'Hosted PR scan runs / month', value: (c) => c.SCAN_RUNS_PER_MONTH.toLocaleString() },
  { label: 'Cloud API requests / month', value: (c) => c.API_REQUESTS_PER_MONTH ? c.API_REQUESTS_PER_MONTH.toLocaleString() : 'No API allowance' },
  { label: 'Scan metadata retention', value: (c) => `${c.RETENTION_DAYS} days` },
  { label: 'Configured groups / members / shared repos', value: (c) => `${c.MAX_GROUPS} / ${c.MAX_GROUP_MEMBERS} / ${c.MAX_GROUP_REPOSITORIES}` },
  { label: 'Analysis profile', value: (c) => c.EDS_MODE.toUpperCase() },
  { label: 'Baseline file limit', value: (c) => c.MAX_BASELINE_FILES.toLocaleString() },
  { label: 'Certified HMAC report signing', value: (c) => c.reportSigningCertified ? 'Included' : 'Not included' },
];

export default function LandingPage() {
  const [ghUser, setGhUser] = useState<{ login: string; avatar_url?: string } | null>(null);
  const [lastUser, setLastUser] = useState<{ name: string; avatar?: string } | null>(null);
  const [selectedPlan, setSelectedPlan] = useState<typeof UPGRADE_PLANS[0] | null>(null);
  const [mobilePlanId, setMobilePlanId] = useState(PLAN_SUMMARIES[0]?.id || 'PRO');
  const [subscribing, setSubscribing] = useState<string | null>(null);
  const [collaborationInviteUrl, setCollaborationInviteUrl] = useState('');

  // Subscription lock: releases June 10, 2026, 12:00 PM Central America (GMT-6)
  const RELEASE_DATE = new Date('2026-06-10T12:00:00-06:00');
  const isPreRelease = new Date() < RELEASE_DATE;
  useEffect(() => {
    // Check Supabase session first (primary auth for web)
    const checkAuth = async () => {
      try {
        const { data: { user } } = await supabase.auth.getUser();
        if (user) {
          const login = user.user_metadata?.user_name || user.user_metadata?.preferred_username || user.email || 'User';
          const avatar_url = user.user_metadata?.avatar_url || `https://github.com/${login}.png`;
          setGhUser({ login, avatar_url });
          sessionStorage.setItem('sentinel_last_user', login);
          sessionStorage.setItem('sentinel_last_avatar', avatar_url);
          return;
        }
      } catch {}

      // Fallback: check API status (PayPal sessions, etc.)
      try {
        const res = await fetch('/api/auth/status');
        if (res.ok) {
          const data = await res.json();
          if (data.authenticated) {
            const login = data.username || data.name || 'User';
            setGhUser({ login });
            sessionStorage.setItem('sentinel_last_user', login);
            return;
          }
        }
      } catch {}

      // Not authenticated — check sessionStorage for returning user
      const stored = sessionStorage.getItem('sentinel_last_user');
      const storedAvatar = sessionStorage.getItem('sentinel_last_avatar');
      if (stored) setLastUser({ name: stored, avatar: storedAvatar || undefined });
    };

    checkAuth();
  }, []);

  const handleLogin = async () => {
    await supabase.auth.signInWithOAuth({
      provider: 'github',
      options: {
        redirectTo: `${window.location.origin}/auth/callback`,
        scopes: 'repo read:user',
      },
    });
  };

  const handleLogout = async () => {
    await supabase.auth.signOut();
    await fetch('/api/auth/logout', { method: 'POST' });
    localStorage.removeItem('sentinel_last_user');
    localStorage.removeItem('sentinel_last_avatar');
    setGhUser(null);
    window.location.reload();
  };

  const handleSwitchAccount = () => {
    localStorage.removeItem('sentinel_last_user');
    localStorage.removeItem('sentinel_last_avatar');
    setLastUser(null);
    handleLogin();
  };

  const renderPlanComparison = () => (
    <div className="border border-black">
      <div className="bg-black p-4 text-xs font-bold uppercase tracking-widest text-white">Compare Sentinel Cloud plans</div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-collapse text-left text-xs">
          <thead><tr className="border-b border-gray-300 bg-gray-50"><th className="p-3">Capability</th>{PLAN_SUMMARIES.map((plan) => <th key={plan.id} className="p-3 text-center">{plan.name}</th>)}</tr></thead>
          <tbody>{PLAN_COMPARISON_ROWS.map((row) => <tr key={row.label} className="border-b border-gray-100"><th scope="row" className="p-3 font-semibold">{row.label}</th>{PLAN_SUMMARIES.map((plan) => <td key={plan.id} className="p-3 text-center">{row.value(getCapabilities(plan.id))}</td>)}</tr>)}</tbody>
        </table>
      </div>
      <p className="p-3 text-[10px] leading-5 text-gray-500">Cloud scan runs and API requests are separate allowances. CLI, Audit and Oracle are separate products and are not gated by these Cloud plan limits. Collaboration values are configured caps, not a contractual service commitment.</p>
    </div>
  );

  const handleSubscribe = async (plan: PlanSummary) => {
    if (isPreRelease) return;
    try {
      setSubscribing(plan.name);
      const { data: { user } } = await supabase.auth.getUser();
      if (!user) {
        const statusRes = await fetch('/api/auth/status');
        const statusData = statusRes.ok ? await statusRes.json() : {};
        if (!statusData.authenticated) {
          sessionStorage.setItem('sentinel_pending_plan', plan.name);
          await supabase.auth.signInWithOAuth({
            provider: 'github',
            options: { redirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent('/#pricing')}`, scopes: 'repo read:user' },
          });
          return;
        }
        const subRes = await fetch('/api/paypal/create-subscription', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ planName: plan.id, userId: statusData.username }),
        });
        const data = await subRes.json();
        if (data.error) { console.error('[SUBSCRIBE]', data.error); alert(`Error: ${data.error}`); return; }
        const approveLink = data.links?.find((link: { rel: string }) => link.rel === 'approve');
        if (approveLink) window.location.assign(approveLink.href);
        return;
      }
      const subRes = await fetch('/api/paypal/create-subscription', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ planName: plan.id, userId: user.id }),
      });
      const data = await subRes.json();
      if (data.error) { console.error('[SUBSCRIBE]', data.error); alert(`Error: ${data.error}`); return; }
      const approveLink = data.links?.find((link: { rel: string }) => link.rel === 'approve');
      if (approveLink) window.location.assign(approveLink.href);
    } catch (err) {
      console.error('[SUBSCRIBE]', err);
      alert('Something went wrong. Please try again.');
    } finally {
      setSubscribing(null);
    }
  };

  return (
    <div className="min-h-screen bg-white text-black font-mono selection:bg-black selection:text-white">
      {/* Top Banner: NOARTEX Announcement */}
      <div className="bg-black text-white text-[10px] py-2 px-4 text-center tracking-widest uppercase border-b border-gray-800 flex flex-wrap items-center justify-center gap-2">
        <span className="text-gray-400 font-semibold">NIGHTTRACE Security Intelligence</span>
        <span className="hidden sm:inline text-gray-700">|</span>
        <span>NOARTEX: Defensive Capability Governance for AI Agents</span>
        <Link 
          href="/noartex" 
          className="ml-2 font-bold text-white underline underline-offset-4 hover:text-red-400 transition-colors"
        >
          View System Architecture &amp; Benchmarks &rarr;
        </Link>
      </div>

      {/* Navigation */}
      <nav className="flex justify-between items-center p-8 border-b border-gray-100 sticky top-0 bg-white/80 backdrop-blur-md z-50">
        <div className="flex items-center gap-4">
          <Image 
            src="/brand/logo.png" 
            alt="Sentinel Logo" 
            width={40} 
            height={40} 
            className="object-contain mix-blend-multiply" 
          />
          <div>
            <div className="text-xl font-bold tracking-tighter uppercase">SENTINEL</div>
            <div className="text-[9px] uppercase tracking-widest text-gray-500 font-medium">
              By <Link href="/nighttrace" className="hover:text-black underline underline-offset-2 transition-colors">NIGHTTRACE</Link>
            </div>
          </div>
        </div>
        <div className="hidden md:flex gap-6 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/sentinel-cloud" className="hover:line-through transition-all" aria-label="Sentinel Cloud">Cloud</Link>
          <Link href="/cli" className="hover:line-through transition-all" aria-label="CLI documentation">CLI</Link>
          <Link href="/sentinel-audit" className="hover:line-through transition-all" aria-label="Sentinel Audit product page">Audit</Link>
          <Link href="/sentinel-oracle" className="hover:line-through transition-all" aria-label="Sentinel Oracle">Oracle</Link>
          <Link href="/noartex" className="text-red-600 font-bold hover:line-through transition-all" aria-label="NOARTEX Defensive Control Plane">NOARTEX</Link>
          <Link href="/nighttrace" className="border border-black px-2 py-1 hover:bg-black hover:text-white transition-all" aria-label="NIGHTTRACE Agency">NIGHTTRACE</Link>
          <Link href="/demo-comparison" className="text-gray-600 hover:line-through transition-all" aria-label="Lab comparison demo">Demo PR #12</Link>
          <Link href="/policies" className="hover:line-through transition-all" aria-label="Privacy and terms">Policies</Link>
          {ghUser ? (
            <Link href="/dashboard" className="bg-black text-white px-6 py-2 hover:bg-gray-800 transition-all">Dashboard →</Link>
          ) : (
            <button onClick={handleLogin} className="bg-black text-white px-6 py-2 hover:bg-gray-800 transition-all text-[10px] uppercase font-bold tracking-widest cursor-pointer">Sign In</button>
          )}
        </div>
        <details className="md:hidden relative">
          <summary className="list-none cursor-pointer border border-black px-4 py-3 text-[10px] font-bold uppercase tracking-widest">Menu</summary>
          <div className="absolute right-0 top-full mt-2 z-50 flex w-56 flex-col border border-black bg-white p-2 shadow-xl text-xs font-bold uppercase tracking-wider">
            <Link className="p-3 hover:bg-gray-100" href="/sentinel-cloud">Cloud</Link>
            <Link className="p-3 hover:bg-gray-100" href="/cli">CLI</Link>
            <Link className="p-3 hover:bg-gray-100" href="/sentinel-audit">Audit</Link>
            <Link className="p-3 hover:bg-gray-100" href="/sentinel-oracle">Oracle</Link>
            <Link className="p-3 hover:bg-gray-100 text-red-600 font-bold" href="/noartex">NOARTEX</Link>
            <Link className="p-3 hover:bg-gray-100" href="/nighttrace">NIGHTTRACE</Link>
            <Link className="p-3 hover:bg-gray-100 text-red-600 font-bold" href="/demo-comparison">Demo PR #12</Link>
            <Link className="p-3 hover:bg-gray-100" href="#capabilities" aria-label="Capabilities section">Products</Link>
            <Link className="p-3 hover:bg-gray-100" href="#pricing" aria-label="Pricing section">Plans</Link>
            {ghUser ? <Link className="p-3 bg-black text-white" href="/dashboard">Dashboard</Link> : <button className="p-3 bg-black text-white text-left" onClick={handleLogin}>Sign in</button>}
          </div>
        </details>
      </nav>

      {/* Hero Section */}
      <main className="pt-20 sm:pt-28 pb-16 sm:pb-20 px-4 sm:px-8">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-20 items-center">
            <div>
              <span className="inline-block bg-gray-100 text-[10px] font-bold px-3 py-1 mb-6 uppercase tracking-[0.2em]">
                Security enforcement across the delivery path
              </span>
              <h1 className="text-4xl sm:text-5xl md:text-6xl xl:text-7xl font-bold leading-[0.95] uppercase tracking-tighter mb-8 glitch-text">
                Secure every change <br />
                <span className="text-gray-300">from commit to merge.</span>
              </h1>
              <p className="text-lg text-gray-500 max-w-lg mb-12 leading-relaxed">
                Sentinel is a software-security ecosystem: Cloud analyzes pull requests and repository activity, CLI protects local and CI workflows, Audit organizes multi-tool investigations, and Oracle isolates merge authorization.
              </p>
              {ghUser ? (
                <div className="flex flex-col gap-6">
                  <Link href="/dashboard" className="bg-black text-white px-10 py-5 font-bold uppercase text-xs tracking-widest hover:bg-gray-800 transition-all shadow-[12px_12px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none active:translate-x-1 active:translate-y-1 inline-flex items-center justify-center gap-4 w-fit">
                    <img src={ghUser.avatar_url || `https://github.com/${ghUser.login}.png`} alt={ghUser.login} className="w-8 h-8 rounded-full border border-white/20" />
                    Continue as {ghUser.login} →
                  </Link>
                  <button 
                    onClick={handleLogout}
                    className="text-[10px] text-gray-400 font-bold uppercase tracking-[0.2em] hover:text-black transition-colors w-fit text-left cursor-pointer"
                  >
                    Not you? Log out
                  </button>
                </div>
              ) : lastUser ? (
                <div className="flex flex-col gap-6">
                  <button onClick={handleLogin} className="bg-black text-white px-10 py-5 font-bold uppercase text-xs tracking-widest hover:bg-gray-800 transition-all shadow-[12px_12px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none active:translate-x-1 active:translate-y-1 inline-flex items-center justify-center gap-4 cursor-pointer w-fit">
                    <img src={lastUser.avatar || `https://github.com/${lastUser.name}.png`} alt={lastUser.name} className="w-8 h-8 rounded-full border border-white/20" />
                    Log back in as {lastUser.name}
                  </button>
                  <button 
                    onClick={handleSwitchAccount}
                    className="text-[10px] text-gray-400 font-bold uppercase tracking-[0.2em] hover:text-black transition-colors w-fit text-left cursor-pointer"
                  >
                    Not you? Switch account
                  </button>
                </div>
              ) : (
                <div className="flex flex-col gap-6">
                  <div className="flex gap-4">
                    <button onClick={handleLogin} className="bg-black text-white px-10 py-5 font-bold uppercase text-xs tracking-widest hover:bg-gray-800 transition-all shadow-[12px_12px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none active:translate-x-1 active:translate-y-1 cursor-pointer">
                      Sign In with GitHub →
                    </button>
                    <Link href="#pricing" className="border-2 border-black text-black px-10 py-5 font-bold uppercase text-xs tracking-widest hover:bg-black hover:text-white transition-all shadow-[12px_12px_0px_0px_rgba(0,0,0,0.1)] active:shadow-none active:translate-x-1 active:translate-y-1 cursor-pointer">
                      View Plans →
                    </Link>
                  </div>
                </div>
              )}
            </div>

            {/* Architecture Diagram — Professional Pipeline View */}
            <div className="relative border-2 border-black bg-white shadow-[24px_24px_0px_0px_rgba(0,0,0,0.04)]">
              {/* Header bar */}
              <div className="bg-black text-white px-5 py-2 flex items-center gap-3">
                <div className="w-2 h-2 bg-white/60 rounded-full"></div>
                <span className="text-[10px] font-mono uppercase tracking-[0.15em] font-semibold">NIGHTTRACE Ecosystem</span>
                <span className="ml-auto text-[8px] text-white/60 font-mono">5 SYSTEMS · GOVERNED DEFENSE</span>
              </div>

              <div className="grid grid-cols-1 gap-4 bg-gray-50 p-4 sm:grid-cols-2 sm:p-5">
                {[
                  { name: 'Sentinel Cloud', role: 'Hosted pull-request analysis', detail: 'Scan history, findings, and GitHub evidence.', href: '/sentinel-cloud', accent: 'border-t-gray-950', license: null },
                  { name: 'Sentinel CLI', role: 'Local and CI security checks', detail: 'Run scans, dependency checks, and build analysis when needed.', href: '/cli', accent: 'border-t-blue-700', license: { label: 'FREE DOWNLOAD · BUSL-1.1', href: 'https://github.com/javier20dev25/sentinel-cli/blob/master/LICENSE' } },
                  { name: 'Sentinel Audit', role: 'Multi-tool audit orchestration', detail: 'Pin the commit, track tool coverage, and review evidence.', href: '/sentinel-audit', accent: 'border-t-violet-700', license: { label: 'FREE DOWNLOAD · BUSL-1.1', href: 'https://github.com/javier20dev25/sentinel-audit/blob/main/LICENSE' } },
                  { name: 'Sentinel Oracle', role: 'Separate merge authorization', detail: 'Authorize a merge from an isolated approval device.', href: '/sentinel-oracle', accent: 'border-t-orange-600', license: { label: 'FREE DOWNLOAD · BUSL-1.1', href: 'https://github.com/javier20dev25/sentinel-oracle/blob/main/LICENSE' } },
                  { name: 'NOARTEX', role: 'AI Agent Defensive Control Plane', detail: 'Fail-closed capability governance (R0-R3), eBPF streaming, and sub-250ms auto-containment against autonomous malware (ARTEX).', href: '/noartex', accent: 'border-t-red-600', license: { label: 'FREE DOWNLOAD · APACHE-2.0', href: 'https://github.com/javier20dev25/NOARTEX' } },
                ].map((product) => (
                  <article key={product.name} className={`flex min-h-[190px] flex-col rounded-xl border border-gray-200 border-t-4 ${product.accent} bg-white p-5 shadow-sm transition-shadow hover:shadow-md`}>
                    <Link href={product.href} className="group block">
                      <h2 className="text-sm font-bold tracking-tight text-gray-950 group-hover:underline">{product.name}</h2>
                      <p className="mt-2 text-xs font-semibold text-gray-700">{product.role}</p>
                      <p className="mt-2 text-xs leading-5 text-gray-500">{product.detail}</p>
                    </Link>
                    <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-5">
                      {product.license ? (
                        <a href={product.license.href} target="_blank" rel="noopener noreferrer" className="rounded-full bg-emerald-50 px-2.5 py-1 text-[9px] font-bold tracking-wide text-emerald-800 hover:bg-emerald-100">{product.license.label}</a>
                      ) : <span />}
                      <Link href={product.href} className="text-[10px] font-bold text-gray-500 hover:text-black">Product details <span aria-hidden="true">→</span></Link>
                    </div>
                  </article>
                ))}
                <p className="sm:col-span-2 text-[10px] leading-5 text-gray-500">“Free download” means the repository is available without a purchase. Use, modification, and redistribution remain subject to each repository’s BUSL-1.1 license and Additional Use Grant.</p>
              </div>


            </div>
          </div>
        </div>
      </main>

      {/* ═══════════════════ SENTINEL CLOUD BANNER ═══════════════════ */}
      <section className="relative overflow-hidden border-b-4 border-black bg-gradient-to-r from-amber-500 via-yellow-300 to-amber-500 text-black">
        <div className="cloud-shine pointer-events-none absolute top-0 bottom-0 left-0 w-2/5" aria-hidden="true" />
        <div className="relative mx-auto max-w-7xl flex flex-col lg:flex-row items-center justify-between gap-6 px-8 py-10">
          <div className="max-w-xl text-center lg:text-left">
            <span className="inline-block bg-black text-amber-300 text-[10px] font-black px-3 py-1 mb-4 uppercase tracking-[0.2em]">
              Sentinel Cloud
            </span>
            <h2 className="text-3xl sm:text-4xl font-black uppercase tracking-tighter leading-[0.95]">
              Review PR security <br className="hidden sm:block" />
              before merge.
            </h2>
            <p className="mt-3 text-sm font-bold text-black/80 leading-relaxed">
              Analyze pull requests through manual scans or the GitHub App, depending on the plan and repository setup. Review findings, scan history and available evidence in one workspace.
            </p>
            <p className="mt-2 text-[10px] font-black uppercase tracking-widest text-black/70">
              CLI scans run when invoked locally or in CI. Audit coordinates scoped investigations. Oracle handles merge authorization. Cloud PR automation is available on eligible plans when configured.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row gap-4 shrink-0">
            <Link
              href="/sentinel-cloud"
              className="inline-block bg-black text-white px-8 py-4 font-black uppercase text-xs tracking-widest hover:bg-gray-800 transition-all text-center"
            >
              Sentinel Cloud details →
            </Link>
            <Link
              href="#pricing"
              className="inline-block border-2 border-black text-black px-8 py-4 font-black uppercase text-xs tracking-widest hover:bg-black hover:text-white transition-all text-center"
            >
              Subscribe →
            </Link>
          </div>
        </div>
      </section>

      <style>{`
        @keyframes goldenShine {
          0% { transform: translateX(-160%) skewX(-20deg); }
          60%, 100% { transform: translateX(480%) skewX(-20deg); }
        }
        .cloud-shine {
          background: linear-gradient(115deg, transparent 25%, rgba(255,255,255,0.65) 50%, transparent 75%);
          animation: goldenShine 3.4s ease-in-out infinite;
        }
      `}</style>

      {/* ═══════════════════ NOARTEX RUNTIME DEFENSE BANNER ═══════════════════ */}
      <section className="border-b-4 border-black bg-black text-white px-8 py-12">
        <div className="max-w-7xl mx-auto flex flex-col lg:flex-row items-center justify-between gap-8">
          <div className="space-y-3 max-w-3xl">
            <div className="flex items-center gap-3">
              <span className="bg-red-600 text-white text-[9px] font-bold px-2 py-0.5 uppercase tracking-widest">
                New · Agent Governance
              </span>
              <span className="text-[10px] font-mono uppercase tracking-widest text-gray-400">
                NIGHTTRACE Defense Lab
              </span>
            </div>
            <h3 className="text-2xl sm:text-3xl lg:text-4xl font-black uppercase tracking-tight">
              NOARTEX: Defensive Control Plane Against Autonomous Threats
            </h3>
            <p className="text-xs text-gray-400 leading-relaxed font-sans">
              Plano de control y ejecución mediada para agentes defensivos operando frente a amenazas autónomas a velocidad de máquina (clase ARTEX). Combina matriz de políticas fail-closed (R0-R3), streaming eBPF con Tetragon, memoria inmutable SHA256 y ciclo cerrado de auto-respuesta en 234.95 ms.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row gap-4 shrink-0 w-full lg:w-auto">
            <Link
              href="/noartex"
              className="inline-block bg-white text-black px-8 py-4 font-black uppercase text-xs tracking-widest hover:bg-gray-200 transition-all text-center"
            >
              NOARTEX Architecture &rarr;
            </Link>
            <a
              href="https://github.com/javier20dev25/NOARTEX"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-block border-2 border-white text-white px-8 py-4 font-black uppercase text-xs tracking-widest hover:bg-white hover:text-black transition-all text-center"
            >
              GitHub Repository &rarr;
            </a>
          </div>
        </div>
      </section>

      {/* ═══════════════════ PRODUCT ROLE ═══════════════════ */}
      <section className="py-24 px-8 border-t border-gray-100 bg-gradient-to-b from-white to-gray-50">
        <div className="max-w-3xl mx-auto text-center">
          <span className="inline-block bg-black text-white text-[8px] font-bold px-3 py-1 mb-8 uppercase tracking-[0.3em]">
            Deterministic scans, optional AI tools
          </span>
          <p className="text-2xl sm:text-3xl font-light leading-relaxed text-gray-700 tracking-tight">
            Sentinel scanner findings come from configured analysis engines.{' '}
            <span className="font-bold text-black">Optional AI features are separate</span> —
            Sentinel Oracle can use configured AI providers for summaries and agent workflows; those outputs do not replace scanner evidence.
          </p>
          <div className="mt-8 flex items-center justify-center gap-2 text-[9px] text-gray-400 uppercase tracking-[0.3em] font-bold">
            <span className="w-8 h-[1px] bg-gray-200"></span>
            <span>No Black Boxes</span>
            <span className="w-8 h-[1px] bg-gray-200"></span>
          </div>
        </div>
      </section>

      {/* ═══════════════════ CAPABILITIES & LIMITATIONS — HONEST ═══════════════════ */}
      <section id="capabilities" className="border-t border-gray-100 bg-white px-4 py-20 sm:px-8 sm:py-28">
        <div className="mx-auto max-w-7xl">
          <h2 className="text-3xl font-black uppercase tracking-tight sm:text-5xl">Know what each product covers</h2>
          <p className="mt-5 max-w-3xl text-sm leading-7 text-gray-600">Sentinel Cloud, CLI, Audit, Oracle and NOARTEX have separate scopes. Scanner results depend on the selected product, enabled checks, repository contents, and configured integrations. Audit reports tool health and coverage gaps; zero findings alone do not establish that a repository is safe.</p>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
            {[
              ['Cloud', 'Hosted pull-request scans, findings and scan history; GitHub App automation depends on plan and setup.'],
              ['CLI', 'On-demand local and CI workflows, including code and supply-chain commands documented in the repository.'],
              ['Audit', 'Orchestrates analyzers against a pinned commit, retaining coverage, raw evidence and human review state.'],
              ['Oracle', 'A separate merge authorization service with its own deployment and trust requirements.'],
              ['NOARTEX', 'AI agent defensive control plane: fail-closed policy enforcement, Tetragon eBPF streaming, and autonomous incident auto-response.'],
            ].map(([name, description]) => <div key={name} className="border border-gray-200 p-5"><h3 className="font-black uppercase">{name.startsWith('NOARTEX') ? name : `Sentinel ${name}`}</h3><p className="mt-3 text-xs leading-6 text-gray-600">{description}</p></div>)}
          </div>
          <p className="mt-8 text-xs leading-6 text-gray-500">No product guarantees complete detection. Review each repository’s documentation for supported languages, enabled checks, required setup and known limits.</p>
        </div>
      </section>

      {/* ═══════════════════ SECURITY RESEARCH — EMPIRICAL BENCHMARKS & AUDITS ═══════════════════ */}
      <section id="research" className="border-t border-gray-100 bg-gray-50 px-4 py-20 sm:px-8 sm:py-28">
        <div className="mx-auto max-w-5xl">
          <h2 className="text-3xl font-black uppercase tracking-tight sm:text-4xl">Research and product evidence</h2>
          <p className="mt-5 max-w-3xl text-sm leading-7 text-gray-600">Sentinel publishes product behavior and scan evidence in its repositories. Benchmark numbers are intentionally omitted here unless a reproducible methodology, dataset version, command, and raw results are published alongside them.</p>
          <div className="mt-6 flex flex-wrap gap-3 text-xs font-bold underline"><a href="https://github.com/javier20dev25/sentinel-cloud">Cloud source and documentation</a><a href="https://github.com/javier20dev25/sentinel-cli">CLI source and documentation</a><a href="https://github.com/javier20dev25/sentinel-audit">Audit source and documentation</a></div>
        </div>
      </section>

      {/* ═══════════════════ CLI SECTION ═══════════════════ */}
      <section id="cli" className="py-32 px-8 bg-black text-white border-t border-gray-800">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-16 items-center">
            <div>
              <span className="inline-block bg-white/10 text-gray-400 text-[10px] font-bold px-3 py-1 mb-6 uppercase tracking-[0.2em]">
                Sentinel CLI
              </span>
              <h2 className="text-5xl font-bold uppercase tracking-tighter mb-8 leading-[0.95]">
                A security CLI<br />
                <span className="text-gray-600">that scans what you tell it to.</span>
              </h2>
              <div className="space-y-4 text-gray-400 text-sm leading-relaxed mb-8">
                <p>Sentinel CLI is a local-first command line product with code and supply-chain workflows. You choose when to invoke it; it can also be wired into CI or an AI-agent workflow. Review its documentation for command-specific network and API requirements.</p>
                <p>CLI is distinct from the hosted Sentinel Cloud service. Some commands run locally, and Cloud-backed features can use an API key. Available scanners and evidence depend on the selected command and configuration.</p>
                <p>Use the repository quick start to choose a scan, understand its data flow, and interpret its exit code before adding it to a required CI gate.</p>
              </div>
              <div className="flex gap-4">
                <Link
                  href="/cli"
                  className="inline-block bg-white text-black px-10 py-4 font-bold uppercase text-xs tracking-widest hover:bg-gray-200 transition-all"
                >
                  Commands & Documentation
                </Link>
                <a
                  href="https://github.com/javier20dev25/sentinel-cloud"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-block border border-white/20 text-white px-10 py-4 font-bold uppercase text-xs tracking-widest hover:bg-white/10 transition-all"
                >
                  Source Code
                </a>
              </div>
            </div>

            {/* CLI Screenshot */}
            <div className="border border-white/10 rounded-sm overflow-hidden shadow-[0_0_60px_rgba(0,0,0,0.4)]">
              <Image
                src="/screenshots/cli_hub_main.png"
                alt="Sentinel CLI Hub main interface"
                width={800}
                height={500}
                className="w-full h-auto"
              />
            </div>
          </div>
        </div>
      </section>

      <style>{`
        @keyframes borderDance {
          0%, 100% { border-color: rgba(255,255,255,0.08); }
          50% { border-color: rgba(255,255,255,0.25); }
        }
        @keyframes fadeSlide {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .skill-card {
          animation: fadeSlide 0.4s ease both;
          border: 1px solid rgba(255,255,255,0.06);
          transition: border-color 0.3s, background 0.3s;
        }
        .skill-card:hover {
          border-color: rgba(255,255,255,0.2);
          background: rgba(255,255,255,0.03);
        }
        .skill-card:nth-child(1) { animation-delay: 0.05s; }
        .skill-card:nth-child(2) { animation-delay: 0.10s; }
        .skill-card:nth-child(3) { animation-delay: 0.15s; }
        .skill-card:nth-child(4) { animation-delay: 0.20s; }
        .skill-card:nth-child(5) { animation-delay: 0.25s; }
        .skill-card:nth-child(6) { animation-delay: 0.30s; }
        .skill-card:nth-child(7) { animation-delay: 0.35s; }
        .skill-card:nth-child(8) { animation-delay: 0.40s; }
        .install-line {
          animation: fadeSlide 0.5s ease 0.5s both;
        }
        @keyframes dashMove {
          to { stroke-dashoffset: -16; }
        }
        .flow-arrow {
          animation: dashMove 1.5s linear infinite;
        }
        .flow-arrow-slow {
          animation: dashMove 2.5s linear infinite;
        }
      `}</style>
      <section className="py-24 px-8 bg-[#0a0a0a] text-white border-t border-white/5">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-1 lg:grid-cols-5 gap-12 items-start">
            <div className="lg:col-span-2">
              <span className="inline-block text-[10px] font-bold text-gray-500 uppercase tracking-[0.25em] mb-5">
                Agent Enforcement Protocol
              </span>
              <h2 className="text-3xl font-bold uppercase tracking-tight leading-[1.1] mb-5">
                Skills that bind
                <br />
                <span className="text-gray-600">AI agents to Sentinel.</span>
              </h2>
              <p className="text-sm text-gray-500 leading-relaxed mb-5">
                Sentinel is not an AI wrapper. It is a deterministic forensic engine — SAST,
                supply chain security, MCP server, dependency scanning, and PR auditing.
                Every finding is reproducible, auditable, and yours.
              </p>
              <p className="text-sm text-gray-500 leading-relaxed mb-5">
                If you use AI coding agents, these skill files bridge the gap: they teach the agent
                to invoke Sentinel CLI operations directly — <code className="text-gray-400 bg-white/5 px-1">sentinel install</code>
                for package gating, <code className="text-gray-400 bg-white/5 px-1">sentinel scan</code> for SAST analysis,
                <code className="text-gray-400 bg-white/5 px-1">sentinel precommit install</code> for hook setup. The agent
                does not reason about security — it executes Sentinel commands and reports the
                output verbatim. Deterministic results are preserved; model hallucination is
                eliminated from the security path.
              </p>
              <p className="text-sm text-gray-500 leading-relaxed mb-5">
                Each skill file encodes a three-tier enforcement protocol. The FORBIDDEN tier
                lists actions the agent must never take — suggesting <code className="text-gray-400 bg-white/5 px-1">npm install</code>
                as an alternative to <code className="text-gray-400 bg-white/5 px-1">sentinel install</code>, offering workarounds
                when Sentinel blocks a package, or committing without the pre-commit hook installed.
                The MANDATORY tier lists actions the agent must always take — run SAST before
                first commit, gate all dependency installations through <code className="text-gray-400 bg-white/5 px-1">sentinel install</code>,
                report block verdicts with raw evidence. The Evidence Hierarchy tier assigns
                authority: Sentinel tool output (Tier 1) overrides local state (Tier 2), which
                overrides GitHub metadata (Tier 3), which overrides model reasoning (Tier 4).
                The model narrates findings; it never overrides them.
              </p>
              <p className="text-sm text-gray-500 leading-relaxed mb-5">
                Adapting Sentinel output for AI consumption is not a goal of these skills.
                They exist because AI agents, left unguided, routinely bypass security tooling:
                they suggest direct <code className="text-gray-400 bg-white/5 px-1">npm install</code> when Sentinel blocks a package,
                they commit secrets because no pre-commit hook was installed, they evaluate
                supply chain risk using model knowledge rather than real-time AST analysis.
                The skills close that gap without introducing a new attack surface — the agent
                holds no special credentials, executes no privileged code, and maintains no
                persistent state. It simply reads Sentinel output and formats it into the
                conversation.
              </p>
              <div className="install-line flex items-center gap-3 bg-white/5 border border-white/10 rounded-sm px-4 py-3 w-fit">
                <code className="text-xs font-mono text-gray-300">sentinel install-skills</code>
                <button
                  onClick={() => { navigator.clipboard.writeText('sentinel install-skills'); }}
                  className="text-[10px] font-mono text-gray-500 hover:text-gray-300 transition-colors shrink-0"
                >
                  copy
                </button>
                <span className="text-[10px] text-gray-600 font-mono"># detects platform, writes adapter</span>
              </div>
            </div>

            <div className="lg:col-span-3">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {[
                  ['Claude Code', 'CLAUD.md', 'auto-load'],
                  ['Cursor', 'sentinel.mdc', 'rules dir'],
                  ['Cline', 'CLINE.md', 'auto-load'],
                  ['Windsurf', '.windsurfrules', 'flat rules'],
                  ['OpenCode', 'SKILL.md', 'skill dir'],
                  ['Roo Code', 'ROO.md', 'custom mode'],
                  ['Gemini CLI', 'GEMINI.md + CON.md', 'triple-file'],
                  ['OpenAI Codex CLI', 'CODEX.md', 'auto-load'],
                ].map(([name, file, method]) => (
                  <div key={name} className="skill-card rounded-sm p-4">
                    <div className="text-xs font-bold text-white/90 tracking-wide mb-1">{name}</div>
                    <div className="text-[10px] font-mono text-gray-500">{file}</div>
                    <div className="text-[9px] text-gray-600 mt-1">{method}</div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-gray-600 leading-relaxed mt-5 border-t border-white/5 pt-5">
                One command writes the correct adapter to the correct path for the detected platform. Also includes a full MCP server implementation for tool-calling AI agents.
                No manual configuration. The skill loads automatically on the next agent session.
                All eight adapters maintained in a single source tree.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* SENTINEL ORACLE */}
      <section className="py-32 px-8 bg-gradient-to-b from-[#0a0a0a] to-[#111] text-white border-t border-gray-800">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-16 items-center">
            <div>
              <span className="inline-block bg-orange-600/10 text-orange-500 border border-orange-600 text-[10px] font-bold px-3 py-1 mb-6 uppercase tracking-[0.2em]">
                Sentinel Oracle
              </span>
              <h2 className="text-5xl font-bold uppercase tracking-tighter mb-8 leading-[0.95]">
                Merge Authority<br />
                <span className="text-gray-600">Physical Isolation.</span>
              </h2>
              <div className="space-y-4 text-gray-400 text-sm leading-relaxed mb-8">
                <p>Sentinel Oracle provides a separate merge-authorization service. Its security depends on the deployment, credential isolation, network policy and repository configuration being followed as documented; it is not a guarantee that a compromised environment cannot merge.</p>
                <p>Oracle also includes optional AI integrations and agent-facing interfaces. Those are distinct from deterministic scanner output and require the provider configuration described in its documentation.</p>
                <p>Review the Oracle repository for its current supported deployment modes, network requirements, and merge authorization setup.</p>
              </div>
              <div className="flex gap-4">
                <Link
                  href="/sentinel-oracle"
                  className="inline-block bg-orange-600 text-white px-10 py-4 font-bold uppercase text-xs tracking-widest hover:bg-orange-700 transition-all"
                >
                  Whitepaper & Quick Start
                </Link>
                <a
                  href="https://github.com/javier20dev25/sentinel-oracle"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-block border border-white/20 text-white px-10 py-4 font-bold uppercase text-xs tracking-widest hover:bg-white/10 transition-all"
                >
                  Source Code
                </a>
              </div>
            </div>

            <div className="border border-gray-800 p-6 bg-[#0d0d0d] shadow-[0_0_60px_rgba(234,88,12,0.08)]">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {[
                { step: '01', name: 'Workstation', role: 'Review and display', detail: 'Shows the pending pull request and its QR challenge. It does not hold merge credentials.', tone: 'border-gray-700 text-gray-300' },
                { step: '02', name: 'Phone', role: 'Approve identity', detail: 'Scans the challenge and signs the approval with a WebAuthn passkey.', tone: 'border-blue-500 text-blue-300' },
                { step: '03', name: 'Oracle', role: 'Authorize the merge', detail: 'Verifies the challenge and passkey, then calls GitHub with its configured credentials.', tone: 'border-orange-500 text-orange-300' },
                { step: '04', name: 'GitHub', role: 'Apply the merge', detail: 'Receives the merge request from Oracle after approval checks succeed.', tone: 'border-gray-600 text-gray-300' },
              ].map((item) => (
                <article key={item.step} className={`min-h-[150px] rounded-lg border bg-white/[0.03] p-5 ${item.tone}`}>
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-[10px] font-mono tracking-widest opacity-60">STEP {item.step}</span>
                    <span className="h-px flex-1 bg-current opacity-20" />
                  </div>
                  <h3 className="mt-5 text-sm font-bold uppercase tracking-wide">{item.name}</h3>
                  <p className="mt-1 text-xs font-semibold text-white">{item.role}</p>
                  <p className="mt-3 text-xs leading-5 text-gray-400">{item.detail}</p>
                </article>
              ))}
              <p className="sm:col-span-2 border-t border-gray-800 pt-4 text-[10px] leading-5 text-gray-500">Approval flow: QR challenge → phone passkey → Oracle verification → GitHub merge API. The workstation and phone do not receive Oracle’s GitHub credentials.</p>
            </div>
            </div>
          </div>
        </div>
      </section>

      <section id="audit" className="border-t border-gray-800 bg-[#080808] px-4 py-20 text-white sm:px-8 sm:py-28">
        <div className="mx-auto grid max-w-7xl gap-10 lg:grid-cols-2 lg:items-center">
          <div>
            <span className="mb-5 inline-block border border-violet-400/40 px-3 py-1 text-[10px] font-bold uppercase tracking-[0.25em] text-violet-300">Sentinel Audit · terminal-first</span>
            <h2 className="text-4xl font-black uppercase tracking-tighter sm:text-5xl">An audit workflow that shows its work.</h2>
            <p className="mt-6 max-w-2xl text-sm leading-7 text-gray-300">Sentinel Audit orchestrates the Cloud worker engine and selected specialist tools over a pinned repository commit. It records which tools ran, their coverage and raw evidence, correlates signals, and pauses for human adjudication. It does not declare a vulnerability confirmed by itself.</p>
            <div className="mt-7 flex flex-wrap gap-3">
              <Link href="/sentinel-audit" className="bg-violet-600 px-6 py-4 text-xs font-bold uppercase tracking-widest hover:bg-violet-500">Sentinel Audit product page</Link>
              <a href="https://github.com/javier20dev25/sentinel-audit" target="_blank" rel="noopener noreferrer" className="border border-white/30 px-6 py-4 text-xs font-bold uppercase tracking-widest hover:bg-white/10">Open repository</a>
              <Link href="/cli" className="border border-white/30 px-6 py-4 text-xs font-bold uppercase tracking-widest hover:bg-white/10">Explore Sentinel CLI</Link>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {[
              ['1 · Pin', 'Bind every run to a commit and tree identity.'],
              ['2 · Route', 'Choose file, directory or repository scope.'],
              ['3 · Verify', 'Record tool health, results and coverage gaps.'],
              ['4 · Review', 'Keep evidence for a human to adjudicate.'],
            ].map(([step, detail]) => <div key={step} className="border border-white/15 bg-white/[0.03] p-5"><div className="text-xs font-black uppercase tracking-widest text-violet-300">{step}</div><p className="mt-3 text-xs leading-5 text-gray-300">{detail}</p></div>)}
          </div>
        </div>
      </section>

      {/* ═══════════════════ VALUE PROPOSITION — ECOSYSTEM ═══════════════════ */}
      <section className="py-32 px-8 border-t border-gray-100 bg-gray-50">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-16 items-start">
            <div>
              <span className="inline-block bg-black text-white text-[10px] font-bold px-3 py-1 mb-6 uppercase tracking-[0.2em]">
                CLI vs Cloud — Why Subscribe?
              </span>
              <h2 className="text-5xl font-bold uppercase tracking-tighter italic mb-8 glitch-text">
                The CLI is Free. <br />
                <span className="text-gray-300">Why Pay for Cloud?</span>
              </h2>
              <p className="text-gray-500 text-sm mb-8 leading-relaxed">
                Sentinel Cloud supports repeat use: manual pull-request scans are available on eligible plans, and GitHub App automation is available on plans that include it once installed and configured. The CLI runs locally or in CI when invoked; teams can schedule it through their own workflow. These products have different capabilities and limits.
              </p>
              <div className="space-y-4">
                {[
                  { label: 'CLI', desc: 'Run local and CI scans on demand; integrate with scripts and agent workflows' },
                  { label: 'CLOUD', desc: 'Review hosted PR scans, findings and scan history in a shared web workspace' },
                  { label: 'AUDIT', desc: 'Coordinate analyzers on a pinned commit and retain coverage and raw evidence' },
                  { label: 'ORACLE', desc: 'Apply an isolated authorization flow to repository merges' },
                ].map((item, i) => (
                  <div key={i} className="flex items-start gap-3 text-[10px] font-bold uppercase">
                    <span className={`px-2 py-0.5 text-[8px] font-black tracking-wider ${item.label === 'CLI' ? 'bg-gray-800 text-white' : 'bg-black text-white'}`}>
                      {item.label}
                    </span>
                    <span className="text-gray-600">{item.desc}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="border-2 border-black p-8 bg-white shadow-[12px_12px_0px_0px_rgba(0,0,0,0.1)]">
              <div className="text-[10px] font-bold uppercase tracking-widest text-gray-400 mb-6">
                Automated PR Pipeline
              </div>
              <div className="space-y-4">
                {[
                  { step: '01', label: 'PR Opened', desc: 'GitHub webhook fires → Sentinel receives event' },
                  { step: '02', label: 'File Fetch', desc: 'PR diff files fetched via GitHub API' },
                  { step: '03', label: 'AST + SAST', desc: 'JS/TS → Acorn AST taint analysis. All files → LiteScanner' },
                  { step: '04', label: 'Correlation', desc: 'Kill Chain Builder groups findings into attack chains' },
                  { step: '05', label: 'Scoring', desc: 'Risk Orchestrator → Scoring Engine → Confidence Scorer' },
                  { step: '06', label: 'Report', desc: 'Executive report stored in cloud dashboard' },
                ].map((item) => (
                  <div key={item.step} className="flex items-start gap-4 pb-4 border-b border-gray-50 last:border-0">
                    <span className="text-[8px] font-black text-gray-300 tracking-widest">{item.step}</span>
                    <div>
                      <div className="text-[10px] font-black uppercase">{item.label}</div>
                      <div className="text-[8px] text-gray-500 uppercase tracking-wider mt-0.5">{item.desc}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ═══════════════════ FAQ — COMMON QUESTIONS ═══════════════════ */}
      <section className="py-24 px-8 border-t border-gray-100 bg-white">
        <div className="max-w-4xl mx-auto">
          <div className="text-center mb-14">
            <span className="inline-block bg-black text-white text-[8px] font-bold px-3 py-1 mb-6 uppercase tracking-[0.3em]">
              Common Questions
            </span>
            <h2 className="text-4xl font-bold uppercase tracking-tighter mb-3">
              What Sentinel Does That AI Assistants Don&apos;t
            </h2>
            <p className="text-gray-500 text-sm leading-relaxed max-w-xl mx-auto">
              AI coding tools write and review code. Sentinel secures the supply chain it travels through.
              They are complementary — not competitors. Here is why you need both.
            </p>
          </div>

          <div className="space-y-5">
            {[
              {
                q: 'Why install Sentinel if I already use AI coding assistants?',
                a: 'Coding assistants and Sentinel solve different problems. Sentinel provides command-line scans, hosted pull-request analysis, evidence orchestration, and merge authorization across separate products. A coding assistant can help interpret results, while the scanner output and its coverage should remain reviewable on their own.',
              },
              {
                q: 'What specific tasks does Sentinel handle that AI tools cannot?',
                a: 'The exact tasks depend on the product and enabled checks. Sentinel CLI documents local code and dependency commands; Cloud hosts configured PR scans; Audit records tool health, evidence and coverage; Oracle handles a separate merge-authorization workflow. Review each product’s supported scope and limitations before relying on it as a gate.',
              },
              {
                q: 'Does Sentinel make my AI coding assistant redundant?',
                a: 'No. An assistant can help with authoring and review, while Sentinel provides tools that can be run by people, CI systems and supported agents. Choose the workflow and checks that match your repository and threat model.',
              },
              {
                q: 'Which tasks take less time with Sentinel than with AI tools?',
                a: 'Runtime varies with repository size, network access, selected analyzers and plan limits. Use the product’s own timing and coverage evidence for your workflow rather than assuming a fixed scan time.',
              },
              {
                q: 'Which tasks produce fewer errors with Sentinel?',
                a: 'Sentinel scanner output is intended to be tied to concrete evidence, but static analysis can produce false positives and false negatives. Audit exposes coverage and tool health so reviewers can distinguish completed checks from missing evidence. No scan result is a guarantee of safety.',
              },
              {
                q: 'Is Sentinel harder to set up than an AI coding tool?',
                a: 'The CLI is terminal-first and includes a quick start. Some local commands work without a Cloud account; cloud-backed workflows require the configuration described in their documentation. Audit also provides an interactive terminal menu for guided preflight and scan selection.',
              },
            ].map((item) => (
              <details key={item.q} className="group border border-gray-200 open:border-black transition-colors">
                <summary className="px-6 py-4 cursor-pointer list-none flex items-center justify-between text-sm font-bold uppercase tracking-wider text-gray-700 hover:text-black transition-colors">
                  {item.q}
                  <span className="text-gray-300 group-open:text-black transition-colors text-lg ml-4">+</span>
                </summary>
                <div className="px-6 pb-5 text-[12px] text-gray-600 leading-relaxed border-t border-gray-100 pt-4">
                  {item.a}
                </div>
              </details>
            ))}
          </div>

          <div className="mt-10 text-center">
            <p className="text-[10px] text-gray-400 uppercase tracking-wider font-bold">
              The CLI is free. Cloud plans scale from individual repository coverage to enterprise governance.
            </p>
          </div>
        </div>
      </section>

      {/* ═══════════════════ PRICING + DETAILED SPECS ═══════════════════ */}
      <section id="pricing" className="py-32 px-8 border-t border-gray-100">
        <div className="max-w-7xl mx-auto">
          <div className="mb-16 border border-black/20 p-8 md:flex md:items-end md:justify-between md:gap-8">
            <div className="max-w-xl">
              <span className="text-[10px] font-bold uppercase tracking-[0.4em] text-gray-500">Colaboración con aprobación</span>
              <h2 className="mt-3 text-2xl font-bold">¿Te han invitado a colaborar?</h2>
              <p className="mt-2 text-sm text-gray-600">Pega la URL de Sentinel Cloud para solicitar acceso. El propietario debe aprobarla.</p>
            </div>
            <form className="mt-5 flex w-full max-w-2xl gap-2 md:mt-0" onSubmit={(event) => { event.preventDefault(); window.location.assign(`/invite?url=${encodeURIComponent(collaborationInviteUrl)}`); }}>
              <input aria-label="URL de invitación" type="url" required value={collaborationInviteUrl} onChange={(event) => setCollaborationInviteUrl(event.target.value)} placeholder="https://…/invite?token=…" className="min-w-0 flex-1 border border-black/30 px-3 py-3 text-sm" />
              <button type="submit" className="bg-black px-4 py-3 text-xs font-bold uppercase text-white">Continuar</button>
            </form>
          </div>
          <div className="text-center mb-16">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-[0.5em] mb-4 block">Three plans. Separate operating needs.</span>
            <h2 className="text-4xl sm:text-6xl font-bold uppercase tracking-tighter italic glitch-text">Cloud security that scales</h2>
            <p className="text-gray-500 text-sm mt-4 max-w-2xl mx-auto leading-relaxed">
              Start with active-repository visibility, add PR automation when the team needs it,
              and reserve governance controls for organizations with audit and policy requirements.
            </p>
          </div>

          {/* Plan Summary Cards */}
          <div className="mb-5 grid grid-cols-1 gap-2 sm:grid-cols-3 lg:hidden" role="group" aria-label="Choose a plan to view">
            {PLAN_SUMMARIES.map((plan) => <button key={plan.id} type="button" aria-pressed={mobilePlanId === plan.id} onClick={() => setMobilePlanId(plan.id)} className={`border-2 border-black p-4 text-left text-xs font-black uppercase tracking-wider ${mobilePlanId === plan.id ? 'bg-black text-white' : 'bg-white text-black'}`}><span className="block">{plan.name}</span><span className="mt-1 block text-[10px] font-medium normal-case">${plan.price} {plan.duration}</span></button>)}
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-12 lg:mb-24 items-stretch">
            {PLAN_SUMMARIES.map((plan) => {
              const capabilities = getCapabilities(plan.id);
              return (
              <div 
                key={plan.name}
                className={`${mobilePlanId === plan.id ? 'block' : 'hidden'} lg:block border-2 border-black p-5 sm:p-8 relative overflow-hidden transition-all ${plan.highlight ? 'bg-black text-white' : 'bg-white text-black'}`}
              >
                <div className="absolute top-0 left-0 bg-green-500 text-black text-[8px] font-bold px-6 py-1 uppercase tracking-widest">
                  {plan.highlight ? 'RECOMMENDED FOR TEAMS' : plan.name === 'ENTERPRISE' ? 'GOVERNANCE' : 'ACTIVE REPOSITORIES'}
                </div>
                <div className="mb-6">
                  <h3 className="font-black text-2xl italic tracking-tighter mb-1">{plan.name}</h3>
                  <p className={`text-[8px] uppercase leading-relaxed ${plan.highlight ? 'text-gray-400' : 'text-gray-500'}`}>
                    {plan.description}
                  </p>
                </div>
                <div className="mb-4"><span className={`inline-block border px-3 py-1 text-[8px] font-bold uppercase tracking-widest ${plan.highlight ? 'border-gray-600 text-gray-300' : 'border-gray-300 text-gray-600'}`}>{plan.name === 'PRO' ? 'Individual / small team' : plan.name === 'PRO QUANTUM' ? 'Automated PR coverage' : 'Audit & governance'}</span></div>
                <div className="flex items-end gap-1 mb-8">
                  <span className="text-5xl font-light tabular-nums tracking-tighter italic">${plan.price}</span>
                  <span className={`text-[10px] font-bold uppercase mb-2 ${plan.highlight ? 'text-gray-400' : 'text-gray-500'}`}>
                    {plan.duration}
                  </span>
                </div>
                <dl className={`mb-6 space-y-2 border-y py-4 text-[10px] ${plan.highlight ? 'border-gray-700 text-gray-300' : 'border-gray-200 text-gray-600'}`}>
                  <div className="flex justify-between gap-4"><dt>Tracked repositories</dt><dd className="font-bold">Up to {capabilities.MAX_REPOS.toLocaleString()}</dd></div>
                  <div className="flex justify-between gap-4"><dt>Metadata retention</dt><dd className="font-bold">{capabilities.RETENTION_DAYS} days</dd></div>
                  <div className="flex justify-between gap-4"><dt>API requests / month</dt><dd className="font-bold">{capabilities.API_REQUESTS_PER_MONTH ? capabilities.API_REQUESTS_PER_MONTH.toLocaleString() : 'No allowance'}</dd></div>
                  <div className="flex justify-between gap-4"><dt>Hosted scans / month</dt><dd className="font-bold">{capabilities.SCAN_RUNS_PER_MONTH.toLocaleString()}</dd></div>
                  <div className="flex justify-between gap-4"><dt>Groups / members / shared repos*</dt><dd className="font-bold">{capabilities.MAX_GROUPS} / {capabilities.MAX_GROUP_MEMBERS} / {capabilities.MAX_GROUP_REPOSITORIES}</dd></div>
                  <div className="pt-1 leading-relaxed">API requests and hosted scan runs use separate allowances. *Collaboration limits are initial configuration values subject to commercial review.</div>
                </dl>
                <button
                  disabled={subscribing === plan.name || isPreRelease}
                  onClick={() => handleSubscribe(plan)}
                  className={`block w-full py-4 text-[10px] font-bold uppercase tracking-widest text-center transition-all cursor-pointer ${
                    subscribing === plan.name 
                      ? 'bg-gray-400 text-white cursor-wait' 
                      : isPreRelease
                        ? 'bg-amber-500 text-black hover:bg-amber-400 animate-pulse'
                        : 'bg-black text-white hover:bg-gray-800'
                  }`}
                >
                  {subscribing === plan.name
                    ? 'Processing...'
                    : isPreRelease
                      ? 'Coming Soon — June 10 →'
                      : 'Subscribe →'
                  }
                </button>
                <button
                  onClick={() => {
                    const match = UPGRADE_PLANS.find(p => p.name === plan.name);
                    if (match) setSelectedPlan(match);
                  }}
                  className={`block w-full border-2 py-3 mt-2 text-[9px] font-bold uppercase tracking-widest text-center transition-all cursor-pointer ${plan.highlight ? 'border-white text-white hover:bg-white hover:text-black' : 'border-black text-black hover:bg-black hover:text-white'}`}
                >
                  Details →
                </button>
              </div>
              );
            })}
          </div>

          <div className="lg:hidden">
            <details className="border-2 border-black">
              <summary className="cursor-pointer bg-black p-4 text-xs font-bold uppercase tracking-widest text-white">Compare all plans</summary>
              {renderPlanComparison()}
            </details>
          </div>
          <div className="hidden lg:block">{renderPlanComparison()}</div>

          <div className="mt-12 border-2 border-black bg-white p-6 text-left">
            <h3 className="text-sm font-black uppercase tracking-widest">A note to the community</h3>
            <p className="mt-3 text-xs leading-6 text-gray-600">We welcome community improvements, research and adaptations for individual or organizational workflows, within each repository’s license. The linked Cloud, CLI, Audit and Oracle repositories currently use BUSL terms with different Additional Use Grants; Sentinel Audit’s grant restricts using it in a security tool or service, and Oracle’s grant restricts selling or monetizing it. NOARTEX is released under Apache-2.0. Read the exact license and change date before adapting or redistributing any version. Please credit the project and do not present a fork as an official Sentinel product.</p>
            <div className="mt-3 flex flex-wrap gap-4 text-xs font-bold underline">
              <a href="https://github.com/javier20dev25/sentinel-cloud/blob/master/LICENSE">Cloud license</a>
              <a href="https://github.com/javier20dev25/sentinel-cli/blob/master/LICENSE">CLI license</a>
              <a href="https://github.com/javier20dev25/sentinel-audit/blob/main/LICENSE">Audit license</a>
              <a href="https://github.com/javier20dev25/sentinel-oracle/blob/main/LICENSE">Oracle license</a>
              <a href="https://github.com/javier20dev25/NOARTEX/blob/master/LICENSE">NOARTEX license</a>
            </div>
          </div>
          <div className="mt-6 text-center">
            <span className="text-[8px] text-gray-400 uppercase tracking-widest font-bold">
              Cloud features require a GitHub account. “Quantum” is a plan name; it does not claim quantum-computing detection. Listed prices are application configuration and have not been verified against live PayPal plan details. SSO/SAML, SCIM, managed groups, custom detection rules, contractual SLAs, and dedicated support are not currently available.
            </span>
          </div>

          {isPreRelease && (
            <div className="mt-8 text-center border border-amber-200 bg-amber-50 p-6 max-w-xl mx-auto">
              <div className="text-xs font-bold text-amber-800 uppercase tracking-wider mb-2">
                Notice: Subscriptions open June 10, 2026
              </div>
              <p className="text-[10px] text-amber-700 leading-relaxed">
                 Cloud plans are not yet accepting payments. In the meantime, the CLI is fully free and ready to use — 
                 no account, no billing, no limits.
              </p>
            </div>
          )}
        </div>
      </section>

      {selectedPlan && (
        <PlanDetailsModal
          plan={selectedPlan}
          isOpen={!!selectedPlan}
          onClose={() => setSelectedPlan(null)}
        />
      )}

      <footer className="p-16 text-center border-t border-gray-100 bg-gray-50/50">
        <div className="flex flex-col items-center gap-3">
          <div className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-500">
            SENTINEL {' // '} SECURITY SIGNAL ORCHESTRATOR {' // '} 2026
          </div>
          <div className="text-[10px] font-mono uppercase tracking-widest text-gray-600">
            Engineered by <Link href="/nighttrace" className="font-bold text-black underline underline-offset-2 hover:text-red-600 transition-colors">NIGHTTRACE Security Intelligence</Link> &middot; Directed by <a href="https://github.com/javier20dev25" target="_blank" rel="noopener noreferrer" className="font-bold text-black underline underline-offset-2 hover:text-red-600 transition-colors">Javier Astaroth (@javier20dev25)</a>
          </div>
          <div className="text-[9px] font-mono text-gray-400">
            Research &amp; Security Inquiries: <a href="mailto:nighttracesec@gmail.com" className="underline hover:text-black">nighttracesec@gmail.com</a>
          </div>
        </div>
      </footer>
    </div>
  );
}
