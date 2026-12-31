'use client';

import React from 'react';

export interface RepoCardProps {
  id?: string;
  name: string;
  fullName?: string;
  isPrivate?: boolean;
  baselineRisk?: number;
  mode?: 'tracked' | 'picker';
  onOpen?: () => void;
  onShare?: () => void;
  onDecommission?: () => void;
  onAdd?: () => void;
}

type RepoStatus = 'unscanned' | 'scanning' | 'clean' | 'warning' | 'critical';

function getRepoStatus(baselineRisk?: number): RepoStatus {
  if (baselineRisk === undefined) return 'unscanned';
  if (baselineRisk >= 80) return 'critical';
  if (baselineRisk >= 40) return 'warning';
  return 'clean';
}

const REPO_THEMES = {
  unscanned: {
    ledColor: 'bg-amber-300 shadow-[0_0_8px_#fde047]',
    statusText: 'PENDING SIGNAL',
    artText: 'text-[#fffbeb]',
    previewHeaderBg: 'bg-[#8a6a1c]/50 text-[#fde047] border-[#c9a227]/50',
    previewBoxBg: 'bg-[#2a2009]/70 border-[#c9a227]/50 text-[#fffbeb]',
  },
  scanning: {
    ledColor: 'bg-cyan-300 shadow-[0_0_10px_#22d3ee] animate-ping',
    statusText: 'CONNECTING...',
    artText: 'text-cyan-100',
    previewHeaderBg: 'bg-cyan-900/60 text-cyan-200 border-cyan-400/40',
    previewBoxBg: 'bg-cyan-950/70 border-cyan-400/40 text-cyan-100',
  },
  clean: {
    ledColor: 'bg-amber-300 shadow-[0_0_8px_#fde047]',
    statusText: 'SIGNAL STABLE',
    artText: 'text-[#fffbeb]',
    previewHeaderBg: 'bg-[#8a6a1c]/40 text-[#fde047] border-[#c9a227]/40',
    previewBoxBg: 'bg-[#241c06]/70 border-[#c9a227]/40 text-[#fffbeb]',
  },
  warning: {
    ledColor: 'bg-orange-400 shadow-[0_0_8px_#fb923c]',
    statusText: 'RISK DETECTED',
    artText: 'text-orange-200',
    previewHeaderBg: 'bg-orange-900/60 text-orange-200 border-orange-500/50',
    previewBoxBg: 'bg-orange-950/80 border-orange-500/50 text-orange-100',
  },
  critical: {
    ledColor: 'bg-red-500 shadow-[0_0_10px_#ef4444] animate-pulse',
    statusText: 'CRITICAL THREAT',
    artText: 'text-red-200',
    previewHeaderBg: 'bg-red-900/70 text-red-200 border-red-500/60',
    previewBoxBg: 'bg-red-950/90 border-red-500/60 text-red-100',
  },
};

const STATUS_MESSAGE: Record<RepoStatus, string> = {
  unscanned: 'Repo ready for Sentinel scan. Baseline not yet established.',
  scanning: 'Establishing baseline intelligence on signal source...',
  clean: 'Baseline verified. Signal source certified stable.',
  warning: 'Elevated baseline risk. Scheduled for deep forensics review.',
  critical: 'Critical baseline risk. Immediate quarantine recommended.',
};

export default function RepoCard({
  name,
  fullName,
  isPrivate,
  baselineRisk,
  mode = 'tracked',
  onOpen,
  onShare,
  onDecommission,
  onAdd,
}: RepoCardProps) {
  const status = getRepoStatus(baselineRisk);
  const theme = REPO_THEMES[status];
  const owner = (fullName || name).split('/')[0];
  const repoName = (fullName || name).split('/')[1] || name;
  const riskLabel = baselineRisk !== undefined ? `${Math.round(baselineRisk)} / 100` : 'N/A';

  return (
    <div
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('button')) return;
        if (mode === 'picker') onAdd?.();
        else onOpen?.();
      }}
      role={mode === 'picker' ? 'button' : 'link'}
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          if (mode === 'picker') onAdd?.();
          else onOpen?.();
        }
      }}
      className={`relative w-full rounded-[18px] p-3 pokemon-card-frame-royal-gold repo-card-gold-shimmer holo-card-sheen text-slate-900 font-sans shadow-2xl transition-all duration-300 hover:-translate-y-2 hover:shadow-[0_20px_45px_rgba(212,175,55,0.6)] select-none flex flex-col justify-between overflow-hidden group cursor-pointer`}
    >
      {/* Outer Metallic Foil Bevel */}
      <div className="absolute inset-0 rounded-[18px] border-2 border-white/40 pointer-events-none z-20" />

      {/* TOP HEADER SECTION */}
      <div className="relative z-10 flex items-center justify-between mb-1.5 px-0.5">
        {/* Slanted Title Badge */}
        <div className="px-3 py-1 rounded-br-lg rounded-tl-sm font-black tracking-tighter text-sm uppercase shadow-sm bg-gradient-to-b from-[#fde047] via-[#eab308] to-[#a8791c] text-[#451a03] border border-[#fff8d6]/70 italic transform -skew-x-6">
          {mode === 'picker' ? 'TARGET NODE' : (owner ? `@${owner.slice(0, 14)}` : 'REPOSITORY')}
        </div>

        {/* Right Status & LED Indicator */}
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] font-mono font-black uppercase tracking-wider text-[#2d2103] drop-shadow-[0_1px_1px_rgba(255,255,255,0.5)]">
            {theme.statusText}
          </span>
          <div className={`w-2.5 h-2.5 rounded-full border border-black/40 ${theme.ledColor}`} />
        </div>
      </div>

      {/* SUBHEADER TYPE CATEGORY */}
      <div className="text-[9px] font-mono font-black tracking-widest text-[#2d2103]/90 uppercase px-1 mb-2">
        GOLD SIGNAL SOURCE {isPrivate ? '· PRIVATE ARTIFACT' : '· PUBLIC NODE'}
      </div>

      {/* CENTER ARTWORK WINDOW */}
      <div className="relative z-10 w-full h-[130px] rounded-xl border-2 border-[#2d2103]/40 repo-gold-art-screen p-3 flex flex-col justify-center items-center overflow-hidden shadow-inner mb-3">
        {/* Horizontal Scanline Overlay */}
        <div className="absolute inset-0 bg-repeat-y bg-cover opacity-20 pointer-events-none z-0" style={{ backgroundImage: 'linear-gradient(rgba(0,0,0,0) 50%, rgba(0,0,0,0.5) 50%)', backgroundSize: '100% 4px' }} />

        {/* Background Emblem Watermark (Vault / Shield) */}
        <div className="absolute right-2 bottom-1 pointer-events-none z-0 opacity-20">
          <svg width="100" height="100" viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg" className="stroke-[#fde047]/30">
            <path d="M50 5 L92 20 V50 C92 74 74 92 50 98 C26 92 8 74 8 50 V20 Z" strokeWidth="5" fill="rgba(0,0,0,0.3)" />
            <line x1="50" y1="20" x2="50" y2="80" strokeWidth="5" />
            <line x1="20" y1="40" x2="80" y2="60" strokeWidth="5" />
            <circle cx="50" cy="80" r="8" strokeWidth="5" />
          </svg>
        </div>

        {/* High-Contrast Centered Repo Name Badge */}
        <div className="relative z-10 w-full max-w-[94%] bg-black/85 backdrop-blur-md border border-amber-400/50 rounded-lg py-2 px-3 flex flex-col items-center justify-center text-center shadow-[0_4px_16px_rgba(0,0,0,0.85)]">
          <span className="text-[8px] font-mono font-bold uppercase tracking-widest text-amber-400/90 mb-0.5 flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
            SIGNAL NODE
          </span>
          <h3 
            className="text-sm sm:text-base font-mono font-black uppercase tracking-tight text-white drop-shadow-[0_2px_4px_rgba(0,0,0,1)] line-clamp-2 w-full break-all"
            title={repoName}
          >
            {repoName}
          </h3>
        </div>
      </div>

      {/* OWNER & RISK ROW */}
      <div className="relative z-10 flex items-center justify-between px-1 mb-2.5">
        <div className="flex items-center gap-2">
          {/* Gold Coin Avatar Placeholder */}
          <div className="w-10 h-10 rounded-full border-2 border-[#fde047] shadow-md overflow-hidden bg-gradient-to-b from-[#f5e08a] via-[#c9a227] to-[#7c5c12] shrink-0 flex items-center justify-center">
            <span className="text-sm font-black text-[#2d2103]">{owner.charAt(0).toUpperCase()}</span>
          </div>
          <span className="text-xs font-black tracking-tight text-[#1a1404] drop-shadow-[0_1px_1px_rgba(255,255,255,0.5)]">
            {owner}
          </span>
        </div>

        <span className="text-[10px] font-mono font-bold text-[#2d2103]/90">
          {riskLabel} RISK
        </span>
      </div>

      {/* STATUS / THREAT PREVIEW SECTION */}
      <div className="relative z-10 mb-3">
        {/* Header Tab */}
        <div className={`inline-block px-2.5 py-0.5 rounded-t-md text-[8px] font-black uppercase tracking-widest border-t border-x shadow-sm mb-0 transform -skew-x-3 ${theme.previewHeaderBg}`}>
          SIGNAL / BASELINE PREVIEW
        </div>

        {/* Gold Foil Inner Text Box */}
        <div className={`w-full rounded-b-lg rounded-tr-lg border-2 p-2.5 min-h-[64px] flex flex-col justify-center shadow-inner ${theme.previewBoxBg}`}>
          <p className="text-[10px] leading-snug font-mono font-medium">
            {STATUS_MESSAGE[status]}
          </p>
        </div>
      </div>

      {/* BOTTOM EMBOSSED ACTION BUTTON */}
      <div className="relative z-10 flex items-center gap-1.5">
        {mode === 'picker' ? (
          <button
            onClick={(e) => { e.stopPropagation(); onAdd?.(); }}
            className="w-full py-2.5 px-4 rounded-xl text-xs font-black uppercase tracking-widest text-center transition-all duration-150 transform active:scale-95 bg-gradient-to-b from-[#fde047] via-[#eab308] to-[#a8791c] hover:from-[#fef08a] hover:to-[#ca8a04] text-[#451a03] border border-[#fef08a]/80 shadow-[inset_0_1px_1px_rgba(255,255,255,0.8),0_4px_10px_rgba(0,0,0,0.5)]"
          >
            ADD TO DASHBOARD
          </button>
        ) : (
          <>
            <button
              onClick={(e) => { e.stopPropagation(); onOpen?.(); }}
              className="flex-1 py-2.5 px-3 rounded-xl text-xs font-black uppercase tracking-widest text-center transition-all duration-150 transform active:scale-95 bg-gradient-to-b from-[#fde047] via-[#eab308] to-[#a8791c] hover:from-[#fef08a] hover:to-[#ca8a04] text-[#451a03] border border-[#fef08a]/80 shadow-[inset_0_1px_1px_rgba(255,255,255,0.8),0_4px_10px_rgba(0,0,0,0.5)]"
            >
              ANALYZE NODE
            </button>
            {onShare && (
              <button
                onClick={(e) => { e.stopPropagation(); onShare(); }}
                className="w-8 h-8 rounded-lg bg-black/20 hover:bg-blue-600 hover:text-white border border-black/20 text-[#1a1404] text-xs font-bold transition-colors flex items-center justify-center shrink-0"
                title="Share access"
              >
                ⛁
              </button>
            )}
            {onDecommission && (
              <button
                onClick={(e) => { e.stopPropagation(); onDecommission(); }}
                className="w-8 h-8 rounded-lg bg-black/20 hover:bg-red-600 hover:text-white border border-black/20 text-[#1a1404] text-xs font-bold transition-colors flex items-center justify-center shrink-0"
                title="Decommission"
              >
                X
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}