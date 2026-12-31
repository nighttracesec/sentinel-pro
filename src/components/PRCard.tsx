'use client';

import React from 'react';

export interface FindingPreview {
  rule: string;
  severity?: string;
  file?: string;
  desc?: string;
  riskLevel?: number;
}

export interface PRCardProps {
  number: number;
  title: string;
  author: { login: string; avatar_url: string };
  createdAt: string;
  state: string;
  scanStatus: 'unscanned' | 'scanning' | 'clean' | 'warning' | 'critical';
  riskScore?: number;
  findingsCount?: number;
  topFindings?: FindingPreview[];
  onScan: () => void;
  onViewResults: () => void;
  onOrchestrator: () => void;
  onRemove: () => void;
  isScanning: boolean;
  hasResults: boolean;
  hasUpdate?: boolean;
  engineVersionLabel?: string;
  engineVersion?: number;
  languages?: string[];
}

const CARD_THEMES = {
  unscanned: {
    frameClass: 'pokemon-card-frame-green',
    innerBorder: 'border-[#4d7c0f]/60',
    titleBadgeBg: 'bg-[#a3e635] text-[#1a3a0a]',
    statusText: 'PENDING SCAN',
    ledColor: 'bg-emerald-400 shadow-[0_0_8px_#34d399]',
    artText: 'text-[#fef08a]',
    previewHeaderBg: 'bg-[#4d7c0f]/40 text-[#d9f99d] border-[#a3e635]/40',
    previewBoxBg: 'bg-[#15341a]/60 border-[#a3e635]/40 text-[#ecfdf5]',
    btnBg: 'bg-gradient-to-b from-[#84cc16] via-[#65a30d] to-[#4d7c0f] hover:from-[#a3e635] hover:to-[#65a30d] text-[#0f2905] border border-[#d9f99d]/60 shadow-[inset_0_1px_1px_rgba(255,255,255,0.7),0_4px_10px_rgba(0,0,0,0.5)]',
    watermarkColor: 'stroke-[#a3e635]/15',
  },
  scanning: {
    frameClass: 'pokemon-card-frame-gold animate-star-power-cosmic shadow-[0_0_35px_rgba(250,204,21,0.6)] ring-2 ring-yellow-400/80',
    innerBorder: 'border-yellow-400/80',
    titleBadgeBg: 'bg-gradient-to-r from-yellow-300 via-pink-400 to-cyan-400 text-slate-950 font-black',
    statusText: '★ POWER SCANNING...',
    ledColor: 'bg-yellow-300 shadow-[0_0_14px_#fde047] animate-ping',
    artText: 'text-yellow-200',
    previewHeaderBg: 'bg-yellow-950/70 text-yellow-200 border-yellow-400/60',
    previewBoxBg: 'bg-slate-950/90 border-yellow-400/60 text-yellow-100',
    btnBg: 'bg-gradient-to-r from-yellow-400 via-pink-500 to-cyan-400 text-slate-950 border border-white/80 shadow-[0_0_18px_rgba(250,204,21,0.85)] cursor-wait font-black animate-pulse',
    watermarkColor: 'stroke-yellow-400/30',
  },
  clean: {
    frameClass: 'pokemon-card-frame-gold',
    innerBorder: 'border-[#854d0e]/60',
    titleBadgeBg: 'bg-[#fde047] text-[#451a03]',
    statusText: 'SCANNED & SAFE',
    ledColor: 'bg-amber-300 shadow-[0_0_8px_#fde047]',
    artText: 'text-[#fef08a]',
    previewHeaderBg: 'bg-[#854d0e]/40 text-[#fef08a] border-[#fde047]/40',
    previewBoxBg: 'bg-[#3a2007]/60 border-[#fde047]/40 text-[#fffbeb]',
    btnBg: 'bg-gradient-to-b from-[#fde047] via-[#eab308] to-[#ca8a04] hover:from-[#fef08a] hover:to-[#ca8a04] text-[#451a03] border border-[#fef08a]/80 shadow-[inset_0_1px_1px_rgba(255,255,255,0.8),0_4px_10px_rgba(0,0,0,0.5)]',
    watermarkColor: 'stroke-[#fde047]/20',
  },
  warning: {
    frameClass: 'pokemon-card-frame-gold',
    innerBorder: 'border-orange-600/60',
    titleBadgeBg: 'bg-orange-400 text-orange-950',
    statusText: 'RISK DETECTED',
    ledColor: 'bg-orange-400 shadow-[0_0_8px_#fb923c]',
    artText: 'text-orange-200',
    previewHeaderBg: 'bg-orange-900/40 text-orange-200 border-orange-400/40',
    previewBoxBg: 'bg-orange-950/70 border-orange-400/40 text-orange-100',
    btnBg: 'bg-gradient-to-b from-orange-400 via-orange-600 to-orange-700 hover:from-orange-300 hover:to-orange-600 text-orange-950 border border-orange-200/80 shadow-[inset_0_1px_1px_rgba(255,255,255,0.7),0_4px_10px_rgba(0,0,0,0.5)]',
    watermarkColor: 'stroke-orange-400/20',
  },
  critical: {
    frameClass: 'pokemon-card-frame-red',
    innerBorder: 'border-red-600/60',
    titleBadgeBg: 'bg-red-400 text-red-950',
    statusText: 'CRITICAL THREAT',
    ledColor: 'bg-red-500 shadow-[0_0_10px_#ef4444] animate-pulse',
    artText: 'text-red-200',
    previewHeaderBg: 'bg-red-900/60 text-red-200 border-red-400/50',
    previewBoxBg: 'bg-red-950/80 border-red-400/50 text-red-100',
    btnBg: 'bg-gradient-to-b from-red-400 via-red-600 to-red-800 hover:from-red-300 hover:to-red-700 text-white border border-red-200/80 shadow-[inset_0_1px_1px_rgba(255,255,255,0.7),0_4px_10px_rgba(0,0,0,0.5)]',
    watermarkColor: 'stroke-red-400/20',
  },
};

function getScanStatus(
  scanStatus: PRCardProps['scanStatus'],
  riskScore?: number,
  isScanning?: boolean,
): PRCardProps['scanStatus'] {
  if (isScanning || scanStatus === 'scanning') return 'scanning';
  if (riskScore !== undefined) {
    if (riskScore >= 80) return 'critical';
    if (riskScore >= 40) return 'warning';
    return 'clean';
  }
  if (scanStatus === 'critical') return 'critical';
  if (scanStatus === 'warning') return 'warning';
  if (scanStatus === 'clean') return 'clean';
  return scanStatus;
}

export default function PRCard({
  number,
  title,
  author,
  createdAt,
  scanStatus: rawScanStatus,
  riskScore,
  findingsCount,
  topFindings,
  onScan,
  onViewResults,
  onRemove,
  isScanning,
  hasResults,
  hasUpdate,
  engineVersionLabel,
  engineVersion,
  languages,
}: PRCardProps) {
  const scanStatus = getScanStatus(rawScanStatus, riskScore, isScanning);
  const theme = CARD_THEMES[scanStatus];
  const timeAgo = getTimeAgo(createdAt);
  const primaryFinding = topFindings && topFindings.length > 0 ? topFindings[0] : null;

  const finishAnimation = hasResults
    ? scanStatus === 'critical' || scanStatus === 'warning'
      ? 'animate-detonate-threat'
      : 'animate-detonate-clean'
    : '';

  return (
    <div
      className={`relative w-full max-w-[360px] rounded-[18px] p-3 ${theme.frameClass} ${isScanning ? 'animate-star-power-cosmic' : finishAnimation} holo-card-sheen text-slate-900 font-sans shadow-2xl transition-all duration-300 hover:-translate-y-2 hover:shadow-[0_20px_40px_rgba(0,0,0,0.9)] select-none flex flex-col justify-between overflow-hidden group`}
    >
      {/* Outer Metallic Foil Bevel */}
      <div className="absolute inset-0 rounded-[18px] border-2 border-white/40 pointer-events-none z-20" />

      {/* Cosmic Star Particles on active Power Scan */}
      {isScanning && (
        <div className="absolute inset-0 pointer-events-none z-30 overflow-hidden">
          <div className="absolute top-2 left-3 text-yellow-300 text-xs cosmic-star-particle" style={{ animationDelay: '0s' }}>✦</div>
          <div className="absolute top-6 right-4 text-cyan-300 text-sm cosmic-star-particle" style={{ animationDelay: '0.4s' }}>★</div>
          <div className="absolute bottom-12 left-5 text-pink-300 text-xs cosmic-star-particle" style={{ animationDelay: '0.8s' }}>✧</div>
          <div className="absolute bottom-4 right-8 text-emerald-300 text-sm cosmic-star-particle" style={{ animationDelay: '1.2s' }}>★</div>
        </div>
      )}

      {/* TOP HEADER SECTION */}
      <div className="relative z-10 flex items-center justify-between mb-1.5 px-0.5">
        {/* Slanted Title Badge */}
        <div className={`px-3 py-1 rounded-br-lg rounded-tl-sm font-black tracking-tighter text-sm uppercase shadow-sm ${theme.titleBadgeBg} border border-black/20 italic transform -skew-x-6`}>
          PR #{number}
        </div>

        {/* Right Status & LED Indicator */}
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] font-mono font-black uppercase tracking-wider text-[#1e293b] drop-shadow-[0_1px_1px_rgba(255,255,255,0.4)]">
            {theme.statusText}
          </span>
          <div className={`w-2.5 h-2.5 rounded-full border border-black/40 ${theme.ledColor}`} />
        </div>
      </div>

      {/* SUBHEADER TYPE CATEGORY & DETECTED ECOSYSTEM LANGUAGES */}
      <div className="relative z-10 flex items-center justify-between px-1 mb-2">
        <div className="flex items-center gap-1 flex-wrap">
          {languages && languages.length > 0 ? (
            languages.slice(0, 3).map((lang) => {
              const isAst = lang === 'JavaScript' || lang === 'TypeScript';
              return (
                <span
                  key={lang}
                  className={`text-[8px] font-mono font-black uppercase px-1.5 py-0.5 rounded border tracking-wider flex items-center gap-1 shadow-sm ${
                    isAst
                      ? 'bg-[#042f2e]/90 text-[#5eead4] border-[#14b8a6]/40'
                      : 'bg-[#3b1a03]/90 text-[#fdba74] border-[#f97316]/40'
                  }`}
                  title={isAst ? `${lang}: Full AST Behavioral Analysis` : `${lang}: Static Signature Detection`}
                >
                  <span>{lang.replace(/Script$/, 'S')}</span>
                  <span className={`text-[7px] px-1 py-0.2 rounded font-sans font-bold ${isAst ? 'bg-[#14b8a6] text-black' : 'bg-[#f97316]/40 text-[#ffedd5]'}`}>
                    {isAst ? 'AST' : 'SIG'}
                  </span>
                </span>
              );
            })
          ) : (
            <span className="text-[9px] font-mono font-black tracking-widest text-[#1e293b]/90 uppercase">
              {scanStatus === 'unscanned' ? 'AWAITING AST DETONATION' : 'AST PARSER READY'}
            </span>
          )}
        </div>
        <span className="text-[8px] font-mono font-bold text-[#1e293b]/70 uppercase">
          {scanStatus === 'unscanned' ? 'RAW' : `v${engineVersion || 1}`}
        </span>
      </div>

      {/* CENTER ARTWORK WINDOW */}
      <div className="relative z-10 w-full h-[150px] rounded-xl border-2 border-[#1e293b]/40 pokemon-art-screen p-3 flex flex-col justify-between overflow-hidden shadow-inner mb-3">
        {/* Laser Beam during active scan */}
        {isScanning && <div className="animate-scan-laser" />}

        {/* Horizontal Scanline Overlay */}
        <div className="absolute inset-0 bg-repeat-y bg-cover opacity-30 pointer-events-none z-0" style={{ backgroundImage: 'linear-gradient(rgba(0,0,0,0) 50%, rgba(0,0,0,0.5) 50%)', backgroundSize: '100% 4px' }} />

        {/* Top Title in Artwork */}
        <h3 className={`relative z-10 text-xs font-black uppercase tracking-tight leading-snug font-mono ${theme.artText} drop-shadow-[0_2px_4px_rgba(0,0,0,0.9)] line-clamp-2`}>
          {title || `[TEST] MALICIOUS BUILD SIGNALS`}
        </h3>

        {/* Background Emblem Watermark (Pokeball / Target) */}
        <div className="absolute right-2 bottom-1 pointer-events-none z-0 opacity-25">
          <svg width="100" height="100" viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg" className={theme.watermarkColor}>
            <circle cx="50" cy="50" r="45" strokeWidth="6" />
            <line x1="5" y1="50" x2="95" y2="50" strokeWidth="6" />
            <circle cx="50" cy="50" r="16" fill="#000" strokeWidth="6" />
            <circle cx="50" cy="50" r="6" fill="#fff" />
          </svg>
        </div>
      </div>

      {/* AUTHOR & TIMESTAMP ROW (Inset Avatar Overlapping Art Window) */}
      <div className="relative z-10 flex items-center justify-between px-1 mb-2.5">
        <div className="flex items-center gap-2">
          {/* Circular Inset Avatar */}
          <div className="w-10 h-10 rounded-full border-2 border-[#fef08a] shadow-md overflow-hidden bg-black shrink-0">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={author.avatar_url}
              alt={author.login}
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.target as HTMLImageElement).src = `https://ui-avatars.com/api/?name=${encodeURIComponent(author.login)}&background=111&color=fff&size=40`;
              }}
            />
          </div>
          <span className="text-xs font-black tracking-tight text-[#0f172a] drop-shadow-[0_1px_1px_rgba(255,255,255,0.4)]">
            {author.login}
          </span>
        </div>

        <span className="text-[10px] font-mono font-bold text-[#1e293b]/90">
          {timeAgo}
        </span>
      </div>

      {/* ABILITY / THREAT PREVIEW SECTION */}
      <div className="relative z-10 mb-3">
        {/* Header Tab */}
        <div className={`inline-block px-2.5 py-0.5 rounded-t-md text-[8px] font-black uppercase tracking-widest border-t border-x shadow-sm mb-0 transform -skew-x-3 ${theme.previewHeaderBg}`}>
          ABILITY / THREAT PREVIEW
        </div>

        {/* Shiny Foil Inner Text Box */}
        <div className={`w-full rounded-b-lg rounded-tr-lg border-2 p-2.5 min-h-[64px] flex flex-col justify-center shadow-inner ${theme.previewBoxBg}`}>
          {scanStatus === 'unscanned' && (
            <p className="text-[10px] leading-snug font-mono font-medium">
              Unscanned PR. Ready for Sentinel AST detonation & malware scan.
            </p>
          )}

          {scanStatus === 'scanning' && (
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-[9px] font-black uppercase tracking-widest text-yellow-300">
                <span className="animate-spin text-xs">★</span>
                <span>COSMIC HEURISTICS SCAN ACTIVE</span>
              </div>
              <p className="text-[10px] leading-snug font-mono font-medium text-slate-100 animate-pulse">
                Decompiling AST, tracing taint flows & verifying causal graphs...
              </p>
            </div>
          )}

          {scanStatus === 'clean' && (
            <p className="text-[10px] leading-snug font-mono font-medium">
              0 Security threats detected. Code certified safe for deployment.
            </p>
          )}

          {(scanStatus === 'critical' || scanStatus === 'warning') && (
            <div>
              <div className="text-[10px] font-black uppercase tracking-tight text-white mb-0.5 truncate">
                {primaryFinding?.rule ? primaryFinding.rule.replace(/_/g, ' ') : 'MALICIOUS PATTERN DETECTED'}
              </div>
              <p className="text-[9px] leading-tight font-mono opacity-90 line-clamp-2">
                {primaryFinding?.desc || primaryFinding?.file || `Detected ${findingsCount || 1} high-severity risk item(s) in codebase delta.`}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* BOTTOM EMBOSSED ACTION BUTTON */}
      <div className="relative z-10 flex items-center gap-1.5">
        {!hasResults ? (
          <button
            onClick={onScan}
            disabled={isScanning}
            className={`w-full py-2.5 px-4 rounded-xl text-xs font-black uppercase tracking-widest text-center transition-all duration-150 transform active:scale-95 ${theme.btnBg}`}
          >
            {isScanning ? (
              <span className="flex items-center justify-center gap-1.5">
                <span className="inline-block animate-spin">★</span>
                <span>POWER SCANNING...</span>
              </span>
            ) : (
              'SCAN PR'
            )}
          </button>
        ) : hasUpdate ? (
          <>
            <button
              onClick={onScan}
              disabled={isScanning}
              className={`flex-1 py-2.5 px-3 rounded-xl text-xs font-black uppercase tracking-widest text-center transition-all duration-150 transform active:scale-95 ${theme.btnBg} relative overflow-hidden`}
            >
              {isScanning ? (
                <span className="flex items-center justify-center gap-1 text-[10px]">
                  <span className="animate-spin">★</span>
                  <span>SCANNING...</span>
                </span>
              ) : (
                <>
                  <span className="relative z-10">SCAN WITH UPDATE</span>
                  {engineVersionLabel && (
                    <span className="absolute -top-1 -right-1 bg-yellow-400 text-[8px] font-bold text-black px-1.5 py-0.5 rounded-full leading-none shadow-lg">
                      NEW
                    </span>
                  )}
                </>
              )}
            </button>
            <button
              onClick={onViewResults}
              disabled={isScanning}
              className="flex-1 py-2.5 px-3 rounded-xl text-[10px] font-bold uppercase tracking-wider text-center transition-all duration-150 transform active:scale-95 bg-black/40 hover:bg-white/10 text-gray-300 border border-white/10"
            >
              VER RESULTADOS
            </button>
          </>
        ) : (
          <button
            onClick={onViewResults}
            className={`w-full py-2.5 px-4 rounded-xl text-xs font-black uppercase tracking-widest text-center transition-all duration-150 transform active:scale-95 ${theme.btnBg}`}
          >
            VER RESULTADOS
          </button>
        )}

        <button
          onClick={onRemove}
          className="w-8 h-8 rounded-lg bg-black/20 hover:bg-red-600 hover:text-white border border-black/20 text-[#0f172a] text-xs font-bold transition-colors flex items-center justify-center shrink-0"
          title="Remove Card"
        >
          X
        </button>
      </div>
    </div>
  );
}

function getTimeAgo(dateStr: string): string {
  const then = new Date(dateStr).getTime();
  if (isNaN(then)) return 'unknown';
  const diffMs = Date.now() - then;
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  const months = Math.floor(days / 30);
  return `${months}mo ago`;
}
