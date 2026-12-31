'use client';

import { useMemo, useEffect, useState } from 'react';
import type { ForensicFinding } from '@/types';

interface AttackPhase {
  id: string;
  label: string;
  icon: string;
  color: string;
  findings: ForensicFinding[];
  riskLevel: number;
}

const PHASE_MAP: Record<string, { phase: string; label: string; icon: string; color: string }> = {
  OUTBOUND_NETWORK: { phase: 'entry', label: 'Network Access', icon: '🌐', color: 'blue' },
  ENV_SECRET_ACCESS: { phase: 'entry', label: 'Secret Access', icon: '🔑', color: 'blue' },
  SUSPICIOUS_IMPORT: { phase: 'entry', label: 'Suspicious Import', icon: '📦', color: 'blue' },
  PULL_REQUEST_TARGET: { phase: 'entry', label: 'PR Target Trigger', icon: '🔀', color: 'blue' },
  JSON_ERROR: { phase: 'entry', label: 'Parse Error', icon: '⚠️', color: 'blue' },
  DIRECT_URL_DEPENDENCY: { phase: 'entry', label: 'Direct URL Dep', icon: '🔗', color: 'blue' },
  DIRECT_URL_IN_LOCKFILE: { phase: 'entry', label: 'Direct URL Lock', icon: '🔗', color: 'blue' },
  DIRECT_URL_IN_PNPM_LOCKFILE: { phase: 'entry', label: 'PNPM Direct URL', icon: '🔗', color: 'blue' },
  TYPOSQUATTING_TYPOSQUATTING: { phase: 'entry', label: 'Typosquatting', icon: '🎣', color: 'blue' },
  TYPOSQUATTING_VISUAL_SPOOF_HOMOGLYPH: { phase: 'entry', label: 'Homoglyph Spoof', icon: '👁️', color: 'blue' },
  TYPOSQUATTING_BRAND_SUFFIX_SPOOF: { phase: 'entry', label: 'Brand Suffix', icon: '🏷️', color: 'blue' },
  TYPOSQUATTING_ATTEMPT: { phase: 'entry', label: 'Typosquat Attempt', icon: '🎣', color: 'blue' },
  OBFUSCATED_TYPOSQUATTING: { phase: 'entry', label: 'Obfuscated Typo', icon: '🕳️', color: 'blue' },
  SUSPICIOUS_RENAMING: { phase: 'entry', label: 'Suspicious Rename', icon: '✏️', color: 'blue' },
  SHELL_INJECTION: { phase: 'entry', label: 'Shell Injection', icon: '💉', color: 'blue' },
  SCOPE_CAMOUFLAGE: { phase: 'entry', label: 'Scope Camouflage', icon: '🎭', color: 'blue' },
  EXTENSION_CAMOUFLAGE: { phase: 'entry', label: 'Extension Spoof', icon: '📁', color: 'blue' },
  IMAGE_MIMICRY: { phase: 'entry', label: 'Image Mimicry', icon: '🖼️', color: 'blue' },
  MALICIOUS_NAME: { phase: 'entry', label: 'Malicious Name', icon: '☠️', color: 'blue' },
  INTENT_MALICIOUS: { phase: 'entry', label: 'Malicious Intent', icon: '🎯', color: 'blue' },
  KNOWN_C2_DOMAIN: { phase: 'entry', label: 'C2 Domain', icon: '🌐', color: 'blue' },
  SUSPICIOUS_C2_URL: { phase: 'entry', label: 'Suspicious C2 URL', icon: '🔗', color: 'blue' },
  REGISTRY_OVERRIDE: { phase: 'entry', label: 'Registry Override', icon: '📋', color: 'blue' },
  SCOPED_REGISTRY_OVERRIDE: { phase: 'entry', label: 'Scoped Registry', icon: '📋', color: 'blue' },
  YARN_REGISTRY_OVERRIDE: { phase: 'entry', label: 'Yarn Registry', icon: '📋', color: 'blue' },
  LOCKFILE_PARSE_ERROR: { phase: 'entry', label: 'Lockfile Error', icon: '🔒', color: 'blue' },
  PNPM_REGISTRY_OVERRIDE: { phase: 'entry', label: 'PNPM Override', icon: '📋', color: 'blue' },
  NPMRC_SCRIPT_HOOK: { phase: 'entry', label: 'NPMRC Script', icon: '📜', color: 'blue' },
  POTENTIAL_HARDCODED_SECRET: { phase: 'recon', label: 'Secret Recon', icon: '🔍', color: 'yellow' },
  BEHAVIOR_GRAPH: { phase: 'recon', label: 'Behavior Analysis', icon: '📊', color: 'yellow' },
  CONTRIBUTOR_ANOMALY: { phase: 'recon', label: 'Trust Anomaly', icon: '👤', color: 'yellow' },
  CRITICAL_COMPONENT_TARGET: { phase: 'recon', label: 'Component Target', icon: '🎯', color: 'yellow' },
  DISTRIBUTED_RISK_CONCENTRATION: { phase: 'recon', label: 'Risk Concentration', icon: '📈', color: 'yellow' },
  UNCERTAINTY_ASSESSMENT: { phase: 'recon', label: 'Uncertainty', icon: '❓', color: 'yellow' },
  GEOFENCING_LOCALE_CHECK: { phase: 'recon', label: 'Geo Check', icon: '🌍', color: 'yellow' },
  CI_ENVIRONMENT_EVASION: { phase: 'recon', label: 'CI Evasion', icon: '🕵️', color: 'yellow' },
  AST_UNAVAILABLE: { phase: 'recon', label: 'AST Unavailable', icon: '🔍', color: 'yellow' },
  PARSE_ERROR: { phase: 'recon', label: 'Parse Error', icon: '⚠️', color: 'yellow' },
  UNSAFE_EVAL: { phase: 'exploit', label: 'Code Injection', icon: '⚡', color: 'red' },
  DYNAMIC_REQUIRE: { phase: 'exploit', label: 'Dynamic Require', icon: '📥', color: 'red' },
  PROTOTYPE_POLLUTION: { phase: 'exploit', label: 'Proto Pollution', icon: '🧬', color: 'red' },
  OS_COMMAND_EXECUTION: { phase: 'exploit', label: 'Command Exec', icon: '💻', color: 'red' },
  OS_COMMAND_INJECTION: { phase: 'exploit', label: 'OS Injection', icon: '💉', color: 'red' },
  SQL_INJECTION_RISK: { phase: 'exploit', label: 'SQL Injection', icon: '🗃️', color: 'red' },
  DOM_XSS: { phase: 'exploit', label: 'DOM XSS', icon: '🌍', color: 'red' },
  DOM_XSS_INJECTION: { phase: 'exploit', label: 'DOM Injection', icon: '🌍', color: 'red' },
  KNOWN_SINK_CALL: { phase: 'exploit', label: 'Sink Call', icon: '⚡', color: 'red' },
  DYNAMIC_EXECUTION: { phase: 'exploit', label: 'Dynamic Exec', icon: '⚡', color: 'red' },
  STRING_CONCAT_SINK: { phase: 'exploit', label: 'String Sink', icon: '🧵', color: 'red' },
  BASE64_DECODE_SIGNATURE: { phase: 'exploit', label: 'Base64 Decode', icon: '🔐', color: 'red' },
  DETERMINISTIC_REVERSE_SHELL: { phase: 'exploit', label: 'Reverse Shell', icon: '🐚', color: 'red' },
  OBFUSCATED_SINK_CONSTRUCTION: { phase: 'exploit', label: 'Obfuscated Sink', icon: '🌀', color: 'red' },
  OBFUSCATED_SINK_CHARCODE: { phase: 'exploit', label: 'Charcode Sink', icon: '🔣', color: 'red' },
  PROXY_WRAPPED_SINK: { phase: 'exploit', label: 'Proxy Sink', icon: '🔄', color: 'red' },
  PROTOTYPE_POLLUTION_VECTOR: { phase: 'exploit', label: 'PP Vector', icon: '🧬', color: 'red' },
  PROTOTYPE_POLLUTION_JSON_PAYLOAD: { phase: 'exploit', label: 'PP JSON', icon: '🧬', color: 'red' },
  PROTOTYPE_POLLUTION_ASSIGNMENT: { phase: 'exploit', label: 'PP Assignment', icon: '🧬', color: 'red' },
  DYNAMIC_GLOBAL_ACCESS: { phase: 'exploit', label: 'Dynamic Global', icon: '🌐', color: 'red' },
  NETWORK_TO_EXEC_CHAIN: { phase: 'exploit', label: 'Net-to-Exec', icon: '🔗', color: 'red' },
  EXPLOITATION_PATH: { phase: 'exploit', label: 'Exploit Path', icon: '🗺️', color: 'red' },
  OS_PROCESS_INVOCATION: { phase: 'exploit', label: 'Process Invoke', icon: '⚙️', color: 'red' },
  OS_CAPABILITY_IMPORT: { phase: 'persist', label: 'OS Capability', icon: '🛠️', color: 'purple' },
  SHELL_PIVOT: { phase: 'persist', label: 'Shell Pivot', icon: '🐚', color: 'purple' },
  MALICIOUS_DOWNLOAD_EXEC_CHAIN: { phase: 'persist', label: 'Download & Exec', icon: '⬇️', color: 'purple' },
  MALICIOUS_LIFECYCLE_SCRIPT: { phase: 'persist', label: 'Lifecycle Script', icon: '📜', color: 'purple' },
  STAGED_KILL_CHAIN: { phase: 'persist', label: 'Kill Chain', icon: '⛓️', color: 'purple' },
  HYBRID_EXPLOITATION_CHAIN: { phase: 'persist', label: 'Hybrid Chain', icon: '🔀', color: 'purple' },
  CUSTOM_EXPLOITATION_CHAIN: { phase: 'persist', label: 'Custom Chain', icon: '⚙️', color: 'purple' },
  BEHAVIOR_SUSPICIOUS: { phase: 'persist', label: 'Suspicious Behavior', icon: '👁️', color: 'purple' },
  TRANSITIVE_MALICIOUS_LIFECYCLE_SCRIPT: { phase: 'persist', label: 'Transitive Lifecycle', icon: '📜', color: 'purple' },
  SUSPICIOUS_LIFECYCLE_SCRIPT: { phase: 'persist', label: 'Suspicious Lifecycle', icon: '📜', color: 'purple' },
  TRANSITIVE_SUSPICIOUS_LIFECYCLE_SCRIPT: { phase: 'persist', label: 'Transitive Susp Lifecycle', icon: '📜', color: 'purple' },
  ENTROPY_CRITICAL: { phase: 'persist', label: 'High Entropy', icon: '🎲', color: 'purple' },
  INVISIBLE_UNICODE_CRITICAL: { phase: 'persist', label: 'Invisible Unicode', icon: '👻', color: 'purple' },
  INVISIBLE_UNICODE_WARNING: { phase: 'persist', label: 'Suspicious Unicode', icon: '👻', color: 'purple' },
  OBFUSCATED_HEX_PAYLOAD: { phase: 'persist', label: 'Hex Payload', icon: '🔢', color: 'purple' },
  MALICIOUS_DEPENDENCY: { phase: 'persist', label: 'Malicious Dep', icon: '📦', color: 'purple' },
  CREDENTIAL_EXFILTRATION: { phase: 'exfil', label: 'Credential Exfil', icon: '🏴', color: 'red' },
  HARDCODED_SECRET: { phase: 'exfil', label: 'Hardcoded Secret', icon: '🔒', color: 'red' },
  SENSITIVE_PATH_ACCESS: { phase: 'exfil', label: 'Path Traversal', icon: '📁', color: 'red' },
  ENV_FILE_LEAK: { phase: 'exfil', label: 'Env File Leak', icon: '📄', color: 'red' },
  FILE_EXFILTRATION: { phase: 'exfil', label: 'File Exfil', icon: '📤', color: 'red' },
  EXFILTRATION_CHANNEL: { phase: 'exfil', label: 'Exfil Channel', icon: '📡', color: 'red' },
  PROXY_INJECTION: { phase: 'exfil', label: 'Proxy Injection', icon: '🔀', color: 'red' },
  YARN_PROXY_INJECTION: { phase: 'exfil', label: 'Yarn Proxy', icon: '🔀', color: 'red' },
  HARDCODED_AUTH_TOKEN: { phase: 'exfil', label: 'Auth Token', icon: '🔑', color: 'red' },
  AUTH_BYPASS: { phase: 'exfil', label: 'Auth Bypass', icon: '🚪', color: 'red' },
  TRANSITIVE_DIRECT_URL_DEP: { phase: 'exfil', label: 'Transitive URL Dep', icon: '🔗', color: 'red' },
  DESTRUCTIVE_COMMAND: { phase: 'impact', label: 'Destructive', icon: '💥', color: 'orange' },
  REGISTRY_POISONING: { phase: 'impact', label: 'Registry Poison', icon: '☠️', color: 'orange' },
  MISSING_INTEGRITY_HASH: { phase: 'impact', label: 'Missing Integrity', icon: '🔓', color: 'orange' },
  TRANSITIVE_MISSING_INTEGRITY: { phase: 'impact', label: 'Transitive Missing Integrity', icon: '🔓', color: 'orange' },
  PHANTOM_DEPENDENCY: { phase: 'impact', label: 'Phantom Dep', icon: '👻', color: 'orange' },
  DEPENDENCY_RISK_SCORE: { phase: 'impact', label: 'Dep Risk Score', icon: '📊', color: 'orange' },
  TRANSITIVE_MALICIOUS_LIFECYCLE: { phase: 'impact', label: 'Transitive Malicious', icon: '📜', color: 'orange' },
};

const PHASE_ORDER = ['entry', 'recon', 'exploit', 'persist', 'exfil', 'impact'] as const;
const PHASE_LABELS: Record<string, string> = {
  entry: 'Entry',
  recon: 'Reconnaissance',
  exploit: 'Exploitation',
  persist: 'Persistence',
  exfil: 'Exfiltration',
  impact: 'Impact',
};
const PHASE_COLORS: Record<string, { border: string; bg: string; text: string; glow: string }> = {
  entry: { border: 'border-blue-500/50', bg: 'bg-blue-950/20', text: 'text-blue-400', glow: 'rgba(59,130,246,0.15)' },
  recon: { border: 'border-yellow-500/50', bg: 'bg-yellow-950/20', text: 'text-yellow-400', glow: 'rgba(234,179,8,0.15)' },
  exploit: { border: 'border-red-500/50', bg: 'bg-red-950/20', text: 'text-red-400', glow: 'rgba(239,68,68,0.15)' },
  persist: { border: 'border-purple-500/50', bg: 'bg-purple-950/20', text: 'text-purple-400', glow: 'rgba(168,85,247,0.15)' },
  exfil: { border: 'border-orange-500/50', bg: 'bg-orange-950/20', text: 'text-orange-400', glow: 'rgba(249,115,22,0.15)' },
  impact: { border: 'border-rose-500/50', bg: 'bg-rose-950/20', text: 'text-rose-400', glow: 'rgba(244,63,94,0.15)' },
};

interface Props {
  findings: ForensicFinding[];
}

export default function AttackPathFlow({ findings }: Props) {
  const [activePhase, setActivePhase] = useState<string | null>(null);
  const [animPhase, setAnimPhase] = useState(0);

  const phases = useMemo(() => {
    const phaseMap = new Map<string, AttackPhase>();

    for (const f of findings) {
      const mapping = PHASE_MAP[f.type];
      if (!mapping) continue;

      const phase = mapping.phase;
      if (!phaseMap.has(phase)) {
        phaseMap.set(phase, {
          id: phase,
          label: PHASE_LABELS[phase] || phase,
          icon: mapping.icon,
          color: mapping.color,
          findings: [],
          riskLevel: 0,
        });
      }
      const entry = phaseMap.get(phase)!;
      entry.findings.push(f);
      entry.riskLevel = Math.max(entry.riskLevel, f.riskLevel || 0);
    }

    return PHASE_ORDER
      .map(p => phaseMap.get(p))
      .filter((p): p is AttackPhase => p !== undefined);
  }, [findings]);

  useEffect(() => {
    if (phases.length === 0) return;
    const timer = setInterval(() => {
      setAnimPhase(prev => (prev < phases.length - 1 ? prev + 1 : prev));
    }, 800);
    return () => clearInterval(timer);
  }, [phases.length]);

  if (phases.length === 0) return null;

  return (
    <div className="pt-8 border-t border-white/5 space-y-6">
      <h3 className="text-[11px] font-black uppercase tracking-[0.3em] text-white/90">
        Attack_Vector_Topology
        <span className="text-[8px] text-gray-600 ml-2 font-normal normal-case">
          ({phases.length} phases)
        </span>
      </h3>

      <div className="bg-[#030303] border border-white/5 rounded-xl p-4 md:p-8 relative overflow-visible">
        <div className="absolute inset-0 forensic-grid opacity-10 pointer-events-none rounded-xl" />

        <div className="flex flex-wrap items-center justify-center gap-3 md:gap-6 relative z-10 w-full py-2">
          {phases.map((phase, idx) => {
            const colors = PHASE_COLORS[phase.id] || PHASE_COLORS.exploit;
            const isActive = activePhase === phase.id;
            const isAnimated = idx <= animPhase;
            const severityColor = phase.riskLevel >= 8 ? 'text-red-400' : phase.riskLevel >= 5 ? 'text-yellow-400' : 'text-gray-400';

            return (
              <div key={phase.id} className="flex items-center gap-2 md:gap-4">
                {/* Phase node */}
                <div
                  className="flex flex-col items-center gap-2 shrink-0 cursor-pointer transition-all duration-500 hover:scale-105 relative"
                  onMouseEnter={() => setActivePhase(phase.id)}
                  onMouseLeave={() => setActivePhase(null)}
                >
                  <div
                    className={`relative w-14 h-14 rounded-full border-2 ${colors.border} ${colors.bg} flex items-center justify-center transition-all duration-700 ${
                      isAnimated ? 'opacity-100 scale-100' : 'opacity-0 scale-50'
                    }`}
                    style={{
                      boxShadow: isActive ? `0 0 30px ${colors.glow}` : 'none',
                      transitionDelay: `${idx * 200}ms`,
                    }}
                  >
                    <span className="text-xl">{phase.icon}</span>
                    {isAnimated && (
                      <div
                        className={`absolute inset-0 rounded-full border ${colors.border} animate-ping opacity-30`}
                        style={{ animationDelay: `${idx * 200}ms` }}
                      />
                    )}
                    {/* Risk indicator dot */}
                    <div
                      className={`absolute -top-1 -right-1 w-3 h-3 rounded-full ${
                        phase.riskLevel >= 8 ? 'bg-red-500' : phase.riskLevel >= 5 ? 'bg-yellow-500' : 'bg-gray-500'
                      } ${isAnimated ? 'animate-pulse' : ''}`}
                    />
                  </div>

                  <div className={`text-[9px] uppercase font-bold text-center ${colors.text}`}>
                    {phase.label}
                  </div>

                  {/* Finding count badge */}
                  <div className={`text-[8px] ${severityColor} font-mono`}>
                    {phase.findings.length} finding{phase.findings.length !== 1 ? 's' : ''}
                  </div>

                  {/* Inline findings on hover */}
                  {isActive && (
                    <div className="absolute top-full mt-3 left-1/2 -translate-x-1/2 w-72 bg-[#09090b]/95 border border-white/20 rounded-xl p-4 z-[100] shadow-[0_0_35px_rgba(0,0,0,0.95)] backdrop-blur-md">
                      <div className="text-[10px] font-bold text-white mb-2 uppercase tracking-wider border-b border-white/10 pb-1 flex items-center justify-between">
                        <span>{phase.label}</span>
                        <span className="text-gray-400 font-normal">{phase.findings.length} findings</span>
                      </div>
                      {phase.findings.map((f, fi) => (
                        <div key={fi} className="text-[10px] text-gray-400 mb-2 last:mb-0 border-b border-gray-800 last:border-0 pb-1 last:pb-0">
                          <div className="flex items-center justify-between">
                            <span className="text-white/80 font-mono text-[9px]">{f.type}</span>
                            <span className={`text-[9px] ${f.riskLevel && f.riskLevel >= 8 ? 'text-red-400' : 'text-gray-500'}`}>
                              risk {f.riskLevel || '?'}
                            </span>
                          </div>
                          {f._file && (
                            <div className="text-[8px] text-gray-600 truncate mt-0.5">{f._file}:{f.line_number || '?'}</div>
                          )}
                          {(f.description || f.message) && (
                            <div className="text-[8px] text-gray-500 truncate mt-0.5">{f.description || f.message}</div>
                          )}
                          {(f.evidence || f.snippet) && (
                            <pre className="mt-0.5 text-[7px] text-gray-600 bg-white/5 p-1 rounded overflow-x-auto whitespace-pre-wrap max-h-16">{f.evidence || f.snippet}</pre>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Edge between phases */}
                {idx < phases.length - 1 && (
                  <div className="relative w-12 md:w-16 shrink-0">
                    <div className={`h-0.5 w-full bg-gradient-to-r ${colors.border.replace('border-', 'from-')} to-current opacity-40`}
                      style={{ color: PHASE_COLORS[phases[idx + 1]?.id]?.border?.replace('border-', '') || 'gray' }}
                    />
                    {/* Animated arrow */}
                    {isAnimated && (
                      <div
                        className="absolute -top-1 left-0 text-[8px] text-white/30 animate-pulse"
                        style={{
                          animation: `flowRight 1.5s ease-in-out infinite`,
                          animationDelay: `${idx * 300}ms`,
                        }}
                      >
                        ▶
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
