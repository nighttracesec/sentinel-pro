'use client';

import React from 'react';
import type { ForensicFinding } from '@/types';

interface AttackSurfaceGridProps {
  findings: ForensicFinding[];
}

interface CategoryData {
  key: string;
  label: string;
  icon: string;
  types: string[];
  count: number;
  maxRisk: number;
  description: string;
}

const CATEGORIES: Omit<CategoryData, 'count' | 'maxRisk'>[] = [
  { key: 'credentials', label: 'Credentials & Secrets', icon: 'SEC', description: 'Hardcoded API tokens, SSH keys, passwords & env leaks', types: ['HARDCODED_SECRET', 'POTENTIAL_HARDCODED_SECRET', 'ENV_SECRET_ACCESS', 'env-file-secrets', 'HARDCODED_AUTH_TOKEN', 'ENV_FILE_LEAK', 'CREDENTIAL_EXFILTRATION'] },
  { key: 'cicd', label: 'CI/CD & Workflows', icon: 'OPS', description: 'GitHub Actions injection, runner permissions & lifecycle scripts', types: ['WORKFLOW_INJECTION', 'UNSAFE_CHECKOUT', 'DESTRUCTIVE_COMMAND', 'workflow-permissions', 'CI_ENVIRONMENT_EVASION', 'GITHUB_PAT', 'GITLAB_TOKEN', 'CIRCLECI_TOKEN', 'JENKINS_TOKEN'] },
  { key: 'dependencies', label: 'Dependencies & Packages', icon: 'PKG', description: 'Known CVEs, unpinned versions & typosquatting attempts', types: ['VULNERABLE_DEPENDENCY', 'TYPOSQUAT', 'LOCKFILE_POISON', 'supply-chain', 'DEPENDENCY_RISK_SCORE', 'MALICIOUS_DEPENDENCY', 'PHANTOM_DEPENDENCY', 'TRANSITIVE_DIRECT_URL_DEP', 'TRANSITIVE_MISSING_INTEGRITY', 'DIRECT_URL_DEPENDENCY', 'DIRECT_URL_IN_LOCKFILE', 'DIRECT_URL_IN_PNPM_LOCKFILE', 'TRANSITIVE_MALICIOUS_LIFECYCLE_SCRIPT', 'TRANSITIVE_SUSPICIOUS_LIFECYCLE_SCRIPT'] },
  { key: 'config', label: 'Security Config', icon: 'CFG', description: 'npmrc script hooks, registry overrides & lockfile integrity', types: ['CONFIG_LEAK', 'ENV_LEAK', 'INSECURE_PROTOCOL', 'REGISTRY_CONFIG', 'JSON_ERROR', 'NPMRC_SCRIPT_HOOK', 'REGISTRY_OVERRIDE', 'SCOPED_REGISTRY_OVERRIDE', 'YARN_REGISTRY_OVERRIDE', 'YARN_PROXY_INJECTION', 'YARN_SCRIPTS_ENABLED', 'PNPM_REGISTRY_OVERRIDE', 'PROXY_INJECTION', 'AUTH_BYPASS', 'LOCKFILE_PARSE_ERROR', 'MISSING_INTEGRITY_HASH', 'REGISTRY_POISONING'] },
  { key: 'code', label: 'Code Heuristics & AST', icon: 'AST', description: 'OS command injections, unsafe dynamic execution, DOM XSS & prototype pollution', types: ['OS_COMMAND_INJECTION', 'OS_COMMAND_EXECUTION', 'UNSAFE_EVAL', 'DOM_XSS', 'PROTOTYPE_POLLUTION', 'SHELL_PIVOT', 'DYNAMIC_REQUIRE', 'OUTBOUND_NETWORK', 'OS_CAPABILITY_IMPORT', 'KNOWN_SINK_CALL', 'DYNAMIC_EXECUTION', 'STRING_CONCAT_SINK', 'BASE64_DECODE_SIGNATURE', 'DETERMINISTIC_REVERSE_SHELL', 'OBFUSCATED_SINK_CONSTRUCTION', 'OBFUSCATED_SINK_CHARCODE', 'PROXY_WRAPPED_SINK', 'PROTOTYPE_POLLUTION_VECTOR', 'PROTOTYPE_POLLUTION_JSON_PAYLOAD', 'PROTOTYPE_POLLUTION_ASSIGNMENT', 'DYNAMIC_GLOBAL_ACCESS', 'NETWORK_TO_EXEC_CHAIN', 'OS_PROCESS_INVOCATION', 'SENSITIVE_PATH_ACCESS', 'FILE_EXFILTRATION', 'EXFILTRATION_CHANNEL', 'KNOWN_C2_DOMAIN', 'SUSPICIOUS_C2_URL', 'ENTROPY_CRITICAL', 'INVISIBLE_UNICODE_CRITICAL', 'INVISIBLE_UNICODE_WARNING', 'OBFUSCATED_HEX_PAYLOAD', 'SUSPICIOUS_REQUIRE', 'GEOFENCING_LOCALE_CHECK', 'AST_UNAVAILABLE', 'PARSE_ERROR'] },
  { key: 'supply_chain', label: 'Supply Chain Attacks', icon: 'CHN', description: 'Malicious postinstall hooks, binary drop & package spoofing', types: ['SUPPLY_CHAIN', 'NPM_LIFECYCLE', 'BINARYArtifact', 'LOCKFILE_TAMPER', 'MALICIOUS_LIFECYCLE_SCRIPT', 'SUSPICIOUS_LIFECYCLE_SCRIPT', 'TYPOSQUATTING_TYPOSQUATTING', 'TYPOSQUATTING_VISUAL_SPOOF_HOMOGLYPH', 'TYPOSQUATTING_BRAND_SUFFIX_SPOOF', 'TYPOSQUATTING_ATTEMPT', 'OBFUSCATED_TYPOSQUATTING', 'INTENT_MALICIOUS', 'BEHAVIOR_SUSPICIOUS', 'SCOPE_CAMOUFLAGE', 'EXTENSION_CAMOUFLAGE', 'IMAGE_MIMICRY', 'MALICIOUS_NAME', 'SUSPICIOUS_RENAMING', 'SHELL_INJECTION'] },
  { key: 'attack_chain', label: 'Attack Chains', icon: 'KIL', description: 'Multi-stage kill chains & distributed risk concentration', types: ['STAGED_KILL_CHAIN', 'EXPLOITATION_PATH', 'CUSTOM_EXPLOITATION_CHAIN', 'HYBRID_EXPLOITATION_CHAIN', 'CRITICAL_COMPONENT_TARGET', 'DISTRIBUTED_RISK_CONCENTRATION', 'UNCERTAINTY_ASSESSMENT', 'CONTRIBUTOR_ANOMALY', 'BEHAVIOR_GRAPH', 'MALICIOUS_DOWNLOAD_EXEC_CHAIN'] },
];

function matchesType(findingType: string, categoryTypes: string[]): boolean {
  const lower = findingType.toLowerCase();
  return categoryTypes.some(ct => {
    const ctLower = ct.toLowerCase();
    return lower === ctLower || lower.includes(ctLower);
  });
}

function getExtBadge(filepath: string) {
  const ext = filepath.split('.').pop()?.toLowerCase() || '';
  switch (ext) {
    case 'ts':
    case 'tsx':
      return <span className="bg-blue-500/20 text-blue-400 border border-blue-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">TS</span>;
    case 'js':
    case 'jsx':
      return <span className="bg-yellow-500/20 text-yellow-400 border border-yellow-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">JS</span>;
    case 'py':
      return <span className="bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">PY</span>;
    case 'go':
      return <span className="bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">GO</span>;
    case 'json':
    case 'yml':
    case 'yaml':
      return <span className="bg-purple-500/20 text-purple-400 border border-purple-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">CFG</span>;
    default:
      return <span className="bg-gray-500/20 text-gray-400 border border-gray-500/40 text-[9px] px-1.5 py-0.5 rounded font-mono">{ext.toUpperCase() || 'FILE'}</span>;
  }
}

export default function AttackSurfaceGrid({ findings }: AttackSurfaceGridProps) {
  const totalFindings = findings.length;
  const maxCount = Math.max(...CATEGORIES.map(cat =>
    findings.filter(f => matchesType(f.type, cat.types)).length
  ), 1);

  const categories: CategoryData[] = CATEGORIES.map(cat => {
    const matched = findings.filter(f => matchesType(f.type, cat.types));
    return {
      ...cat,
      count: matched.length,
      maxRisk: matched.length > 0 ? Math.max(...matched.map(f => f.riskLevel || 0)) : 0,
    };
  });

  // Group findings by file
  const fileMap = new Map<string, ForensicFinding[]>();
  for (const f of findings) {
    const path = f._file || (f as { file?: string }).file || 'Root Configuration';
    if (!fileMap.has(path)) fileMap.set(path, []);
    fileMap.get(path)!.push(f);
  }
  const fileEntries = Array.from(fileMap.entries());

  return (
    <div className="space-y-8 animate-fade-in font-mono">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-white/10 pb-4">
        <div>
          <h3 className="text-xs font-black uppercase tracking-[0.2em] text-white">ATTACK SURFACE & THREAT VECTORS</h3>
          <p className="text-[10px] text-gray-400 mt-0.5">Multi-layer evaluation of codebase exposure across security categories and target files.</p>
        </div>
        <div className="text-right">
          <span className="text-base font-black text-white">{totalFindings}</span>
          <span className="text-[10px] text-gray-400 uppercase block">Total Findings</span>
        </div>
      </div>

      {/* Security Vector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {categories.map((cat) => {
          const isThreat = cat.count > 0;
          return (
            <div
              key={cat.key}
              className={`p-4 rounded-xl border transition-all duration-200 ${
                isThreat
                  ? cat.maxRisk >= 8
                    ? 'bg-red-950/30 border-red-500/40 shadow-[0_0_20px_rgba(239,68,68,0.15)]'
                    : 'bg-orange-950/30 border-orange-500/40 shadow-[0_0_20px_rgba(249,115,22,0.15)]'
                  : 'bg-black/40 border-white/5 opacity-75 hover:opacity-100'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-[9px] font-black font-mono tracking-wider px-1.5 py-0.5 rounded bg-white/10 border border-white/20 text-white">{cat.icon}</span>
                  <span className="text-xs font-bold text-white uppercase">{cat.label}</span>
                </div>
                <span className={`text-xs font-black px-2 py-0.5 rounded ${
                  isThreat
                    ? cat.maxRisk >= 8 ? 'bg-red-500/20 text-red-400 border border-red-500/40' : 'bg-orange-500/20 text-orange-400 border border-orange-500/40'
                    : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                }`}>
                  {isThreat ? `${cat.count} ISSUES` : 'SAFE'}
                </span>
              </div>
              <p className="text-[10px] text-gray-400 leading-snug mb-3">{cat.description}</p>
              
              <div className="w-full bg-black/60 h-1.5 rounded-full overflow-hidden border border-white/5">
                <div 
                  className={`h-full transition-all duration-500 ${isThreat ? (cat.maxRisk >= 8 ? 'bg-red-500' : 'bg-orange-500') : 'bg-emerald-500'}`}
                  style={{ width: `${isThreat ? Math.min(100, (cat.count / maxCount) * 100) : 100}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>

      {/* Target Files Surface Matrix */}
      <div className="space-y-4 pt-4 border-t border-white/10">
        <div className="text-xs font-bold text-gray-300 uppercase tracking-widest flex items-center justify-between">
          <span>Target Files & Component Exposure ({fileEntries.length} Files Touched)</span>
          <span className="text-[10px] text-gray-500 font-normal">AST & Pattern Match Surface</span>
        </div>

        {fileEntries.length === 0 ? (
          <div className="text-center py-8 bg-black/40 border border-white/5 rounded-xl text-xs text-emerald-400 font-bold uppercase tracking-widest">
            ALL SCANNED FILES ARE CLEAN & SECURE.
          </div>
        ) : (
          <div className="border border-white/10 rounded-xl overflow-hidden bg-black/60 shadow-xl">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-white/5 text-[10px] font-bold text-gray-400 uppercase tracking-wider border-b border-white/10">
                <tr>
                  <th scope="col" className="p-3">File Path</th>
                  <th scope="col" className="p-3">Ext</th>
                  <th scope="col" className="p-3">Matched Threats</th>
                  <th scope="col" className="p-3 text-right">Max Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5 font-mono">
                {fileEntries.map(([filepath, fileFindings], i) => {
                  const maxRisk = Math.max(...fileFindings.map(f => f.riskLevel || 0));
                  return (
                    <tr key={i} className="hover:bg-white/5 transition-colors">
                      <td className="p-3 font-bold text-white truncate max-w-xs">{filepath}</td>
                      <td className="p-3">{getExtBadge(filepath)}</td>
                      <td className="p-3 text-gray-300">
                        <div className="flex flex-wrap gap-1">
                          {fileFindings.map((f, idx) => (
                            <span key={idx} className="text-[9px] bg-white/10 px-1.5 py-0.5 rounded text-gray-200">
                              {f.type || 'THREAT'}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="p-3 text-right font-black tabular-nums">
                        <span className={`px-2 py-0.5 rounded text-[10px] ${
                          maxRisk >= 8 ? 'bg-red-500/20 text-red-400 border border-red-500/40' : 'bg-orange-500/20 text-orange-400 border border-orange-500/40'
                        }`}>
                          {maxRisk}/10
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
