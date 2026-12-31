'use client';

import React from 'react';
import type { PlanId } from '@/utils/planFeatures';

interface PlanDetailsModalProps {
  plan: {
    name: string;
    price: string;
    duration: string;
    description: string;
    features: string[];
  };
  isOpen: boolean;
  onClose: () => void;
}

const FEATURE_EXPLANATIONS: Record<string, string> = {
  'LiteScanner': 'Local, offline regex rules scanning files/diffs for secrets, OS commands, network activity, eval(), DOM injection, and obfuscation patterns. It is intentionally useful but lighter than Cloud correlation.',
  'JS/TS AST Analysis': 'Parses JavaScript and TypeScript into an Abstract Syntax Tree using Acorn. Emits source/sink and behavior signals for prototype pollution, XSS, reverse shell, and injection patterns.',
  'Engine Coverage Disclosure': 'Adds per-scan language depth, confidence, and limitations so reports are explicit when Python, Go, Rust, Java, or unknown files receive regex-only coverage instead of AST/data-flow analysis.',
  'Lifecycle + Lockfile Analysis': 'Inspects package.json scripts (postinstall, preinstall), lockfile poisoning (npm/pip/yarn), registry hijack via .npmrc overrides, and phantom dependency detection.',
  'Binary + Entropy Detection': 'Scans WASM binaries, detects high-entropy strings (potential encrypted payloads or exfiltrated data), and identifies zero-width Unicode characters used for signature evasion.',
  'Config Integrity': 'Checks .npmrc, .yarnrc for registry override attacks, proxy injection, and authentication bypass configurations.',
  'Supply Chain Shield': 'Levenshtein distance typosquatting detection for npm, pip, and Docker packages. Scope abuse analysis (public package with private registry name). Trust cache with 7-day TTL. Malicious lifecycle script detection.',
  'Kill Chain Builder': 'Correlates individual findings into coherent attack narratives: SUPPLY_CHAIN_EXECUTION, RCE_CHAIN, and EXFILTRATION_CHAIN. Current chains are signal-based; semantic multi-file data flow is the next engine tier.',
  'Risk Orchestrator': 'Aggregates all signals across files into a unified risk score. Applies quantization with jitter for anti-gaming. Classifies into 6 risk bands (Negligible → Critical) with P0-P4 priority mapping and autonomous Block/Pass decisions.',
  'Scoring Engine': 'Context-weighted per-file scoring with path-based noise reduction (node_modules, test fixtures). Semantic deduplication. Logistic regression for global score with EDS (Enhanced Detection Scoring) multiplier.',
  'Confidence Scorer': 'Adaptive signal accumulation across scans. Intent grouping by campaign fingerprinting. Diminishing returns for repeated signal types. Historical correlation with Signal Vault.',
  'Trigger Level Orchestration': '3-level escalation pipeline: Level 1 = fast regex scan (all files), Level 2 = semantic analysis (suspicious files), Level 3 = deep execution graph (high-risk targets). Each level gates the next based on confidence thresholds.',
  'Author Baseline Analyzer': 'Compares PR author traits against historical baseline: typical file paths changed, capability types introduced, commit patterns. Flags anomalous behavior (e.g., a frontend dev suddenly modifying deployment scripts).',
  'Executive Report Builder': '3-tier report structure: Tier 1 = Risk Brief (executive summary with risk score and band), Tier 2 = Technical Evidence (findings with code snippets), Tier 3 = Raw Provenance (full trace data for audit).',
  'Policy Engine': 'Configurable exposure levels (redaction modes for evidence). Enforcement modes: strict (block on any doubt), balanced (block on confirmed), oracle (advisory only). Path-based access control for sensitive directories.',
  'PR Policy Engine': 'Path-based rules per PR: no-modify on critical paths (deploy scripts, auth modules), require-review on sensitive paths (database configs), wildcard matching for team-level policies.',
  'Forensic Audit': 'git blame trace back to specific commits and authors for each finding. Timeline reconstruction of when and by whom a vulnerability was introduced. Author accountability dashboard.',
  'HMAC-SHA256 Report Signing': 'Cryptographically signs every scan report with HMAC-SHA256. Enterprise tier uses a private key for certified signatures (ENTERPRISE-CERTIFIED). Community tier uses a well-known key (COMMUNITY-UNVERIFIED). Enables external verification.',
  'Cryptographic Audit Trail': 'Append-only SHA-256 hash chain stored in the database. Each entry includes the hash of the previous entry (GENESIS_BLOCK root). Tamper-evident: any modification breaks the chain. SOC2 audit ready.',
  'Cloud Dashboard': 'Real-time scan results with threat timeline heatmap (365-day activity view). Differential comparison between scans. Per-repo forensic telemetry with evidence viewer and author profiling.',
  'GitHub PR Webhook': 'Auto-triggers on pull_request opened/synchronized events. Runs full analysis pipeline without manual intervention. Results posted as commit status checks on the PR.',
  'AES-256-GCM Encryption': 'All scan evidence encrypted at rest using AES-256-GCM with 96-bit IV (NIST SP 800-38D). Encryption key derived from SENTINEL_ENCRYPTION_KEY environment variable.',
  'Baseline Management': 'Creates a cryptographic snapshot of current dependency hashes and system state. Detects drift by comparing future scans against the baseline. Alerts on unexpected dependency changes.',
  'OS Guard': 'Shell-level interception of npm, pip, yarn, pnpm, cargo, and docker commands. Automatically scans packages via Supply Chain Shield before allowing installation. Blocks or warns based on policy profile.',
};

export default function PlanDetailsModal({ plan, isOpen, onClose }: PlanDetailsModalProps) {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[100] flex items-center justify-center p-4" onClick={onClose}>
      <div
        className="bg-white border-2 border-black w-full max-w-2xl max-h-[85vh] overflow-y-auto shadow-[16px_16px_0px_0px_rgba(0,0,0,1)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sticky top-0 bg-black text-white p-6 flex justify-between items-center z-10">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-widest text-gray-400">{plan.name} PLAN</div>
            <h2 className="text-3xl font-black uppercase tracking-tighter italic mt-1">${plan.price}<span className="text-sm text-gray-400 font-mono not-italic">/{plan.duration.replace('/','')}</span></h2>
          </div>
          <button onClick={onClose} className="text-3xl font-light hover:rotate-90 transition-transform">×</button>
        </div>

        <div className="p-8 space-y-8">
          <p className="text-sm text-gray-600 leading-relaxed">{plan.description}</p>

          {plan.features.map((feature) => {
            const explanation = FEATURE_EXPLANATIONS[feature] || FEATURE_EXPLANATIONS[Object.keys(FEATURE_EXPLANATIONS).find(k => feature.includes(k) || k.includes(feature)) || ''];
            return (
              <div key={feature} className="border-l-4 border-black pl-4">
                <div className="flex items-center gap-2">
                  <span className="text-green-600 font-bold text-lg">●</span>
                  <h3 className="font-bold uppercase tracking-tight text-sm">{feature}</h3>
                </div>
                {explanation && (
                  <p className="text-[11px] text-gray-500 mt-2 leading-relaxed ml-6">{explanation}</p>
                )}
              </div>
            );
          })}
        </div>

        <div className="sticky bottom-0 border-t border-gray-100 p-6 bg-white">
          <button
            onClick={onClose}
            className="w-full bg-black text-white py-4 text-[10px] font-bold uppercase tracking-widest hover:bg-gray-800 transition-all"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
