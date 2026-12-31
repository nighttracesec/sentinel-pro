'use client';

import React, { useState, useEffect, useRef, useMemo } from 'react';
import { SPLExecutionResult } from '@/types';

interface ForensicTerminalProps {
  isOpen: boolean;
  onClose: () => void;
  onVerdict?: (score: number, verdict: string) => void;
  repoContext: { fullName: string; riskScore: number; lastScan: string; prNumber?: number | null };
  capabilities?: Record<string, string | number>; // Pasa los feature flags desde RepoDetailView
}

const SPL_COMMANDS = [
  { tag: 'WORKFLOW', color: '#c084fc', snippet: 'workflow "security-audit" {\n  target repo "./"\n  profile strict\n\n  when install package {\n    run supply_chain_shield\n    block\n  }\n}', desc: 'Top-level automation unit. Contains target, profile, and when blocks.' },
  { tag: 'TARGET', color: '#fbbf24', snippet: 'target repo "./"', desc: 'Defines the object to analyze: repo, pr, package, or file.' },
  { tag: 'PROFILE', color: '#a78bfa', snippet: 'profile strict', desc: 'Decision profile: strict (block on doubt), balanced, or oracle.' },
  { tag: 'WHEN CHANGE', color: '#f472b6', snippet: 'when change in ["package.json"] {\n  run scanner\n  block\n}', desc: 'Triggers when specific files are modified in a commit or PR.' },
  { tag: 'RUN SCANNER', color: '#22d3ee', snippet: 'run scanner', desc: 'Invokes the static analysis engine on the target files.' },
  { tag: 'RUN SHIELD', color: '#38bdf8', snippet: 'run supply_chain_shield', desc: 'Evaluates packages for typosquatting and supply-chain risks.' },
  { tag: 'EDS BOOST', color: '#fbbf24', snippet: 'run risk_orchestrator mode="oracle"', desc: 'Aggregates signals with EDS multiplier in oracle privacy mode.' },
  { tag: 'BLOCK', color: '#ef4444', snippet: 'block', desc: 'Terminal action: blocks the operation and emits exit code 1.' },
  { tag: 'ALLOW', color: '#22c55e', snippet: 'allow', desc: 'Terminal action: authorizes the operation and emits exit code 0.' },
  { tag: 'NOTIFY', color: '#60a5fa', snippet: 'notify admin channel "slack:#alerts"', desc: 'Side-effect: sends alert to Slack/Discord webhook.' },
  { tag: 'AUDIT', color: '#818cf8', snippet: 'audit trace', desc: 'Side-effect: generates a cryptographic forensic trace record.' },
  { tag: 'SANDBOX', color: '#f97316', snippet: 'sandbox verify', desc: 'Escalates to isolated verification in a disposable MicroVM.' },
];

const SPL_TEMPLATES = [
  {
    name: 'Strict Audit',
    desc: 'Block on any threat detected',
    code: (target: string) => `workflow "strict-audit" {\n  target ${target}\n  profile strict\n\n  when install package {\n    run supply_chain_shield\n    block\n  }\n\n  when change in ["package.json"] {\n    run scanner\n    block\n  }\n\n  audit trace\n}`
  },
  {
    name: 'Oracle Insight',
    desc: 'Deep scan without blocking',
    code: (target: string) => `workflow "oracle-insight" {\n  target ${target}\n  profile oracle\n\n  when change in ["src/"] {\n    run risk_orchestrator mode="oracle"\n    notify admin channel "slack:#alerts"\n  }\n\n  allow\n}`
  },
  {
    name: 'Supply Chain Shield',
    desc: 'Focus on dependency attacks',
    code: (target: string) => `workflow "supply-chain-shield" {\n  target ${target}\n  profile strict\n\n  when install package {\n    run supply_chain_shield\n    sandbox verify\n    block\n  }\n}`
  },
  {
    name: 'Honeypot Canary',
    desc: 'Deploy canary tokens to detect unauthorized access patterns',
    code: (target: string) => `workflow "honeypot-canary" {\n  target ${target}\n  profile oracle\n\n  when change in [".env", "secrets/", "config/"] {\n    run scanner\n    run risk_orchestrator mode="oracle"\n    notify admin channel "slack:#security-canary"\n    audit trace\n  }\n\n  when install package {\n    run supply_chain_shield\n    sandbox verify\n    block\n  }\n\n  block\n}`
  },
  {
    name: 'Zero Trust Pipeline',
    desc: 'Block everything — require explicit approval at each stage',
    code: (target: string) => `workflow "zero-trust-pipeline" {\n  target ${target}\n  profile strict\n\n  when change in ["src/", "lib/", "scripts/"] {\n    run scanner\n    run risk_orchestrator mode="oracle"\n    block\n  }\n\n  when install package {\n    run supply_chain_shield\n    sandbox verify\n    block\n  }\n\n  when change in ["package.json", "package-lock.json"] {\n    run supply_chain_shield\n    audit trace\n    block\n  }\n\n  block\n}`
  },
  {
    name: 'SOC2 Compliance Gate',
    desc: 'Enforce SOC2 compliance checks before any merge',
    code: (target: string) => `workflow "soc2-compliance-gate" {\n  target ${target}\n  profile strict\n\n  when change in ["src/", "api/", "routes/"] {\n    run scanner\n    run risk_orchestrator mode="oracle"\n    audit trace\n    notify admin channel "slack:#compliance"\n  }\n\n  when change in [".env", "secrets/", "credentials/"] {\n    run scanner\n    block\n  }\n\n  when install package {\n    run supply_chain_shield\n    audit trace\n    block\n  }\n\n  block\n}`
  },
  {
    name: 'Night Watch (Scheduled)',
    desc: 'Deep periodic scan on main branch — catches dormant threats',
    code: (target: string) => `workflow "night-watch-scheduled" {\n  target ${target}\n  profile oracle\n\n  when change in ["**/*"] {\n    run scanner\n    run supply_chain_shield\n    run risk_orchestrator mode="oracle"\n    audit trace\n    notify admin channel "slack:#night-watch"\n  }\n\n  allow\n}`
  }
];

// Color map for syntax highlighting
const KEYWORD_COLORS: Record<string, string> = {
  workflow: '#c084fc', when: '#c084fc', if: '#c084fc', else: '#c084fc',
  run: '#22d3ee', target: '#fbbf24', profile: '#fbbf24',
  block: '#ef4444', allow: '#22c55e', sandbox: '#f97316', review: '#f97316',
  notify: '#60a5fa', audit: '#60a5fa', redact: '#60a5fa',
  strict: '#a78bfa', balanced: '#a78bfa', oracle: '#a78bfa',
  and: '#94a3b8', or: '#94a3b8', not: '#94a3b8', in: '#94a3b8',
};

function highlightLine(line: string): React.ReactNode[] {
  const parts: React.ReactNode[] = [];
  // Match strings, comments, keywords, and rest
  const regex = /(\/\/.*$|"[^"]*"|'[^']*'|\b\w+\b|[^\w\s]+|\s+)/g;
  let match: RegExpExecArray | null;
  let key = 0;
  while ((match = regex.exec(line)) !== null) {
    const token = match[0];
    if (token.startsWith('//')) {
      parts.push(<span key={key++} style={{ color: '#6b7280', fontStyle: 'italic' }}>{token}</span>);
    } else if (token.startsWith('"') || token.startsWith("'")) {
      parts.push(<span key={key++} style={{ color: '#fb923c' }}>{token}</span>);
    } else if (KEYWORD_COLORS[token]) {
      parts.push(<span key={key++} style={{ color: KEYWORD_COLORS[token], fontWeight: 'bold' }}>{token}</span>);
    } else if (/^\d+$/.test(token)) {
      parts.push(<span key={key++} style={{ color: '#34d399' }}>{token}</span>);
    } else if (/^[{}[\]()><=!]+$/.test(token)) {
      parts.push(<span key={key++} style={{ color: '#94a3b8' }}>{token}</span>);
    } else {
      parts.push(<span key={key++} style={{ color: '#e2e8f0' }}>{token}</span>);
    }
  }
  return parts;
}

interface ValidationMsg { line: number; level: 'error' | 'warn'; msg: string; }

function validate(code: string, repoContext: { fullName: string; prNumber?: number | null }, caps?: Record<string, string | number>): ValidationMsg[] {
  const msgs: ValidationMsg[] = [];
  const lines = code.split('\n');
  let braceDepth = 0;
  let hasTarget = false;
  let hasProfile = false;
  let hasWorkflow = false;

  lines.forEach((l, i) => {
    const trimmed = l.trim();
    if (trimmed.startsWith('workflow')) { hasWorkflow = true; }
    
    // We are inside the workflow if we have seen 'workflow' and brace depth is > 0
    // (technically this is a simple parser, so we just assume depth > 0 means inside a block)
    const insideWorkflow = hasWorkflow && braceDepth > 0;

    if (trimmed.includes('{')) braceDepth++;
    if (trimmed.includes('}')) braceDepth--;
    
    if (trimmed.startsWith('target')) { 
      hasTarget = true; 
      const targetStr = trimmed.split('target')[1]?.trim() || '';
      const expectedTarget = repoContext.prNumber ? `pr "#${repoContext.prNumber}"` : `repo "${repoContext.fullName}"`;
      if (targetStr && !targetStr.includes(repoContext.fullName) && !targetStr.includes(`#${repoContext.prNumber}`)) {
        msgs.push({ line: i + 1, level: 'error', msg: `ORCHESTRATION CONTEXT MISMATCH: Target must be ${expectedTarget}. Cross-repo execution is blocked.` });
      }
    }
    if (trimmed.startsWith('profile')) hasProfile = true;

    // Standalone actions outside workflow
    if (!insideWorkflow && ['block', 'allow', 'sandbox', 'review'].includes(trimmed)) {
      msgs.push({ line: i + 1, level: 'error', msg: `"${trimmed}" must be inside a workflow block.` });
    }
    // run outside workflow
    if (!insideWorkflow && trimmed.startsWith('run ')) {
      msgs.push({ line: i + 1, level: 'warn', msg: `"run" should be inside a when block within a workflow.` });
    }

    // Feature Flags Enforcement
    if (caps) {
      if (trimmed.includes('supply_chain_shield') && caps.ORCHESTRATOR_TIER === 'basic') {
        msgs.push({ line: i + 1, level: 'error', msg: `[PLAN UPGRADE REQUIRED] 'supply_chain_shield' requires QUANTUM plan.` });
      }
      if (trimmed.includes('sandbox') && caps.ORCHESTRATOR_TIER === 'basic') {
        msgs.push({ line: i + 1, level: 'error', msg: `[PLAN UPGRADE REQUIRED] 'sandbox' requires QUANTUM plan.` });
      }
      if (trimmed.includes('oracle') && caps.ORCHESTRATOR_TIER !== 'full') {
        msgs.push({ line: i + 1, level: 'error', msg: `[PLAN UPGRADE REQUIRED] 'oracle mode' requires ENTERPRISE plan.` });
      }
      if (trimmed.includes('audit trace') && caps.ORCHESTRATOR_TIER !== 'full') {
        msgs.push({ line: i + 1, level: 'error', msg: `[PLAN UPGRADE REQUIRED] 'audit trace' requires ENTERPRISE plan.` });
      }
    }
  });

  if (hasWorkflow && !hasTarget) {
    msgs.push({ line: 1, level: 'warn', msg: 'Workflow is missing a "target" declaration.' });
  }
  if (hasWorkflow && !hasProfile) {
    msgs.push({ line: 1, level: 'warn', msg: 'Workflow is missing a "profile" declaration.' });
  }
  if (braceDepth !== 0) {
    msgs.push({ line: lines.length, level: 'error', msg: `Unbalanced braces: ${braceDepth > 0 ? 'missing }' : 'extra }'}` });
  }
  return msgs;
}

function translateCodeToNaturalLanguage(code: string, caps?: Record<string, string | number>): string[] {
  const lines = code.split('\n');
  const translation: string[] = [];
  let currentContext = 'This playbook';

  lines.forEach(l => {
    const trimmed = l.trim();
    if (trimmed.startsWith('target repo')) {
      currentContext = 'The analysis targets the repository';
    } else if (trimmed.startsWith('target pr')) {
      currentContext = 'The analysis is focused on this specific Pull Request';
    } else if (trimmed.startsWith('when change in')) {
      translation.push(`• It will trigger automatically when changes are detected in ${trimmed.split('in')[1].trim().replace('{', '')}.`);
    } else if (trimmed.startsWith('when install package')) {
      translation.push(`• It will trigger whenever a new dependency package is installed.`);
    } else if (trimmed.startsWith('run scanner')) {
      translation.push(`• It runs the Deep AST Static Analysis Scanner to find vulnerabilities.`);
    } else if (trimmed.startsWith('run supply_chain_shield')) {
      translation.push(`• It evaluates all packages against typosquatting and supply-chain threats.`);
    } else if (trimmed.startsWith('run risk_orchestrator')) {
      translation.push(`• It aggregates signals using the Risk Orchestrator (EDS Boost).`);
    } else if (trimmed.startsWith('block')) {
      translation.push(`• If threats are found, it will BLOCK the operation (Exit Code 1).`);
    } else if (trimmed.startsWith('allow')) {
      translation.push(`• It explicitly ALLOWS the operation to proceed.`);
    } else if (trimmed.startsWith('notify')) {
      translation.push(`• Finally, it sends an alert notification to the administrators.`);
    } else if (trimmed.startsWith('audit')) {
      translation.push(`• It generates a cryptographic forensic trace record of this event.`);
      if ((caps?.EXPLAINABILITY_LEVEL as number) >= 3) translation.push(`  ↳ [EVIDENCE]: Generates an immutable, SOC2-compliant receipt for auditing.`);
    }

    // Explainability Layer (Why it matters / Prioritization context)
    if ((caps?.EXPLAINABILITY_LEVEL as number) >= 2) {
      if (trimmed.startsWith('when install package')) {
        translation.push(`  ↳ [CONTEXT]: Highest risk vector for Typosquatting and Supply Chain attacks.`);
      } else if (trimmed.startsWith('run supply_chain_shield')) {
        translation.push(`  ↳ [PRIORITY]: Blocks node_modules exfiltration scripts and malicious lifecycles.`);
      }
    }
  });

  if (translation.length === 0) {
    translation.push('• Waiting for commands to define the orchestration logic.');
  }

  return [`${currentContext}.`, ...translation];
}

export default function ForensicTerminal({ isOpen, onClose, onVerdict, repoContext, capabilities }: ForensicTerminalProps) {
  const [code, setCode] = useState(`workflow "manual-intercept" {\n  target ${repoContext.prNumber ? `pr "#${repoContext.prNumber}"` : `repo "${repoContext.fullName}"`}\n  profile strict\n\n  when install package {\n    run supply_chain_shield\n    audit trace\n  }\n}`);
  const [output, setOutput] = useState<string[]>([]);
  const [results, setResults] = useState<SPLExecutionResult | null>(null);
  const [showNotes, setShowNotes] = useState(false);
  const [tooltip, setTooltip] = useState<string | null>(null);
  const editorRef = useRef<HTMLTextAreaElement>(null);
  const overlayRef = useRef<HTMLPreElement>(null);

  const validationMsgs = useMemo(() => validate(code, repoContext, capabilities), [code, repoContext, capabilities]);
  const nlpTranslation = useMemo(() => translateCodeToNaturalLanguage(code, capabilities), [code, capabilities]);

  useEffect(() => {
    if (isOpen) {
      const timer = setTimeout(() => {
        setOutput(['[SYS] Sentinel Orchestration Engine v0.1 initialized.', `[CTX] Repo: ${repoContext.fullName} | Risk: ${(repoContext.riskScore * 10).toFixed(1)}/10`, '[RDY] Awaiting playbook execution.']);
        setResults(null);
      }, 0);
      return () => clearTimeout(timer);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, repoContext.fullName]);

  const handleScroll = () => {
    if (editorRef.current && overlayRef.current) {
      overlayRef.current.scrollTop = editorRef.current.scrollTop;
      overlayRef.current.scrollLeft = editorRef.current.scrollLeft;
    }
  };

  const insertSnippet = (snippet: string) => { setCode(prev => prev + '\n' + snippet); };

  const handleRun = async () => {
    if (validationMsgs.some(m => m.level === 'error')) {
      setOutput(prev => [...prev, '[ERR] Cannot run: fix errors in your playbook first.']);
      return;
    }
    setOutput(prev => [...prev, `[EXEC] Running on ${repoContext.fullName}...`]);
    setResults(null);

    const hasScanner = code.includes('run scanner') || code.includes('run supply_chain_shield');
    const hasOrchestrator = code.includes('run risk_orchestrator');
    const hasBlock = code.includes('block');
    const hasAudit = code.includes('audit');
    const log: string[] = [];
    const logLines = (lines: string[]) => { log.push(...lines); setOutput(prev => [...prev, ...lines]); };

    try {
      const isPR = !!repoContext.prNumber;
      let data: Record<string, unknown>;

      if (isPR) {
        logLines(['[API] Calling PR scan endpoint...']);
        const resp = await fetch('/api/scan/pr', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
          body: JSON.stringify({ repo: repoContext.fullName, prNumber: repoContext.prNumber })
        });
        const report = await resp.json();
        if (!resp.ok) throw new Error((report as { error?: string }).error || 'PR scan failed');
        data = report as Record<string, unknown>;
        logLines([`[API] PR scan complete. Risk score: ${(data as Record<string, unknown>).risk_score || 'N/A'}`]);
      } else {
        logLines(['[API] Calling baseline scan endpoint...']);
        const resp = await fetch('/api/forensics/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scanType: 'BASELINE', repoFullName: repoContext.fullName })
        });
        const result = await resp.json();
        if (!resp.ok || !result.success) throw new Error((result as { error?: string }).error || 'Baseline scan failed');
        data = result as Record<string, unknown>;
        logLines([`[API] Baseline scan complete. Risk score: ${(result as Record<string, unknown>).riskScore || 'N/A'}`]);
      }

      const reportData = isPR ? data : data;
      const level1 = (reportData as Record<string, unknown>).level1 as Record<string, unknown> | undefined;
      const level3 = (reportData as Record<string, unknown>).level3 as Record<string, unknown> | undefined;

      const rawScore = level1?.score as number || (reportData as Record<string, unknown>).riskScore as number || 0;
      const score = Math.round(rawScore);
      const filesAnalyzed = level1?.filesAnalyzed as number || (reportData as Record<string, unknown>).filesAnalyzed as number || 0;

      const rawFindings = level3?.samples as Array<Record<string, unknown>> || (reportData as Record<string, unknown>).findings as Array<Record<string, unknown>> || (reportData as Record<string, unknown>).topAlerts as Array<Record<string, unknown>> || [];
      const contentHash = level3?.content_hash as string || (reportData as Record<string, unknown>).content_hash as string || '';
      const evidence = (level3?.evidence as import('@/types').M1EvidenceBlock | undefined) ?? null;

      if (hasScanner) {
        logLines([`[SCAN] AST analysis complete. ${filesAnalyzed} files processed.`]);
        if (evidence?.exfil) {
          logLines([`[X] Canonical exfil evidence: ${evidence.exfil.verdict} (${evidence.exfil.confidence.toFixed(2)}) — ${evidence.exfil.source?.label || 'no source'} → ${evidence.exfil.sink?.api || evidence.exfil.target?.api || 'no sink'}`]);
        }
        if ((reportData as Record<string, unknown>).oracle_trace) {
          const ot = (reportData as Record<string, unknown>).oracle_trace as Record<string, unknown>;
          logLines([`[EDS] Confidence score: ${(ot.confidence_score as number || 0).toFixed(4)}`]);
        }
      }
      if (hasOrchestrator) {
        logLines(['[ORCH] Risk orchestrator invoked.']);
        if ((reportData as Record<string, unknown>).oracle_trace) {
          const ot = (reportData as Record<string, unknown>).oracle_trace as Record<string, unknown>;
          logLines([`[ORCH] Max risk: ${(ot.max_risk as number || 0).toFixed(4)} | Avg noise: ${(ot.avg_risk as number || 0).toFixed(4)}`]);
        }
      }
      if (hasAudit) {
        logLines([`[AUDIT] Content hash: ${contentHash.substring(0, 16)}...`]);
      }

      const hasHighSeverity = rawFindings.some((f: Record<string, unknown>) => {
        const rl = (f.riskLevel as number) || 0;
        return rl >= 8;
      });
      const verdict = hasBlock && hasHighSeverity ? 'BLOCKED' : hasBlock && !hasHighSeverity ? 'ALLOWED' : score >= 60 ? 'BLOCKED' : 'ALLOWED';
      logLines([`[VERDICT] ${verdict}: ${verdict === 'BLOCKED' ? 'Security policy enforced.' : 'No actionable threats.'}`]);
      logLines([`[DONE] Execution complete. ${filesAnalyzed} files analyzed.`]);

      const findings: Array<{ rule: string; severity: string; file: string; description: string; evidence?: string }> = rawFindings
        .filter((f: Record<string, unknown>) => {
          const rl = (f.riskLevel as number) || 0;
          if (hasScanner && hasOrchestrator) return rl >= 1;
          if (hasScanner) return rl >= 1 && rl < 8;
          if (hasOrchestrator) return rl >= 5;
          return rl >= 1;
        })
        .slice(0, 15)
        .map((f: Record<string, unknown>) => ({
          rule: (f.type as string) || 'UNKNOWN',
          severity: (f.severity as string) || 'INFO',
          file: (f._file as string) || 'unknown',
          description: (f.description as string) || '',
          evidence: (f.evidence as string) || (f.snippet as string) || undefined,
        }));

      const band = score >= 80 ? 'CRITICAL' : score >= 50 ? 'SUSPICIOUS' : 'SAFE';
      setResults({
        verdict, score,
        band,
        engines: [hasScanner && 'scanner', hasOrchestrator && 'risk_orchestrator', hasAudit && 'audit_trace'].filter(Boolean) as string[],
        findings,
        timestamp: new Date().toISOString(),
        content_hash: contentHash,
        execution_time_ms: 0,
        evidence,
      });

      if (onVerdict) {
        onVerdict(score, verdict);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      logLines(['[ERR] ' + msg]);
      setResults({
        verdict: 'ERROR', score: 0, band: 'ERROR',
        engines: [], findings: [],
        timestamp: new Date().toISOString(),
        content_hash: '', execution_time_ms: 0,
      });
    }
  };

  const downloadJson = () => {
    const data = { timestamp: new Date().toISOString(), repo: repoContext.fullName, playbook: code, output, results, validation: validationMsgs };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel_audit_${repoContext.fullName.replace('/', '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!isOpen) return null;

  const highlightedLines = code.split('\n');

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[100] flex items-center justify-center p-4">
      <div className="bg-[#0a0a0a] border border-gray-800 w-full max-w-7xl h-[90vh] flex flex-col shadow-[0_0_60px_rgba(0,0,0,0.6)] overflow-hidden">
        {/* Header */}
        <div className="flex justify-between items-center px-6 py-3 border-b border-gray-800 bg-[#111] shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-3 h-3 bg-red-500 rounded-full"></div>
            <div className="w-3 h-3 bg-yellow-500 rounded-full"></div>
            <div className="w-3 h-3 bg-green-500 rounded-full"></div>
            <div className="text-[10px] font-black uppercase tracking-[0.3em] text-white ml-4">
              Sentinel_Orchestrator {' // '} SPL Terminal
            </div>
          </div>
          <button onClick={onClose} className="text-gray-500 hover:text-white font-bold text-xl transition-colors">×</button>
        </div>

        <div className="flex flex-1 overflow-hidden">
          {/* Sidebar */}
          <div className="w-56 border-r border-gray-800 flex flex-col bg-[#0d0d0d] shrink-0">
            <div className="p-4 border-b border-gray-800 flex flex-col gap-2">
              <h3 className="text-[9px] font-bold text-gray-500 uppercase tracking-widest">Templates</h3>
              <select 
                className="bg-black border border-gray-700 text-[9px] text-gray-300 p-2 w-full uppercase focus:outline-none focus:border-white transition-colors cursor-pointer"
                onChange={(e) => {
                  const tpl = SPL_TEMPLATES.find(t => t.name === e.target.value);
                  if (tpl) {
                     setCode(tpl.code(repoContext.prNumber ? `pr "#${repoContext.prNumber}"` : `repo "${repoContext.fullName}"`));
                     e.target.value = ""; // Reset after load
                  }
                }}
              >
                <option value="">-- Load Template --</option>
                {SPL_TEMPLATES.map(t => (
                  <option key={t.name} value={t.name} title={t.desc}>{t.name}</option>
                ))}
              </select>
            </div>
            
            <div className="p-4 border-b border-gray-800 bg-[#111]">
              <h3 className="text-[9px] font-bold text-gray-500 uppercase tracking-widest">Commands</h3>
            </div>
            <div className="flex-1 overflow-y-auto p-3 space-y-1">
              {SPL_COMMANDS.map((cmd) => (
                <button
                  key={cmd.tag}
                  onClick={() => insertSnippet(cmd.snippet)}
                  onMouseEnter={() => setTooltip(cmd.desc)}
                  onMouseLeave={() => setTooltip(null)}
                  className="w-full text-left px-3 py-2 bg-white/5 hover:bg-white/10 text-[9px] font-bold uppercase tracking-widest text-gray-400 hover:text-white transition-all border border-transparent hover:border-gray-700 flex items-center justify-between"
                >
                  <span style={{ color: cmd.color }}>{cmd.tag}</span>
                  <span className="text-gray-600 group-hover:text-yellow-400 text-[11px]">+</span>
                </button>
              ))}
            </div>

            {/* Command Info Panel */}
            <div className="h-24 border-t border-gray-800 p-3 bg-[#080808] shrink-0">
              <h4 className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-1">Command Info</h4>
              <p className="text-[9px] text-gray-300 leading-relaxed">
                {tooltip || "Hover over a command to see its details."}
              </p>
            </div>

            {/* Natural Language Translator */}
            <div className="h-32 border-t border-gray-800 p-3 bg-[#0d0d0d] shrink-0 overflow-y-auto custom-scrollbar">
              <h4 className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-2">Intent Translation</h4>
              <div className="text-[9px] text-gray-400 space-y-1 leading-relaxed">
                {nlpTranslation.map((sentence, idx) => (
                  <p key={idx} className={idx === 0 ? "text-white font-bold mb-2" : ""}>{sentence}</p>
                ))}
              </div>
            </div>

            {/* Usage Notes */}
            <div className="border-t border-gray-800">
              <button onClick={() => setShowNotes(!showNotes)} className="w-full p-3 text-[8px] text-gray-500 hover:text-white uppercase tracking-widest font-bold text-left transition-colors">
                {showNotes ? '▼' : '▶'} Usage Notes
              </button>
              {showNotes && (
                <div className="px-3 pb-3 text-[8px] text-gray-600 space-y-2 leading-relaxed">
                  <p>• <span className="text-gray-400">when</span> blocks must be inside a <span className="text-gray-400">workflow</span></p>
                  <p>• Every workflow needs <span className="text-gray-400">target</span> + <span className="text-gray-400">profile</span></p>
                  <p>• <span className="text-red-400">block</span>/<span className="text-green-400">allow</span> are terminal actions</p>
                  <p>• <span className="text-blue-400">notify</span>/<span className="text-blue-400">audit</span> are side-effects</p>
                  <p>• Order of <span className="text-cyan-400">run</span> engines matters</p>
                </div>
              )}
            </div>
          </div>

          {/* Main Content */}
          <div className="flex-1 flex flex-col bg-[#080808] min-w-0">
            {/* Editor with overlay highlighting */}
            <div className="flex-1 relative overflow-hidden border-b border-gray-800">
              <div className="absolute top-0 left-0 px-6 py-2 text-[8px] text-gray-600 uppercase z-10">Editor {' // '} playbook.sentinel</div>
              <pre
                ref={overlayRef}
                className="absolute inset-0 pt-8 px-6 pb-6 font-mono text-xs leading-relaxed overflow-auto pointer-events-none whitespace-pre-wrap break-words"
                aria-hidden="true"
              >
                {highlightedLines.map((line, i) => (
                  <div key={i}>{highlightLine(line)}{'\n'}</div>
                ))}
              </pre>
              <textarea
                ref={editorRef}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                onScroll={handleScroll}
                className="absolute inset-0 pt-8 px-6 pb-6 font-mono text-xs leading-relaxed bg-transparent text-transparent caret-white resize-none outline-none overflow-auto whitespace-pre-wrap break-words"
                spellCheck={false}
              />
            </div>

            {/* Validation Messages */}
            {validationMsgs.length > 0 && (
              <div className="px-6 py-2 bg-[#0d0d0d] border-b border-gray-800 space-y-1 shrink-0 max-h-20 overflow-y-auto">
                {validationMsgs.map((m, i) => (
                  <div key={i} className={`text-[9px] font-bold uppercase ${m.level === 'error' ? 'text-red-400' : 'text-yellow-400'}`}>
                    {m.level === 'error' ? '✕' : '⚠'} L{m.line}: {m.msg}
                  </div>
                ))}
              </div>
            )}

            {/* Action Bar */}
            <div className="px-6 py-3 border-b border-gray-800 flex justify-between items-center bg-[#111] shrink-0">
              <div className="text-[9px] text-gray-500 font-bold uppercase truncate">
                CTX: {repoContext.prNumber ? `PR #${repoContext.prNumber} // ` : ''}{repoContext.fullName} {' // '} Risk: {(repoContext.riskScore * 10).toFixed(1)}/10
              </div>
              <div className="flex gap-3">
                <button onClick={downloadJson} className="px-4 py-2 border border-gray-700 text-[9px] font-bold uppercase text-gray-400 hover:border-white hover:text-white transition-all">
                  ↓ JSON
                </button>
                <button onClick={handleRun} disabled={validationMsgs.some(m => m.level === 'error')} className="px-6 py-2 bg-white text-black text-[9px] font-black uppercase tracking-widest hover:bg-green-400 transition-all disabled:bg-gray-700 disabled:text-gray-500 disabled:cursor-not-allowed">
                  ▶ Run
                </button>
              </div>
            </div>

            {/* Output + Results */}
            <div className="h-56 flex shrink-0 overflow-hidden">
              {/* Logs */}
              <div className={`${results ? 'w-1/2 border-r border-gray-800' : 'w-full'} bg-[#050505] p-4 overflow-y-auto font-mono text-[10px]`}>
                {output.map((line, i) => (
                  <div key={i} className={`mb-0.5 ${
                    line.includes('[ERR]') || line.includes('BLOCKED') ? 'text-red-400' :
                    line.includes('ALLOWED') || line.includes('[RDY]') ? 'text-green-400' :
                    line.includes('[EXEC]') || line.includes('[ORCH]') ? 'text-yellow-400' :
                    line.includes('[SCAN]') || line.includes('[EDS]') ? 'text-cyan-400' :
                    line.includes('[AUDIT]') ? 'text-blue-400' : 'text-gray-500'
                  }`}>
                    <span className="opacity-30 mr-2 select-none">{String(i).padStart(3, '0')}</span>{line}
                  </div>
                ))}
                <div className="animate-pulse inline-block w-1.5 h-3.5 bg-gray-700 ml-1 mt-1"></div>
              </div>

              {/* Results Panel */}
              {results ? (
                <div className="w-1/2 bg-[#080808] p-4 overflow-y-auto space-y-3">
                  <div className="text-[9px] font-black text-gray-500 uppercase tracking-widest border-b border-gray-800 pb-2">Analysis Results</div>
                  <div className="flex items-end gap-3">
                    <span className="text-3xl font-light tabular-nums text-white italic">{results.score}<span className="text-sm text-gray-500">/100</span></span>
                    <span className={`text-[10px] font-black uppercase ${
                      results.band === 'CRITICAL' ? 'text-red-500' :
                      results.band === 'SUSPICIOUS' ? 'text-yellow-500' : 'text-green-500'
                    }`}>{results.band}</span>
                  </div>
                  <div className={`text-[10px] font-black uppercase tracking-widest px-3 py-1.5 inline-block ${
                    results.verdict === 'BLOCKED' ? 'bg-red-500/20 text-red-400 border border-red-500/30' : 'bg-green-500/20 text-green-400 border border-green-500/30'
                  }`}>{results.verdict}</div>
                  <div className="text-[9px] text-gray-500 uppercase font-bold">Engines: {results.engines.join(' → ')}</div>
                  {results.content_hash && (
                    <div className="bg-white/[0.02] border border-white/5 p-2 rounded-sm">
                      <div className="text-[7px] text-gray-600 uppercase font-bold tracking-widest mb-1">Evidence Fingerprint</div>
                      <div className="text-[8px] text-green-400 font-mono break-all">{results.content_hash}</div>
                    </div>
                  )}
                  {results.evidence?.exfil && (
                    <div className="bg-cyan-500/[0.04] border border-cyan-500/20 p-2 rounded-sm space-y-1">
                      <div className="text-[7px] text-cyan-500 uppercase font-bold tracking-widest flex items-center justify-between">
                        <span>Sentinel-X Canonical Evidence</span>
                        <span className="text-gray-600">{results.evidence.contractVersion}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[9px] font-black text-cyan-400 uppercase">{results.evidence.exfil.hypothesis}</span>
                        <span className={`text-[9px] font-black uppercase ${
                          results.evidence.exfil.verdict === 'ENTAILED' ? 'text-red-400' :
                          results.evidence.exfil.verdict === 'NOT_ENTAILED' ? 'text-green-400' : 'text-yellow-400'
                        }`}>{results.evidence.exfil.verdict}</span>
                        <span className="text-[8px] text-gray-500">conf {(results.evidence.exfil.confidence * 100).toFixed(0)}%</span>
                        <span className="text-[8px] text-gray-500">egress {results.evidence.exfil.egressObserved} | exec {results.evidence.exfil.execObserved}</span>
                      </div>
                      {results.evidence.exfil.source && (
                        <div className="text-[8px] font-mono text-gray-300">
                          <span className="text-gray-600 uppercase tracking-widest">SOURCE </span>{results.evidence.exfil.source.kind} <span className="text-cyan-400">{results.evidence.exfil.source.label}</span> @L{results.evidence.exfil.source.line}
                        </div>
                      )}
                      {results.evidence.exfil.transformations.length > 0 && (
                        <div className="text-[8px] font-mono text-gray-400 flex items-center gap-1 flex-wrap">
                          <span className="text-gray-600 uppercase tracking-widest">VIA </span>
                          {results.evidence.exfil.transformations.map((t: string, idx: number) => (
                            <span key={idx} className="flex items-center gap-1">
                              {idx > 0 && <span className="text-cyan-500">→</span>}
                              <span className="px-1 border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">{t}</span>
                            </span>
                          ))}
                        </div>
                      )}
                      {(results.evidence.exfil.sink || results.evidence.exfil.target) && (
                        <div className="text-[8px] font-mono text-gray-300">
                          <span className="text-gray-600 uppercase tracking-widest">SINK </span>{(results.evidence.exfil.sink?.api || results.evidence.exfil.target?.api)}
                          {results.evidence.exfil.sink?.channel && <span className="text-gray-500"> / {results.evidence.exfil.sink.channel}</span>}
                          {results.evidence.exfil.sink?.host && <span className="text-cyan-400"> / {results.evidence.exfil.sink.host}</span>}
                          {results.evidence.exfil.sink?.line && <span className="text-gray-500"> @L{results.evidence.exfil.sink.line}</span>}
                        </div>
                      )}
                      {results.evidence.exfil.verdict !== 'ENTAILED' && results.evidence.exfil.reason && (
                        <div className="text-[7px] text-yellow-400/80">{results.evidence.exfil.reason}</div>
                      )}
                      <div className="text-[7px] text-gray-600 font-mono break-all">filesSha256 {results.evidence.artifacts.filesSha256 || '(null)'}</div>
                    </div>
                  )}
                  {results.findings.length > 0 && (
                    <div className="space-y-1 mt-2">
                      <div className="text-[9px] text-gray-500 uppercase font-bold">Findings:</div>
                      {results.findings.map((f, i) => (
                        <div key={i} className="text-[9px] px-2 py-1 bg-white/5 border border-white/5">
                          <div className="flex justify-between">
                            <span className="text-white font-bold">{f.rule}</span>
                            <span className={f.severity === 'CRITICAL' ? 'text-red-400' : f.severity === 'HIGH' ? 'text-orange-400' : 'text-yellow-400'}>{f.severity}</span>
                          </div>
                          <div className="text-[7px] text-gray-500 mt-0.5 truncate">{f.file}</div>
                          {f.description && (
                            <div className="text-[7px] text-gray-400 mt-0.5 truncate">{f.description}</div>
                          )}
                          {f.evidence && (
                            <pre className="mt-0.5 text-[7px] text-gray-600 bg-white/5 p-1 rounded overflow-x-auto whitespace-pre-wrap max-h-12">{f.evidence}</pre>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div className="w-1/2 bg-[#080808] p-4 flex flex-col items-center justify-center text-center border-l border-gray-800">
                  <div className="text-3xl mb-2 opacity-50">⚡</div>
                  <div className="text-[10px] font-black text-gray-500 uppercase tracking-widest">Awaiting Execution</div>
                  <div className="text-[8px] text-gray-600 mt-2 max-w-[80%] uppercase">
                    Build your playbook logic and press RUN to evaluate the target PR against the defined security profile.
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
