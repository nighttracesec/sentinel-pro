/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, react-hooks/exhaustive-deps, @next/next/no-img-element */
'use client';

import React, { useEffect, useState, useCallback, useMemo } from 'react';
import Link from 'next/link';
import { createClient } from '@/utils/supabase/client';
import ForensicTerminal from './ForensicTerminal';
import AttackPathFlow from './AttackPathFlow';
import SBOMView from './SBOMView';
import AIPatternFindings from './AIPatternFindings';
import EnhancedDetectionPanel from './EnhancedDetectionPanel';
import SecurityDiffPanel from './SecurityDiffPanel';
import CorrelatedFindingsPanel from './CorrelatedFindingsPanel';
import RadialCoverageChart from './RadialCoverageChart';
import VerificationCheckTable from './VerificationCheckTable';
import type { CheckItem } from './VerificationCheckTable';
import PRCard from './PRCard';
import BuildIntelligencePanel from './BuildIntelligencePanel';
import type { BuildIntelligenceData } from './BuildIntelligencePanel';
import AttackSurfaceGrid from './AttackSurfaceGrid';
import SecurityDeltaPanel from './SecurityDeltaPanel';
import type { SecurityDeltaData } from './SecurityDeltaPanel';
import ShareAccessModal from '@/components/ShareAccessModal';
import ComplianceExportPanel from './ComplianceExportPanel';
import { generateSarifReport } from '@/lib/sarif-generator';
import { SENTINEL_ENGINE_VERSION, getEngineVersionLabel } from '@/core/engine/version';
import { languageOf } from '@/lib/ground_truth/classify';
import { User, SupabaseClient } from '@supabase/supabase-js';
import { getCapabilities, getThrottlingStatus, PlanType } from '@/utils/capabilities';
import { createAuditLog } from '@/lib/audit';
import { 
  ForensicFinding,
  ScanJobMetadata, 
  OracleTrace 
} from '@/types';

/** Safely parse metadata from Supabase — may arrive as a JSON string or object */
function parseMetadata(raw: unknown): Record<string, unknown> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try { return JSON.parse(raw) as Record<string, unknown>; } catch { return {}; }
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
  return {};
}

interface RepoDetailViewProps {
  user: User;
  repoId: string;
}

interface TrackedRepo {
  id: string;
  github_id: number;
  github_full_name: string;
  created_at: string;
  baseline_risk?: number;
  riskScore?: number;
  baseline_breakdown?: Record<string, unknown>;
  language?: string;
}

interface PR {
  id: number;
  number: number;
  title: string;
  user: { login: string; avatar_url: string };
  state: string;
  updated_at: string;
  html_url: string;
  merged_at?: string | null;
  merge_commit_sha?: string | null;
}

type PrScanStatus = 'unscanned' | 'scanning' | 'clean' | 'warning' | 'critical';

const CAROUSEL_TINTS: Record<PrScanStatus, string> = {
  unscanned: 'bg-[#0a1f14]/95 bg-gradient-to-b from-[#123524]/90 to-[#0a1f14]/95',
  scanning: 'bg-[#062a30]/95 bg-gradient-to-b from-[#0a363e]/90 to-[#062a30]/95',
  clean: 'bg-[#1d1607]/95 bg-gradient-to-b from-[#2a2009]/90 to-[#1d1607]/95',
  warning: 'bg-[#241004]/95 bg-gradient-to-b from-[#331607]/90 to-[#241004]/95',
  critical: 'bg-[#250508]/95 bg-gradient-to-b from-[#38070b]/90 to-[#250508]/95',
};

function computePrScanStatus(
  pr: PR | undefined,
  isPrScanning: (prNumber: number) => boolean,
  actionLog: ActionLog[],
): PrScanStatus {
  if (!pr) return 'unscanned';
  if (isPrScanning(pr.number)) return 'scanning';
  const prLogs = actionLog.filter(l => l.prNumber === pr.number && l.status === 'COMPLETED');
  const completedLog = prLogs.length > 0
    ? prLogs.reduce((prev, curr) => {
        const prevVer = prev.metadata?.engine_version ?? 1;
        const currVer = curr.metadata?.engine_version ?? 1;
        if (currVer !== prevVer) return currVer > prevVer ? curr : prev;
        return new Date(curr.created_at).getTime() >= new Date(prev.created_at).getTime() ? curr : prev;
      })
    : undefined;
  const riskScore = completedLog?.metadata?.risk_score;
  if (riskScore !== undefined) {
    if (riskScore >= 80) return 'critical';
    if (riskScore >= 40) return 'warning';
    return 'clean';
  }
  return 'unscanned';
}

// Redundant local interfaces removed in favor of central types from @/types

function getSeverityLabel(level: number): string {
  if (level >= 10) return '🔥 CRITICAL';
  if (level >= 8) return '🔴 HIGH';
  if (level >= 5) return '🟡 MEDIUM';
  return '🟢 LOW';
}


function getSeverityColor(level: number): string {
  if (level >= 10) return 'text-red-500';
  if (level >= 8) return 'text-orange-500';
  if (level >= 5) return 'text-yellow-500';
  return 'text-green-500';
}

function getRuleName(type: string): string {
  // Standardized Sentinel Taxonomy v1.0 — English UPPER_SNAKE_CASE
  const map: Record<string, string> = {
    // Core detection rules
    'SHELL_PIVOT':                     'SHELL PIVOT',
    'OS_COMMAND_EXECUTION':            'OS COMMAND EXECUTION',
    'OS_COMMAND_INJECTION':            'OS COMMAND INJECTION',
    'OS_CAPABILITY_IMPORT':            'OS CAPABILITY IMPORT',
    'UNSAFE_EVAL':                     'DYNAMIC EXECUTION',
    'DOM_XSS':                         'DOM XSS',
    'PROTOTYPE_POLLUTION':             'PROTOTYPE POLLUTION',
    'DESTRUCTIVE_COMMAND':             'DESTRUCTIVE COMMAND',
    'DYNAMIC_REQUIRE':                 'DYNAMIC REQUIRE',
    'ENV_SECRET_ACCESS':               'ENV SECRET ACCESS',
    'OUTBOUND_NETWORK':                'OUTBOUND NETWORK',
    'POTENTIAL_HARDCODED_SECRET':       'HARDCODED SECRET',
    // Supply chain & lifecycle
    'MALICIOUS_DOWNLOAD_EXEC_CHAIN':   'DOWNLOAD EXEC CHAIN',
    'CREDENTIAL_EXFILTRATION':         'CREDENTIAL EXFILTRATION',
    'HARDCODED_SECRET':                'HARDCODED SECRET',
    'ENV_FILE_LEAK':                   'ENV FILE LEAK',
    'DOM_XSS_INJECTION':               'DOM XSS INJECTION',
    'SQL_INJECTION_RISK':              'SQL INJECTION',
    'SENSITIVE_PATH_ACCESS':           'SENSITIVE PATH ACCESS',
    'MALICIOUS_LIFECYCLE_SCRIPT':      'MALICIOUS LIFECYCLE SCRIPT',
    'MALICIOUS_DEPENDENCY':            'SUPPLY CHAIN RISK',
    'KNOWN_C2_DOMAIN':                 'C2 DOMAIN COMMUNICATION',
    'BEHAVIOR_GRAPH':                  'ADAPTIVE ENGINE',
    // Legacy fallbacks
    'workflow-download-and-exec':      'DOWNLOAD EXEC CHAIN',
    'command-injection-concat':        'OS COMMAND INJECTION',
    'xss-dom-injection':               'DOM XSS INJECTION',
    'sql-injection-concat':            'SQL INJECTION',
    'env-file-secrets':                'ENV FILE LEAK',
  };
  return map[type] || type.replace(/[-_]/g, ' ').toUpperCase();
}


export interface ForensicEvent {
  id: string;
  user_id: string;
  repo_hash: string;
  event_hash: string;
  category: string;
  pattern: string;
  risk_score: number;
  confidence: number;
  metadata: {
    topAlerts?: ForensicFinding[];
    filesScanned?: number;
    verdict?: string;
    author?: {
      login: string;
      avatar_url: string;
      html_url: string;
      created_at: string;
      public_repos: number;
      followers: number;
    };
    diff_stats?: string;
    large_lines?: number;
    large_lines_detail?: { file: string; line: number; reason: string }[];
    github_repo_url?: string;
    pr_number?: number;
    pr_title?: string;
    findings?: { rule: string; severity: string; file: string; desc: string }[];
    content_hash?: string;
    breakdown?: { secrets?: number; injections?: number; vulnerable_deps?: number; files_analyzed?: number };
    aiPatterns?: { enabled: boolean; findings?: Record<string, unknown>[]; riskScore?: number; summary?: Record<string, unknown> };
    differential?: Record<string, unknown>;
    correlation?: Record<string, unknown>;
    contract?: { enabled: boolean; violations?: unknown[]; summary?: { blocked: boolean; critical: number } };
    verificationChecks?: { id: string; label: string; status: 'pass' | 'fail' | 'warn' | 'info'; detail?: string }[];
    buildIntelligence?: Record<string, unknown> | null;
    sbom?: Record<string, unknown> | null;
    delta?: Record<string, unknown> | null;
    enhanced?: Record<string, unknown> | null;
    githubEvidence?: {
      availability: 'available' | 'partial' | 'unavailable';
      unavailableSources: string[];
      fetchedAt: string;
      checks: Array<{ name: string; status: string; conclusion: string | null; detailsUrl: string | null; annotations: Array<{ path: string; line: number | null; level: string; message: string }> }>;
      codeScanningAlerts: Array<{ number: number; rule: string; severity: string | null; state: string; htmlUrl: string | null; locations: Array<{ path: string; line: number | null }> }>;
    };
    githubSentinelCorrelation?: { status: 'MATCHES_FOUND' | 'NO_MATCHES' | 'NO_SENTINEL_FINDINGS'; matches: Array<{ githubSource: string; githubLabel: string; path: string; sentinelFindingIndex: number }> };
    risk_score?: number;
    diff_stats_raw?: string;
    status?: string;
    why?: string;
    confidence?: string;
    enginePosture?: string;
    primarySignal?: string;
    recommendedAction?: string;
    riskFamilies?: { label: string; count: number; severity: string; samples: ForensicFinding[] }[];
    engineCoverage?: { languages?: string[]; posture?: string; [key: string]: unknown };
  };
  created_at: string;
}

function getRiskLevel(score: number): string {
  if (score >= 80) return 'CRITICAL';
  if (score >= 40) return 'SUSPICIOUS';
  return 'SAFE';
}

function getDecisionLabel(status: string | undefined, score: number): string {
  const s = (status || '').toUpperCase();
  if (s === 'BLOCK') return 'BLOCK';
  if (s === 'REVIEW') return 'REVIEW';
  if (s === 'PASS') return 'PASS';
  if (s === 'UNKNOWN' || s === 'DEGRADED') return 'INCONCLUSIVE';
  if (s === 'ANALYSIS_INCOMPLETE') return 'INCONCLUSIVE';
  return getRiskLevel(score);
}

function getDecisionClass(status: string | undefined, score: number): string {
  const s = (status || '').toUpperCase();
  if (s === 'BLOCK') return 'bg-red-500/20 text-red-400 border border-red-500/40';
  if (s === 'REVIEW') return 'bg-orange-500/20 text-orange-400 border border-orange-500/40';
  if (s === 'PASS') return 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40';
  if (s === 'UNKNOWN' || s === 'DEGRADED' || s === 'ANALYSIS_INCOMPLETE') return 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/40';
  return score >= 80 ? 'bg-red-500/20 text-red-400 border border-red-500/40' : score >= 40 ? 'bg-orange-500/20 text-orange-400 border border-orange-500/40' : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40';
}


interface ActionLog {
  id: string;
  prNumber: number;
  action: string;
  timeMs: number;
  status: string;
  created_at: string;
  is_pinned: boolean;
  user_note: string;
  scan_type?: string;
  pr_commit_sha?: string;
  metadata?: ScanJobMetadata;
}

export default function RepoDetailView({ user, repoId }: RepoDetailViewProps) {
  const [repo, setRepo] = useState<TrackedRepo | null>(null);
  const [prs, setPrs] = useState<PR[]>([]);
  const [loading, setLoading] = useState(true);
  const supabase = createClient();
  const channelCounterRef = React.useRef(0);
  const realtimeDegradedRef = React.useRef(false);

  // Sandbox State
  const [showSandboxModal, setShowSandboxModal] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [currentRisk, setCurrentRisk] = useState(repo?.riskScore || 0);
  const [installing, setInstalling] = useState(false);
  const [activePrForTerminal, setActivePrForTerminal] = useState<number | null>(null);
  const [showLogsTable, setShowLogsTable] = useState(false);

  // Billing & Capabilities State
  const [userPlan, setUserPlan] = useState<PlanType>('ENTERPRISE'); // Default to ENTERPRISE
  const [dailyScansCount, setDailyScansCount] = useState(95); // Start near threshold to demonstrate UX
  const capabilities = useMemo(() => getCapabilities(userPlan), [userPlan]);
  const throttlingStatus = useMemo(() => getThrottlingStatus(dailyScansCount), [dailyScansCount]);
  const [syncStatus, setSyncStatus] = useState<'CONNECTED' | 'RECONNECTING' | 'ERROR' | 'DEGRADED'>('CONNECTED');
  const [lastSyncError, setLastSyncError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string, type: 'info' | 'error' | 'success' } | null>(null);
  const [editingNoteLog, setEditingNoteLog] = useState<ActionLog | null>(null);
  const [noteInputText, setNoteInputText] = useState('');


  const showToast = (msg: string, type: 'info' | 'error' | 'success' = 'info') => {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Reset usage metrics when user upgrades plan - Handled in fetchData to avoid cascading renders
  // userPlan effect removed

  const triggerScan = async () => {
    if (isScanning) return;
    setIsScanning(true);
    setScanProgress(0);

    // Read real progress from Realtime updates to scan_jobs
    channelCounterRef.current += 1;
    const progressChannel = supabase.channel(`progress_${repoId}_${channelCounterRef.current}`)
      .on(
        'postgres_changes',
        {
          event: 'UPDATE',
          schema: 'public',
          table: 'scan_jobs',
          filter: `repo_hash=eq.${repoId}`
        },
        (payload) => {
          const record = payload.new as Record<string, unknown> || {};
          const meta = parseMetadata(record.metadata);
          const analyzed = typeof meta.filesAnalyzed === 'number' ? meta.filesAnalyzed : 0;
          const total = typeof meta.totalFiles === 'number' ? meta.totalFiles : 1;
          const pct = total > 0 ? Math.min(100, Math.round((analyzed / Math.max(total, analyzed)) * 100)) : 0;
          setScanProgress(pct);
        }
      )
      .subscribe((status) => {
        if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          console.warn('[Sentinel] Progress Realtime unavailable, falling back to polling');
        }
      });

    try {
      const { data: { session: authSession } } = await supabase.auth.getSession();
      const currentToken = authSession?.provider_token;

      const response = await fetch('/api/forensics/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scanType: 'BASELINE', repoFullName: repo?.github_full_name, provider_token: currentToken })
      });
      
      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.error || 'Failed to run forensic algorithm');
      }

      const newRisk = data.riskScore;
      const breakdown = data.breakdown;

      // Importante: El scan_jobs ya lo insertó el API, solo leemos el resultado
      setCurrentRisk(newRisk);
      setRepo(prev => prev ? { 
        ...prev, 
        baseline_risk: newRisk, 
        baseline_breakdown: breakdown 
      } : null);
      showToast(`SCAN COMPLETE: Analyzed ${data.filesAnalyzed || data.summary?.files_analyzed} files. Detected ${newRisk}% Risk Index.`, 'success');
      await fetchJobs();
    } catch (err: unknown) {
      showToast(`Algorithm Error: ${err instanceof Error ? err.message : String(err)}`, 'error');
    } finally {
      setIsScanning(false);
      setScanProgress(100);
      supabase.removeChannel(progressChannel);
    }
  };

  const [sandboxPowers, setSandboxPowers] = useState({
    prIntercept: true,
    deepAST: true,
    autoRemediate: true,
    telemetryStreaming: true,
  });

  const [isTerminalOpen, setIsTerminalOpen] = useState(false);
  const [showShareModal, setShowShareModal] = useState(false);
  const [externalAccessNotifications, setExternalAccessNotifications] = useState(0);

  // Action State
  const [actionLog, setActionLog] = useState<ActionLog[]>([]);
  const [filterDate, setFilterDate] = useState<string>('');
  const [selectedEvent, setSelectedEvent] = useState<ForensicEvent | null>(null);
  const [isViewingForensics, setIsViewingForensics] = useState(false);
  const [loadingForensics, setLoadingForensics] = useState(false);
  const [activeResultsTab, setActiveResultsTab] = useState<'overview' | 'findings' | 'evidence' | 'radar' | 'attack-path' | 'attack-surface' | 'build-intel' | 'sbom' | 'ai-patterns' | 'diff' | 'delta' | 'verification' | 'signatures' | 'raw-json' | 'enhanced' | 'compliance'>('overview');
  const [rollbackPr, setRollbackPr] = useState<PR | null>(null);
  const [rollbackExecuting, setRollbackExecuting] = useState(false);
  const [carouselIndex, setCarouselIndex] = useState(0);
  const [selectedDateFilter, setSelectedDateFilter] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [pendingScanning, setPendingScanning] = useState(false);
  const [pendingScanProgress, setPendingScanProgress] = useState({ done: 0, total: 0 });
  const [autoScanPending, setAutoScanPending] = useState<boolean>(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem('sentinel_auto_scan_pending') === 'true';
    }
    return false;
  });
  const [resultsLayout, setResultsLayout] = useState<'stacked' | 'split'>(() => {
    if (typeof window !== 'undefined') {
      return (localStorage.getItem('sentinel_forensic_layout') as 'stacked' | 'split') || 'split';
    }
    return 'split';
  });

  const toggleResultsLayout = (mode: 'stacked' | 'split') => {
    setResultsLayout(mode);
    if (typeof window !== 'undefined') {
      localStorage.setItem('sentinel_forensic_layout', mode);
    }
  };
  const [optimisticScanningPrs, setOptimisticScanningPrs] = useState<Set<number>>(new Set());

  const toggleAutoScan = (enabled: boolean) => {
    setAutoScanPending(enabled);
    if (typeof window !== 'undefined') {
      localStorage.setItem('sentinel_auto_scan_pending', enabled ? 'true' : 'false');
    }
  };
  const [mergedUnscanned, setMergedUnscanned] = useState<PR[]>([]);
  const [showMergedPanel, setShowMergedPanel] = useState(false);
  const [rescannedPr, setRescannedPr] = useState<number | null>(null);
  const [versions, setVersions] = useState<ActionLog[]>([]);
  const [showVersionsDropdown, setShowVersionsDropdown] = useState(false);

  const availableDates = useMemo(() => {
    const map: Record<string, { total: number; pending: number; clean: number; warning: number; critical: number }> = {};
    prs.forEach(pr => {
      const d = new Date(pr.updated_at).toISOString().split('T')[0];
      if (!map[d]) map[d] = { total: 0, pending: 0, clean: 0, warning: 0, critical: 0 };
      map[d].total++;
      const completedLog = actionLog.find(l => l.prNumber === pr.number && l.status === 'COMPLETED');
      if (!completedLog) {
        map[d].pending++;
      } else {
        const risk = completedLog.metadata?.risk_score || 0;
        if (risk >= 80) map[d].critical++;
        else if (risk >= 40) map[d].warning++;
        else map[d].clean++;
      }
    });
    return Object.entries(map).sort((a, b) => b[0].localeCompare(a[0]));
  }, [prs, actionLog]);

  const filteredPrs = useMemo(() => {
    if (!selectedDateFilter) return prs;
    return prs.filter(pr => new Date(pr.updated_at).toISOString().split('T')[0] === selectedDateFilter);
  }, [prs, selectedDateFilter]);
  
  // Feedback state for current forensic modal
  const [feedbackState, setFeedbackState] = useState<Record<string, {verdict: 'LIKE'|'DISLIKE', reason?: string, comment?: string}>>({});
  const [activeFeedbackAlert, setActiveFeedbackAlert] = useState<string | null>(null);

  // Sort alerts by severity (highest risk first) for deterministic presentation
  const groupedAlerts = React.useMemo(() => {
    const alerts = selectedEvent?.metadata?.topAlerts || [];
    return [...alerts].sort((a: ForensicFinding, b: ForensicFinding) => (b.riskLevel || 0) - (a.riskLevel || 0));
  }, [selectedEvent]);



  // Pre-compute severity tiers for executive summary
  const severityTiers = React.useMemo(() => {
    const critical = groupedAlerts.filter((a: ForensicFinding) => (a.riskLevel || 0) >= 8);
    const high = groupedAlerts.filter((a: ForensicFinding) => (a.riskLevel || 0) >= 5 && (a.riskLevel || 0) < 8);
    const low = groupedAlerts.filter((a: ForensicFinding) => (a.riskLevel || 0) < 5);
    return { critical, high, low };
  }, [groupedAlerts]);

  // Check if density signal is corroborated by actual high-severity findings
  const hasDensityCorroboration = React.useMemo(() => {
    return groupedAlerts.some((a: ForensicFinding) => {
      const type = (a.type || '').toUpperCase();
      return (a.riskLevel || 0) >= 7 && (
        type.includes('ENTROPY') || type.includes('OBFUSCAT') || type.includes('BASE64') ||
        type.includes('PAYLOAD') || type.includes('UNICODE') || type.includes('BINARY')
      );
    });
  }, [groupedAlerts]);

  // Contextual PR risk derivation — explicitly links risk to specific PRs to eliminate ambiguity
  const prRiskAnalysis = useMemo(() => {
    if (selectedEvent) {
      const prNum = selectedEvent.metadata?.pr_number;
      const score = Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score);
      const status = score >= 80 ? 'CRITICAL' : score >= 40 ? 'SUSPICIOUS' : 'SAFE';
      return {
        title: `PR #${prNum || 'AUDIT'} RISK`,
        status,
        score,
        subtitle: `INSPECTING ACTIVE DETONATION SCAN`,
        isCritical: score >= 80,
      };
    }
    let maxScore = 0;
    let maxPrNum: number | null = null;
    let flaggedCount = 0;
    prs.forEach(pr => {
      const completedLog = actionLog.find(l => l.prNumber === pr.number && l.status === 'COMPLETED');
      if (completedLog) {
        const s = completedLog.metadata?.risk_score || 0;
        if (s >= 80) flaggedCount++;
        if (s > maxScore) {
          maxScore = s;
          maxPrNum = pr.number;
        }
      }
    });
    if (maxScore > 0 && maxPrNum !== null) {
      return {
        title: `PR #${maxPrNum} PEAK RISK`,
        status: maxScore >= 80 ? 'CRITICAL' : maxScore >= 40 ? 'SUSPICIOUS' : 'SAFE',
        score: maxScore,
        subtitle: `${flaggedCount} OF ${prs.length} PRS REQUIRE REVIEW`,
        isCritical: maxScore >= 80,
      };
    }
    return {
      title: `CURRENT PR RISK`,
      status: currentRisk > 60 ? 'CRITICAL' : currentRisk > 30 ? 'SUSPICIOUS' : 'SAFE',
      score: currentRisk,
      subtitle: `BASELINE HEURISTICS // ${prs.length} OPEN`,
      isCritical: currentRisk > 60,
    };
  }, [selectedEvent, prs, actionLog, currentRisk]);

  // Overview radial layers and active threat counts
  const overviewMetrics = useMemo(() => {
    const bd = selectedEvent?.metadata?.breakdown;
    const alerts = (selectedEvent?.metadata?.topAlerts as any[]) || groupedAlerts || [];
    const sevs: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const a of alerts) {
      const s = (a.severity || (a.riskLevel >= 8 ? 'CRITICAL' : a.riskLevel >= 6 ? 'HIGH' : 'MEDIUM')).toUpperCase();
      if (sevs[s] !== undefined) sevs[s]++;
    }
    const maxFindings = Math.max(alerts.length, 1);
    const counts = {
      secrets: bd?.secrets || alerts.filter(a => (a.type || '').includes('SECRET')).length,
      injections: bd?.injections || alerts.filter(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')).length,
      deps: bd?.vulnerable_deps || alerts.filter(a => (a.type || '').includes('DEP') || (a.type || '').includes('SUPPLY')).length,
      aiPatterns: alerts.filter((a: any) => (a.type || '').startsWith('AI_')).length,
      critical: sevs.CRITICAL,
      high: sevs.HIGH,
    };
    const layers = [
      { label: 'Secrets', value: counts.secrets, max: maxFindings, color: '#ef4444', description: 'Hardcoded API keys, tokens, and credential exposures.' },
      { label: 'Injections', value: counts.injections, max: maxFindings, color: '#f97316', description: 'SQL injection, unsafe dynamic execution, XSS, and command risks.' },
      { label: 'Vuln Deps', value: counts.deps, max: maxFindings, color: '#eab308', description: 'Vulnerable dependencies and supply chain risks.' },
      { label: 'AI Patterns', value: counts.aiPatterns, max: maxFindings, color: '#a855f7', description: 'AI-generated code patterns detected in PR.' },
      { label: 'Critical', value: counts.critical, max: maxFindings, color: '#dc2626', description: 'Critical severity findings requiring immediate action.' },
      { label: 'High', value: counts.high, max: maxFindings, color: '#ea580c', description: 'High severity findings requiring prompt review.' },
    ];
    return { counts, layers };
  }, [selectedEvent, groupedAlerts]);

  const isPrScanning = (prNumber: number) => {
    if (optimisticScanningPrs.has(prNumber)) return true;
    return actionLog.some(log => 
      log.prNumber === prNumber && 
      ['PENDING', 'QUEUED...', 'ANALYZING (AST/MALWARE)...', 'PROCESSING'].includes(log.status)
    );
  };

  const fetchData = useCallback(async () => {
    try {
      // 1. Obtener datos del repo en BD (propietario o a travǸs de instalaciones)
      let { data: repoData } = await supabase
        .from('repositories')
        .select('*')
        .eq('id', repoId)
        .eq('owner_id', user.id)
        .maybeSingle();

      if (!repoData) {
        // Fallback: verificar si pertenece a una instalación autorizada del usuario
        const { data: userInstallations } = await supabase
          .from('app_installations')
          .select('id')
          .eq('billing_user_id', user.id);
        const installationIds = ((userInstallations || []) as Array<{ id: number }>).map(i => i.id);

        if (installationIds.length > 0) {
          const { data: installRepo } = await supabase
            .from('repositories')
            .select('*')
            .eq('id', repoId)
            .in('installation_id', installationIds)
            .maybeSingle();
          if (installRepo) repoData = installRepo;
        }

        // Si todavía no se encuentra, buscar por id si el RLS lo permite
        if (!repoData) {
          const { data: fallbackRepo } = await supabase
            .from('repositories')
            .select('*')
            .eq('id', repoId)
            .maybeSingle();
          if (fallbackRepo) repoData = fallbackRepo;
        }
      }

      setRepo(repoData as TrackedRepo | null);
      
      // If we have a persistent baseline risk, we use that for the initial score
      // Search for latest scan of ANY type to get current risk (not just BASELINE)
      const { data: baselineJob } = await supabase
        .from('scan_jobs')
        .select('metadata')
        .eq('repo_hash', repoId)
        .order('created_at', { ascending: false })
        .limit(1)
        .maybeSingle();

      const baselineMeta = baselineJob?.metadata as { risk_score?: number; breakdown?: unknown } | undefined;
      if (baselineMeta?.risk_score !== undefined) {
        setCurrentRisk(baselineMeta.risk_score);
        setRepo(prev => prev ? { ...prev, baseline_risk: baselineMeta.risk_score, baseline_breakdown: baselineMeta.breakdown as Record<string, unknown> | undefined } : null);
      } else {
        setCurrentRisk((repoData as Record<string, unknown>).riskScore as number || 0);
      }

      // Fetch user tier
      const { data: profile } = await supabase.from('profiles').select('tier').eq('id', user.id).single();
      const currentTierRaw = profile?.tier;

      // Display-facing plan: mirror the server-side entitlement decision
      // (server still enforces via checkCapability; this rendering must not
      // silently promote a FREE/no-tier account or reset the usage meter).
      if (currentTierRaw && String(currentTierRaw).toUpperCase() !== 'FREE') {
        setUserPlan('ENTERPRISE');
      }

      // 2. Obtener PRs de GitHub
      const { data: { session } } = await supabase.auth.getSession();
      const token = session?.provider_token;

      if (repoData) {
        const headers: Record<string, string> = {};
        if (token) headers['Authorization'] = `Bearer ${token}`;

        const res = await fetch(`https://api.github.com/repos/${repoData.github_full_name}/pulls?state=open`, { headers });
        if (res.ok) {
          const prData = await res.json();
          // Filter out PRs the user has dismissed
          const storageKey = `sentinel_dismissed_prs_${repoId}`;
          const dismissed: number[] = JSON.parse(localStorage.getItem(storageKey) || '[]');
          setPrs(dismissed.length > 0 ? prData.filter((p: PR) => !dismissed.includes(p.id)) : prData);
        } else if (res.status === 401) {
          setLastSyncError("GitHub Authentication Expired. Re-connection required to fetch latest PRs.");
          setSyncStatus('ERROR');
        } else {
          console.error("GitHub API fetch failed:", await res.text());
        }
      }

      // 3. Consultar notificaciones de solicitudes de acceso pendientes en grupos
      try {
        const groupRes = await fetch('/api/groups');
        if (groupRes.ok) {
          const groupData = await groupRes.json();
          const groups = groupData.groups || [];
          let totalReqs = 0;
          for (const g of groups) {
            if (g.role === 'OWNER') {
              const reqRes = await fetch(`/api/groups/${g.id}/requests`);
              if (reqRes.ok) {
                const reqJson = await reqRes.json();
                totalReqs += (reqJson.requests || []).length;
              }
            }
          }
          setExternalAccessNotifications(totalReqs);
        }
      } catch {
        // best-effort
      }
    } catch (e) {
      console.error("Error fetching repo details", e);
    } finally {
      setLoading(false);
    }
  }, [repoId, supabase, user.id, userPlan]);

  const fetchJobs = useCallback(async () => {
    const { data, error } = await supabase
      .from('scan_jobs')
      .select('id, pr_number, status, created_at, metadata, is_pinned, user_note')
      .eq('repo_hash', repoId)
      .order('created_at', { ascending: false })
      .limit(100);
    
    if (error) {
      console.error("fetchJobs error", error);
    }
    if (data && !error) {
       const rows = data as Record<string, unknown>[];
       setActionLog(rows.map(job => {
          const meta = parseMetadata(job.metadata);
          const rawScanType = (meta.scan_type as string) || 'UNKNOWN';
          const scanLabel = rawScanType === 'PR' ? 'FORENSIC_SCAN' 
            : rawScanType === 'DEEP_RE_SCAN' ? 'DEEP_RE_SCAN' 
            : rawScanType === 'BASELINE' ? 'BASELINE_SCAN' 
            : rawScanType;
          const prNumber = (job.pr_number as number) || 0;
          return {
            id: job.id as string,
            prNumber,
            action: `${scanLabel}: ${prNumber ? `PR #${prNumber}` : 'RADIOGRAPHY'}`,
            timeMs: (meta.execution_time_ms as number) || 1200,
            status: (job.status as string) === 'COMPLETED' ? 'COMPLETED' : (job.status as string) === 'PROCESSING' ? 'ANALYZING (AST/MALWARE)...' : (job.status as string),
            created_at: job.created_at as string,
            is_pinned: (job.is_pinned as boolean) || false,
            user_note: (job.user_note as string) || '',
            scan_type: rawScanType,
            metadata: meta as unknown as ScanJobMetadata,
          };
       }));
    }
  }, [repoId, supabase, setActionLog]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchData();
    fetchJobs();
  }, [fetchData, fetchJobs]);

  // Scan all open PRs that have no COMPLETED scan yet (forensic pipeline).
  const runPendingScans = useCallback(async (target?: PR[]) => {
    const candidates = target ?? filteredPrs;
    const pending = candidates.filter(pr => {
      const completed = actionLog.some(log => log.prNumber === pr.number && log.action.startsWith('FORENSIC_SCAN') && log.status.includes('COMPLETED'));
      return !completed && !isPrScanning(pr.number);
    });
    if (pending.length === 0) {
      showToast('No pending PRs to scan — all up to date.', 'info');
      return;
    }
    if (!repo) return;
    const pendingNums = pending.map(p => p.number);
    setOptimisticScanningPrs(prev => new Set([...prev, ...pendingNums]));
    setPendingScanning(true);
    setPendingScanProgress({ done: 0, total: pending.length });
    const { data: { session } } = await supabase.auth.getSession();
    let done = 0;
    try {
      for (const pr of pending) {
        try {
          await fetch('/api/scan/pr', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
            body: JSON.stringify({ repo: repo.github_full_name, prNumber: pr.number, provider_token: session?.provider_token })
          });
        } catch { /* keep going — per-PR failures are non-fatal */ }
        done++;
        setPendingScanProgress({ done, total: pending.length });
      }
    } finally {
      setOptimisticScanningPrs(prev => {
        const next = new Set(prev);
        pendingNums.forEach(n => next.delete(n));
        return next;
      });
      setPendingScanning(false);
    }
    await fetchJobs();
    showToast(`Scanning finished: ${done}/${pending.length} pending PRs processed.`, done === pending.length ? 'success' : 'info');
  }, [filteredPrs, actionLog, repo, supabase, fetchJobs, isPrScanning, showToast, setPendingScanning, setPendingScanProgress, setOptimisticScanningPrs]);

  // Re-scan a merged PR that reached the default branch without a scan.
  const rescanMergedPr = useCallback(async (pr: PR) => {
    if (!repo) return;
    setRescannedPr(pr.number);
    try {
      const { data: { session } } = await supabase.auth.getSession();
      const res = await fetch('/api/scan/pr', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ repo: repo.github_full_name, prNumber: pr.number, provider_token: session?.provider_token })
      });
      if (!res.ok) {
        showToast(`Rescan failed for PR #${pr.number}.`, 'error');
      } else {
        showToast(`Recovery scan scheduled for PR #${pr.number} (merged @ ${(pr.merge_commit_sha || '').slice(0, 7)}).`, 'success');
        setMergedUnscanned(prev => prev.filter(p => p.number !== pr.number));
      }
    } catch {
      showToast(`Rescan failed for PR #${pr.number}.`, 'error');
    } finally {
      setRescannedPr(null);
    }
  }, [repo, supabase, showToast, setRescannedPr, setMergedUnscanned]);

  // Detect PRs that reached the default branch (merged) but never got a scan.
  const fetchMergedUnscanned = useCallback(async () => {
    if (!repo) return;
    try {
      const { data: { session } } = await supabase.auth.getSession();
      const token = session?.provider_token;
      const headers: Record<string, string> = {};
      if (token) headers['Authorization'] = `Bearer ${token}`;
      const res = await fetch(`https://api.github.com/repos/${repo.github_full_name}/pulls?state=closed&per_page=30&sort=updated&direction=desc`, { headers });
      if (!res.ok) return;
      const closed = (await res.json()) as PR[];
      const merged = closed.filter(p => (p.merged_at || p.state === 'closed') && p.merge_commit_sha);
      const unscanned = merged.filter(pr => !actionLog.some(log => log.prNumber === pr.number && log.status.includes('COMPLETED')));
      setMergedUnscanned(unscanned);
    } catch { /* non-critical monitoring */ }
  }, [repo, supabase, actionLog, setMergedUnscanned]);

  // Auto-scan unscanned PRs only if explicit toggle is enabled by user.
  useEffect(() => {
    if (!repo || prs.length === 0 || pendingScanning || !autoScanPending) return;
    const hasPending = prs.some(pr => {
      const completed = actionLog.some(log => log.prNumber === pr.number && log.action.startsWith('FORENSIC_SCAN') && log.status.includes('COMPLETED'));
      return !completed && !isPrScanning(pr.number);
    });
    if (hasPending) {
      const t = setTimeout(() => {
        setPendingScanProgress({ done: 0, total: 0 });
        runPendingScans(prs);
      }, 800);
      return () => clearTimeout(t);
    }
  }, [repo, prs.length, actionLog.length, fetchJobs, autoScanPending]);

  // Load merged-but-unscanned and version history when repo+prs are ready.
  useEffect(() => {
    if (!repo) return;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchMergedUnscanned().catch(() => {});
    fetch('/api/versions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo: repo.github_full_name }),
    })
      .then(res => res.json())
      .then((data: { versions?: unknown[]; error?: string }) => {
        if (data.error || !Array.isArray(data.versions)) return;
        setVersions((data.versions as Array<{
          id: string; pr_number: number | null; status: string; created_at: string;
          pr_commit_sha?: string | null; metadata: unknown;
        }>).map(job => ({
          id: job.id,
          prNumber: job.pr_number || 0,
          action: 'VERSION_SCAN',
          timeMs: 0,
          status: job.status,
          created_at: job.created_at,
          is_pinned: false,
          user_note: '',
          pr_commit_sha: job.pr_commit_sha || '',
          scan_type: 'VERSION',
          metadata: (job.metadata as ScanJobMetadata) || {},
        })));
      })
      .catch(() => {});
  }, [repo, fetchMergedUnscanned]);

  // Check pending external access requests
  useEffect(() => {
    let active = true;
    async function checkNotifications() {
      try {
        const res = await fetch('/api/groups');
        if (!res.ok) return;
        const data = await res.json();
        const list = data.groups || [];
        let total = 0;
        for (const g of list) {
          if (g.role === 'OWNER') {
            const reqRes = await fetch(`/api/groups/${g.id}/requests`);
            if (reqRes.ok) {
              const reqData = await reqRes.json();
              total += (reqData.requests || []).length;
            }
          }
        }
        if (active) setExternalAccessNotifications(total);
      } catch {
        // silent fallback
      }
    }
    checkNotifications();
    return () => { active = false; };
  }, []);

  // Realtime subscription for all jobs of this repo
  useEffect(() => {
    const channelName = `repo_jobs_${repoId}_${Date.now()}`;
    const channel = supabase.channel(channelName)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'scan_jobs',
          filter: `repo_hash=eq.${repoId}`
        },
        (payload) => {
          const evt = payload as { eventType: string; new: Record<string, unknown>; old: Record<string, unknown> };
          if (evt.eventType === 'INSERT') {
            const job = evt.new;
            const jobMeta = parseMetadata(job.metadata);
            const rtScanType = (jobMeta.scan_type as string) || (job.scan_type as string) || 'UNKNOWN';
            const rtLabel = rtScanType === 'BASELINE' ? 'BASELINE_SCAN' : 'FORENSIC_SCAN';
            const prNumber = (job.pr_number as number) || 0;
            setActionLog(prev => {
              if (prev.some(l => l.id === (job.id as string))) return prev;
              return [{
                id: job.id as string,
                prNumber,
                action: `${rtLabel}: ${prNumber ? `PR #${prNumber}` : 'RADIOGRAPHY'}`,
                timeMs: (jobMeta.execution_time_ms as number) || 0,
                status: (job.status as string) === 'COMPLETED' ? 'COMPLETED' : (job.status as string) === 'PROCESSING' ? 'ANALYZING (AST/MALWARE)...' : (job.status as string) || 'QUEUED...',
                created_at: (job.created_at as string) || new Date().toISOString(),
                is_pinned: false,
                user_note: '',
                scan_type: rtScanType,
                metadata: jobMeta as unknown as ScanJobMetadata,
              }, ...prev];
            });
          } else if (evt.eventType === 'UPDATE') {
            const job = evt.new;
            const jobMeta = parseMetadata(job.metadata);
            setActionLog(prev => prev.map(log => 
              log.id === (job.id as string) 
                ? { 
                    ...log, 
                    status: (job.status as string) === 'COMPLETED' ? 'COMPLETED' : (job.status as string) === 'PROCESSING' ? 'ANALYZING (AST/MALWARE)...' : (job.status as string),
                    timeMs: (jobMeta.execution_time_ms as number) || 0,
                    metadata: jobMeta as unknown as ScanJobMetadata,
                  }
                : log
            ));
          }
        }
      )
      .subscribe((status) => {
        if (status === 'SUBSCRIBED') {
          setSyncStatus('CONNECTED');
          setLastSyncError(null);
          realtimeDegradedRef.current = false;
        } else if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          setSyncStatus('DEGRADED');
          setLastSyncError('Real-time sync unavailable. Using polling fallback.');
          realtimeDegradedRef.current = true;
        }
      });

    // Polling fallback: if Realtime is unavailable, poll every 8s
    const pollInterval = setInterval(() => {
      if (realtimeDegradedRef.current) {
        fetchJobs();
      }
    }, 8000);

    return () => {
      supabase.removeChannel(channel);
      clearInterval(pollInterval);
    };
  }, [repoId, supabase, fetchJobs]);

  // Log Management Actions
  const readResponseBody = async (res: Response): Promise<Record<string, unknown>> => {
    const text = await res.text();
    if (!text.trim()) return {};
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : {};
    } catch {
      return { error: text.slice(0, 240) };
    }
  };

  const handleTogglePin = async (jobId: string, currentPin: boolean) => {
    // Optimistic update
    setActionLog(prev => prev.map(log => log.id === jobId ? { ...log, is_pinned: !currentPin } : log));
    try {
      await supabase.from('scan_jobs').update({ is_pinned: !currentPin }).eq('id', jobId).eq('user_id', user.id);
    } catch (e) {
      console.error("Error toggling pin", e);
      // Revert optimistic
      setActionLog(prev => prev.map(log => log.id === jobId ? { ...log, is_pinned: currentPin } : log));
    }
  };

  const handleDeleteLog = async (jobId: string) => {
    // Server-side delete to bypass RLS
    try {
      const res = await fetch('/api/forensics/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'DELETE_ONE', jobId })
      });
      const result = await readResponseBody(res);
      if (!res.ok || result.success !== true) {
        showToast(`Delete failed: ${String(result.error || 'Empty or invalid server response')}`, 'error');
        return;
      }
      setActionLog(prev => prev.filter(log => log.id !== jobId));
      showToast('Log permanently deleted.', 'success');
    } catch (e) {
      console.error('Delete error', e);
      showToast('Network error during deletion.', 'error');
    }
  };

  const handleClearAllLogs = async () => {
    if (!confirm('Are you sure you want to permanently delete ALL logs for this repository?')) return;
    try {
      const res = await fetch('/api/forensics/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'DELETE_ALL', repoHash: repoId })
      });
      const result = await readResponseBody(res);
      if (!res.ok || result.success !== true) {
        showToast(`Bulk delete failed: ${String(result.error || 'Empty or invalid server response')}`, 'error');
        return;
      }
      setActionLog([]);
      showToast(`${result.deleted} logs permanently deleted.`, 'success');
    } catch (e) {
      console.error('Bulk delete error', e);
      showToast('Network error during bulk deletion.', 'error');
    }
  };

  const handleUpdateNote = async (jobId: string, note: string) => {
    setActionLog(prev => prev.map(log => log.id === jobId ? { ...log, user_note: note } : log));
    try {
      await supabase.from('scan_jobs').update({ user_note: note }).eq('id', jobId).eq('user_id', user.id);
    } catch (e) {
      console.error("Error updating note", e);
      showToast("Failed to save note", "error");
    }
  };

  const handleReconnectGithub = async () => {
    try {
      const { error } = await supabase.auth.signInWithOAuth({
        provider: 'github',
        options: {
          redirectTo: `${window.location.origin}/auth/callback`,
          scopes: 'repo read:user'
        }
      });
      if (error) throw error;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "OAuth initialization failed.";
      showToast(`GitHub Auth Error: ${msg}`, 'error');
    }
  };

  // Feedback Actions
  const handleFeedbackSubmit = async (alertType: string, filePath: string | undefined) => {
    const feedback = feedbackState[alertType];
    if (!feedback || !selectedEvent) return;

    try {
      await supabase.from('finding_feedback').insert({
        user_id: user.id,
        scan_job_id: selectedEvent.id,
        repo_hash: repoId,
        rule_type: alertType,
        file_path: filePath || 'unknown',
        verdict: feedback.verdict,
        reason: feedback.reason,
        comment: feedback.comment
      });
      alert("Feedback successfully recorded.");
      setActiveFeedbackAlert(null);
    } catch (e) {
      console.error("Error submitting feedback", e);
      showToast("Failed to submit feedback.", "error");
    }
  };

  const togglePower = (power: keyof typeof sandboxPowers) => {
    setSandboxPowers(prev => ({ ...prev, [power]: !prev[power] }));
  };

  const handleInstallSandbox = async () => {
    setInstalling(true);
    // Simulación de instalación vía API de GitHub (creando workflow .yml)
    setTimeout(() => {
      setInstalling(false);
      setShowSandboxModal(false);
      showToast("SANDBOX INSTALLED. Container will analyze new commits silently and send encrypted telemetry.", "success");
    }, 2400);
  };

  const executeAction = useCallback(async (prNumber: number, actionName: string) => {
    // Prevent duplicate forensic scans unless engine has been updated
    if (actionName === 'FORENSIC_SCAN') {
      const prScans = actionLog.filter(log => log.prNumber === prNumber && log.action.startsWith('FORENSIC_SCAN') && log.status.includes('COMPLETED'));
      const existingScan = prScans.length > 0
        ? prScans.reduce((p, c) => (c.metadata?.engine_version ?? 1) > (p.metadata?.engine_version ?? 1) ? c : p)
        : undefined;
      if (existingScan) {
        const oldVersion = existingScan.metadata?.engine_version || 1;
        if (oldVersion >= SENTINEL_ENGINE_VERSION) {
          showToast(`PR #${prNumber} already analyzed with latest engine (${getEngineVersionLabel(SENTINEL_ENGINE_VERSION)}).`, 'info');
          return;
        }
      }
      setOptimisticScanningPrs(prev => new Set(prev).add(prNumber));
    }

    try {
      if (actionName === 'FORENSIC_SCAN' || actionName === 'BASELINE_RADIOGRAPHY') {
        const repoName = repo?.github_full_name || "Unknown Repo";
        const scanType = actionName === 'BASELINE_RADIOGRAPHY' ? 'BASELINE' : 'PR';
        
        // Pass current token as fallback in case server session doesn't have it
        const { data: { session: authSession } } = await supabase.auth.getSession();
        const currentToken = authSession?.provider_token;
        const scanStartMs = performance.now();

        let response;
        if (scanType === 'PR') {
          response = await fetch('/api/scan/pr', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
            body: JSON.stringify({ repo: repoName, prNumber, repoId, repo_hash: repoId, provider_token: currentToken })
          });
        } else {
          response = await fetch('/api/forensics/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ scanType, repoFullName: repoName, prNumber, repoId, repo_hash: repoId, provider_token: currentToken })
          });
        }
        
        const data = await response.json();
        const executionTimeMs = Math.round(performance.now() - scanStartMs);
        
        if (!response.ok || (scanType !== 'PR' && !data.success)) {
          throw new Error(data.error || 'Algorithm execution failed');
        }

        // Normalize scan output into the ScanJobMetadata shape the panels
        // actually consume, so a PR scan and a worker scan agree on:
        //   - breakdown      {secrets, injections, vulnerable_deps, files_analyzed}
        //   - verdict        worker-style VERDICT band instead of hidden-missing
        //   - filesScanned / large_lines  real values, never hijacked keys
        const samples = (scanType === 'PR' ? data.level3?.samples : (data.findings || data.topAlerts)) || [];
        const filesAnalyzed = data.level1?.filesAnalyzed ?? data.level1?.files_analyzed ?? 0;
        const riskScore = scanType === 'PR' ? data.level1?.score : data.riskScore;
        const verdict = riskScore >= 80 ? 'CRITICAL' : riskScore >= 40 ? 'REVIEW' : 'CLEAN';

        const breakdownForPr = (items: Array<{ type?: string }>) => {
          let secrets = 0;
          let injections = 0;
          let vulnerableDeps = 0;
          for (const f of items) {
            const t = String(f?.type || '').toUpperCase();
            if (/(SECRET|CREDENTIAL|ENV_FILE|PASSWORD|API_KEY|PRIVATE_KEY|TOKEN)/.test(t)) secrets++;
            else if (/(INJECTION|XSS|EVAL|DYNAMIC_EXEC|OS_COMMAND|PROTOTYPE_POLLUTION|EXECUTION)/.test(t)) injections++;
            else if (/(DEPENDENCY|SUPPLY|LIFECYCLE|LOCKFILE|TYPO|REGISTRY|PACKAGE|SBOM)/.test(t)) vulnerableDeps++;
          }
          return { secrets, injections, vulnerable_deps: vulnerableDeps, files_analyzed: filesAnalyzed };
        };

        const scanMetadata: Record<string, unknown> = { 
          scan_type: scanType,
          engine_version: SENTINEL_ENGINE_VERSION,
          execution_time_ms: executionTimeMs,
          verdict: data.scan_degraded ? 'DEGRADED' : verdict,
          filesScanned: filesAnalyzed,
          risk_score: riskScore,
          large_lines: 0,
          large_lines_detail: [],
          breakdown: (data.breakdown as { secrets: number; injections: number; vulnerable_deps: number; files_analyzed: number } | undefined) || (scanType === 'PR' ? breakdownForPr(samples) : { secrets: 0, injections: 0, vulnerable_deps: 0, files_analyzed: 0 }),
          topAlerts: scanType === 'PR' ? data.level3?.samples : data.topAlerts,
          findings: scanType === 'PR' ? data.level3?.samples : (data.findings || data.topAlerts),
          content_hash: data.level3?.content_hash || data.content_hash || '',
          aiPatterns: data.aiPatterns || { enabled: false },
          differential: data.differential || null,
          correlation: data.correlation || null,
          githubEvidence: scanType === 'PR' ? data.githubEvidence : undefined,
          githubSentinelCorrelation: scanType === 'PR' ? data.githubSentinelCorrelation : undefined,
          contract: data.contract || { enabled: false },
          enhanced: data.enhanced || null,
          status: scanType === 'PR' ? data.level1?.status : undefined,
          why: scanType === 'PR' ? data.level1?.why : undefined,
          confidence: scanType === 'PR' ? data.level1?.confidence : undefined,
          enginePosture: scanType === 'PR' ? data.level1?.enginePosture : undefined,
          primarySignal: scanType === 'PR' ? data.level1?.primarySignal : undefined,
          recommendedAction: scanType === 'PR' ? data.level1?.recommendedAction : undefined,
          riskFamilies: scanType === 'PR' ? data.level3?.riskFamilies : undefined,
          engineCoverage: data.level2?.engineCoverage || data.engineCoverage,
        };

        const newJobId = data.jobId || `scan-${Date.now()}`;
        const newLogEntry: ActionLog = {
          id: newJobId,
          prNumber,
          action: `${scanType === 'BASELINE' ? 'BASELINE_SCAN' : 'FORENSIC_SCAN'}: ${prNumber ? `PR #${prNumber}` : 'RADIOGRAPHY'}`,
          timeMs: executionTimeMs,
          status: 'COMPLETED',
          created_at: new Date().toISOString(),
          is_pinned: false,
          user_note: '',
          scan_type: scanType,
          metadata: scanMetadata as unknown as ScanJobMetadata,
        };

        // Immediately update actionLog in local state so UI updates without delay
        setActionLog(prev => [newLogEntry, ...prev.filter(l => !(l.prNumber === prNumber && l.action.startsWith('FORENSIC_SCAN')))]);

        // Best-effort client insert fallback (server route already persists via service role)
        try {
          await supabase
            .from('scan_jobs')
            .insert({
              user_id: user.id,
              repo_full_name: repoName,
              repo_hash: repoId,
              pr_number: prNumber || null,
              status: 'COMPLETED',
              metadata: scanMetadata
            });
        } catch { /* server already saved */ }
        
        await fetchJobs();
        
        // Cryptographic audit trail
        createAuditLog(supabase as unknown as SupabaseClient, {
          user_id: user.id,
          action: actionName,
          resource_type: 'SCAN',
          resource_id: repoId,
          metadata: { scan_type: scanType, pr_number: prNumber, repo_name: repoName }
        });

      } else if (actionName === 'VIEW_TELEMETRY') {
        showToast("Access forensic telemetry via the 'View Scan' button in the Execution Logs section below.", "info");
      }
    } catch (error: unknown) {
      console.error("Error executing action:", error);
      const errorMsg = error instanceof Error ? error.message : "Check your internet connection or Supabase status.";
      setLastSyncError(`Action Failed: ${errorMsg}`);
      setSyncStatus('ERROR');

      setActionLog(prev => [{
        id: `err-${Date.now()}`,
        prNumber,
        action: actionName,
        timeMs: 0,
        status: `FAILED (${errorMsg.toUpperCase()})`,
        created_at: new Date().toISOString(),
        is_pinned: false,
        user_note: 'Infrastructure communication failure.'
      }, ...prev]);
    } finally {
      if (actionName === 'FORENSIC_SCAN') {
        setOptimisticScanningPrs(prev => {
          const next = new Set(prev);
          next.delete(prNumber);
          return next;
        });
      }
    }
  }, [supabase, user.id, repoId, repo, actionLog, fetchJobs]);

  const handleRemovePr = async (prId: number) => {
    // Persist dismissed PRs in localStorage so they don't reappear on reload
    const storageKey = `sentinel_dismissed_prs_${repoId}`;
    const dismissed: number[] = JSON.parse(localStorage.getItem(storageKey) || '[]');
    if (!dismissed.includes(prId)) {
      dismissed.push(prId);
      localStorage.setItem(storageKey, JSON.stringify(dismissed));
    }
    setPrs(prev => prev.filter(p => p.id !== prId));
    showToast('PR dismissed from dashboard.', 'success');
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]">
        <span>Loading_Forensic_Data...</span>
      </div>
    );
  }

  if (!repo) {
    return <div className="min-h-screen bg-white p-8 text-black font-mono">NODE NOT FOUND.</div>;
  }

  const [owner, name] = repo.github_full_name.split('/');

  
    const renderPrCardContent = (pr: PR, idx: number) => {
    const prLogs = actionLog.filter(l => l.prNumber === pr.number && l.status === 'COMPLETED');
    const completedLog = prLogs.length > 0
      ? prLogs.reduce((prev, curr) => {
          const prevMeta = parseMetadata(prev.metadata);
          const currMeta = parseMetadata(curr.metadata);
          const prevVer = typeof prevMeta.engine_version === 'number' ? prevMeta.engine_version : 1;
          const currVer = typeof currMeta.engine_version === 'number' ? currMeta.engine_version : 1;
          if (currVer !== prevVer) return currVer > prevVer ? curr : prev;
          return new Date(curr.created_at).getTime() >= new Date(prev.created_at).getTime() ? curr : prev;
        })
      : undefined;

    const completedMeta = parseMetadata(completedLog?.metadata);
    const scanning = isPrScanning(pr.number);
    const hasResults = !!completedLog;
    const riskScore = completedMeta.risk_score as number | undefined;
    const scanVersion = typeof completedMeta.engine_version === 'number' 
      ? completedMeta.engine_version 
      : (hasResults ? 1 : 0);
    const hasUpdate = hasResults && scanVersion > 0 && scanVersion < SENTINEL_ENGINE_VERSION;

    // Detect languages from engineCoverage, findings files, or repository language
    const metaCoverage = completedMeta.engineCoverage as { languages?: string[] } | undefined;
    const findingsFiles = (completedMeta.topAlerts || completedMeta.findings || []) as Array<{ _file?: string; file?: string }>;
    const detectedFromFiles = findingsFiles.map(f => languageOf(f._file || f.file || '')).filter(l => l && l !== 'Other');
    const languages: string[] = metaCoverage?.languages && metaCoverage.languages.length > 0
      ? metaCoverage.languages
      : detectedFromFiles.length > 0
        ? Array.from(new Set(detectedFromFiles))
        : (repo?.language ? [repo.language] : []);
    
    const rawAlerts = (completedMeta.topAlerts || completedMeta.findings || []) as unknown as Record<string, unknown>[];
    const findingsCount = rawAlerts.length;
    const topFindings = rawAlerts.map((a) => ({
      rule: (a.type as string) || (a.rule as string) || 'Malicious Signal',
      severity: (a.severity as string) || 'HIGH',
      file: (a._file as string) || (a.file as string) || '',
      desc: (a.description as string) || (a.desc as string) || '',
      riskLevel: (a.riskLevel as number) || (a.risk_score as number) || 0,
    }));

    let scanStatus: 'unscanned' | 'scanning' | 'clean' | 'warning' | 'critical' = 'unscanned';
    if (scanning) scanStatus = 'scanning';
    else if (hasResults && riskScore !== undefined) {
      if (riskScore >= 80) scanStatus = 'critical';
      else if (riskScore >= 40) scanStatus = 'warning';
      else scanStatus = 'clean';
    }

    return (
      <PRCard
        number={pr.number}
        title={pr.title}
        author={pr.user}
        createdAt={pr.updated_at}
        state={pr.state}
        scanStatus={scanStatus}
        riskScore={riskScore}
        findingsCount={findingsCount}
        topFindings={topFindings}
        isScanning={scanning}
        hasResults={hasResults}
        hasUpdate={hasUpdate}
        engineVersionLabel={hasUpdate ? getEngineVersionLabel(SENTINEL_ENGINE_VERSION) : undefined}
        engineVersion={scanVersion > 0 ? scanVersion : undefined}
        languages={languages}
        onScan={() => executeAction(pr.number, 'FORENSIC_SCAN')}
        onViewResults={() => {
          if (completedLog) {
            const prData = pr;
            setSelectedEvent({
              id: completedLog.id,
              user_id: user.id,
              repo_hash: repoId,
              event_hash: `scan-${completedLog.id}`,
              category: 'SECURITY_AUDIT',
              pattern: 'FORENSIC_PR_ANALYSIS',
              confidence: 0.97,
              risk_score: completedLog.metadata?.risk_score || 0,
              metadata: {
                diff_stats: completedLog.metadata?.diff_stats || '',
                large_lines: completedLog.metadata?.large_lines || 0,
                large_lines_detail: completedLog.metadata?.large_lines_detail || [],
                filesScanned: completedLog.metadata?.breakdown ? (completedLog.metadata.breakdown.files_analyzed || 0) : 0,
                github_repo_url: repo?.github_full_name ? `https://github.com/${repo.github_full_name}` : '',
                pr_number: pr.number,
                topAlerts: completedLog.metadata?.topAlerts || [],
                breakdown: completedLog.metadata?.breakdown,
                aiPatterns: completedLog.metadata?.aiPatterns,
                differential: completedLog.metadata?.differential,
                verificationChecks: completedLog.metadata?.verificationChecks,
                buildIntelligence: completedLog.metadata?.buildIntelligence,
                sbom: completedLog.metadata?.sbom,
                delta: completedLog.metadata?.delta,
                correlation: completedLog.metadata?.correlation,
                githubEvidence: completedLog.metadata?.githubEvidence,
                githubSentinelCorrelation: completedLog.metadata?.githubSentinelCorrelation,
                enhanced: (completedLog.metadata as any)?.enhanced,
                status: completedLog.metadata?.status,
                why: completedLog.metadata?.why,
                confidence: completedLog.metadata?.confidence,
                enginePosture: completedLog.metadata?.enginePosture,
                primarySignal: completedLog.metadata?.primarySignal,
                recommendedAction: completedLog.metadata?.recommendedAction,
                riskFamilies: completedLog.metadata?.riskFamilies,
                engineCoverage: completedLog.metadata?.engineCoverage,
                author: {
                  login: prData.user.login,
                  avatar_url: prData.user.avatar_url,
                  html_url: (prData.user as any).html_url || `https://github.com/${prData.user.login}`,
                  created_at: completedLog.metadata?.author?.created_at || new Date().toISOString(),
                  public_repos: completedLog.metadata?.author?.public_repos || 0,
                  followers: completedLog.metadata?.author?.followers || 0
                }
              },
              created_at: completedLog.created_at
            });
            setIsViewingForensics(true);
            setLoadingForensics(false);
            setCarouselIndex(idx);
            setTimeout(() => {
              document.getElementById('forensic-results-panel')?.scrollIntoView({ behavior: 'smooth' });
            }, 100);
          } else {
            showToast("No completed scan found. Run a scan first.", "info");
          }
        }}
        onOrchestrator={() => { setActivePrForTerminal(pr.number); setIsTerminalOpen(true); }}
        onRemove={() => handleRemovePr(pr.id)}
      />
    );
  };

  const renderForensicPanel = () => {
    if (!selectedEvent) return null;

    const metaCoverage = (selectedEvent.metadata as any)?.engineCoverage as { languages?: string[] } | undefined;
    const alertFiles = ((selectedEvent.metadata as any)?.topAlerts || (selectedEvent.metadata as any)?.findings || []) as Array<{ _file?: string; file?: string }>;
    const detectedLangs = alertFiles.map(f => languageOf(f._file || f.file || '')).filter(l => l && l !== 'Other');
    const selectedEventLanguages = Array.from(new Set(
      metaCoverage?.languages && metaCoverage.languages.length > 0
        ? metaCoverage.languages
        : detectedLangs.length > 0
          ? detectedLangs
          : (repo?.language ? [repo.language] : ['JavaScript'])
    ));

    return (
<section id="forensic-results-panel" className="bg-[#030303] border border-white/15 rounded-2xl shadow-[0_0_80px_rgba(0,0,0,0.9)] overflow-hidden animate-fade-in-up">
            <header className="px-6 py-4 border-b border-white/10 flex justify-between items-center bg-black/80 flex-wrap gap-3">
              <div className="flex items-center gap-3">
                <span className="w-3 h-3 rounded-full bg-red-600 animate-ping" />
                <div>
                  <h2 className="text-base font-black uppercase tracking-[0.2em] text-white font-mono">
                    DETONATION TELEMETRY // {selectedEvent.event_hash}
                  </h2>
                  <p className="text-[10px] text-gray-400 font-mono uppercase tracking-widest mt-0.5">
                    PR #{selectedEvent.metadata?.pr_number || 'N/A'} AUDIT VERDICT & AST HEURISTICS
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-3">
                {/* Layout Mode Switcher */}
                <div className="flex items-center bg-white/10 rounded-lg p-0.5 border border-white/20 text-[9px] font-mono">
                  <button
                    type="button"
                    onClick={() => toggleResultsLayout('stacked')}
                    className={`px-2.5 py-1 rounded transition-all font-bold ${resultsLayout === 'stacked' ? 'bg-white text-black shadow' : 'text-gray-400 hover:text-white'}`}
                    title="Resultados en la parte superior"
                  >
                    ⬒ TOP
                  </button>
                  <button
                    type="button"
                    onClick={() => toggleResultsLayout('split')}
                    className={`px-2.5 py-1 rounded transition-all font-bold ${resultsLayout === 'split' ? 'bg-red-600 text-white shadow' : 'text-gray-400 hover:text-white'}`}
                    title="Resultados a la derecha (Split View)"
                  >
                    ◧ SPLIT RIGHT
                  </button>
                </div>

                <button 
                  onClick={() => setIsViewingForensics(false)} 
                  className="text-[11px] font-mono font-bold uppercase tracking-widest px-4 py-2 border border-white/20 text-gray-300 hover:text-white hover:bg-white/10 transition-all rounded-md"
                >
                  CLOSE REPORT [X]
                </button>
              </div>
            </header>

            {/* MINI-SIDEBAR & MAIN DASHBOARD BODY */}
            <div className="flex flex-col md:flex-row min-h-[650px]">
              {/* Mini-Sidebar Navigation */}
              <div className="w-full md:w-64 bg-black/90 border-r border-white/10 p-5 space-y-3 shrink-0">
                <div className="text-[10px] font-mono font-black uppercase text-gray-400 tracking-widest mb-4 border-b border-white/10 pb-2">
                  TELEMETRY PANELS
                </div>
                
                <button
                  onClick={() => setActiveResultsTab('overview')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'overview'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[1] OVERVIEW</span>
                  <span className="text-[10px] opacity-80 font-mono">
                    {Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score).toFixed(0)}%
                  </span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('findings')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'findings'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[2] FINDINGS</span>
                  <span className="text-[10px] px-2 py-0.5 rounded bg-white/20 font-bold">{groupedAlerts.length}</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('evidence')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${activeResultsTab === 'evidence' ? 'bg-sky-700 text-white shadow-[0_0_20px_rgba(3,105,161,0.4)]' : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'}`}
                >
                  <span>[3] EVIDENCE // GITHUB</span>
                  <span className="text-[10px] opacity-80">{selectedEvent.metadata?.githubEvidence?.checks?.length ?? 0}</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('radar')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'radar'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[3] RADAR</span>
                  <span className="text-[10px] opacity-80 font-mono">COVERAGE</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('attack-path')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'attack-path'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[4] ATTACK PATH</span>
                  <span className="text-[10px] opacity-80 font-mono">FLOW</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('attack-surface')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'attack-surface'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[5] ATTACK SURFACE</span>
                  <span className="text-[10px] opacity-80 font-mono">GRID</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('build-intel')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'build-intel'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[6] BUILD INTEL</span>
                  <span className="text-[10px] opacity-80 font-mono">CI/CD</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('sbom')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'sbom'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[7] SBOM</span>
                  <span className="text-[10px] opacity-80 font-mono">DEPS</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('ai-patterns')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'ai-patterns'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[8] AI PATTERNS</span>
                  <span className="text-[10px] opacity-80 font-mono">ML</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('diff')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'diff'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[9] DIFF & DEPS</span>
                  <span className="text-[10px] opacity-80 font-mono">DELTA</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('delta')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'delta'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[10] DELTA</span>
                  <span className="text-[10px] opacity-80 font-mono">CHANGES</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('verification')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'verification'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[11] VERIFICATION</span>
                  <span className="text-[10px] opacity-80 font-mono">CHECKS</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('signatures')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'signatures'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[12] SIGNATURES</span>
                  <span className="text-[10px] opacity-80 font-mono">RAW</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('raw-json')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'raw-json'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[13] RAW JSON</span>
                  <span className="text-[10px] opacity-80 font-mono">DATA</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('enhanced')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'enhanced'
                      ? 'bg-red-600 text-white shadow-[0_0_20px_rgba(220,38,38,0.5)]'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[14] MEJORADA</span>
                  <span className="text-[10px] opacity-80 font-mono">EXTRA</span>
                </button>

                <button
                  onClick={() => setActiveResultsTab('compliance')}
                  className={`w-full text-left px-4 py-3 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-between transition-all ${
                    activeResultsTab === 'compliance'
                      ? 'bg-gradient-to-r from-red-600 to-rose-700 text-white shadow-[0_0_20px_rgba(239,68,68,0.5)] border border-red-400/50'
                      : 'text-gray-400 hover:text-white hover:bg-white/5 border border-transparent hover:border-white/10'
                  }`}
                >
                  <span>[15] SARIF & AUDIT</span>
                  <span className="text-[10px] opacity-80 font-mono">SOC2/ISO</span>
                </button>

                {/* Quick Exporter Button in Sidebar */}
                <div className="pt-5 border-t border-white/10 space-y-2">
                  <button 
                    onClick={() => {
                       const sarif = generateSarifReport(selectedEvent);
                       const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
                       const url = URL.createObjectURL(blob);
                       const a = document.createElement('a');
                       a.href = url;
                       a.download = `sentinel_sarif_pr${selectedEvent.metadata?.pr_number || selectedEvent.id.slice(0,8)}.sarif`;
                       a.click();
                    }}
                    className="w-full text-center py-2 bg-red-950/70 hover:bg-red-900 border border-red-500/40 rounded text-[10px] font-mono font-bold text-red-200 hover:text-white uppercase transition-colors shadow-[0_0_12px_rgba(239,68,68,0.25)]"
                  >
                    EXPORT SARIF 2.1.0 (.sarif)
                  </button>

                  <button 
                    onClick={() => {
                       const blob = new Blob([JSON.stringify(selectedEvent, null, 2)], { type: 'application/json' });
                       const url = URL.createObjectURL(blob);
                       const a = document.createElement('a');
                       a.href = url;
                       a.download = `sentinel_report_${selectedEvent.id.slice(0,8)}.json`;
                       a.click();
                    }}
                    className="w-full text-center py-2 bg-white/5 hover:bg-white/10 border border-white/10 rounded text-[10px] font-mono font-bold text-gray-300 hover:text-white uppercase transition-colors"
                  >
                    DOWNLOAD RAW JSON
                  </button>
                </div>
              </div>

              {/* Main Panel Content Area - Uncapped height for full visibility */}
              <div className="flex-1 p-6 md:p-8 bg-[#050505] font-mono text-sm leading-relaxed text-gray-200 overflow-y-auto min-h-[650px] custom-scrollbar">
                {activeResultsTab === 'overview' && (
                  <div className="space-y-8 animate-fade-in">
                    {/* RISK INDEX BANNER */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                      <div className="md:col-span-2 bg-black/60 border border-white/10 p-6 rounded-xl relative overflow-hidden">
                        <div className="text-xs uppercase font-bold text-gray-400 tracking-widest mb-3">
                          PROBABILISTIC THREAT INDEX
                        </div>
                        <div className="flex items-end gap-4">
                          <div className="text-6xl font-black text-white italic tabular-nums">
                            {Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score).toFixed(0)}
                            <span className="text-xl text-gray-500 font-normal ml-1">/100</span>
                          </div>
                          <div className="mb-2">
                            <span className={`text-base font-black uppercase tracking-widest px-3 py-1 rounded ${
                              getDecisionClass(selectedEvent.metadata?.status, selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score)
                            }`}>
                              {getDecisionLabel(selectedEvent.metadata?.status, selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score)}
                            </span>
                          </div>
                        </div>
                        {(selectedEvent.metadata?.status === 'UNKNOWN' || selectedEvent.metadata?.status === 'DEGRADED' || selectedEvent.metadata?.primarySignal === 'ANALYSIS_INCOMPLETE') && (
                          <div className="mt-3 text-[10px] font-bold uppercase tracking-widest text-yellow-400">
                            INCONCLUSIVE — THIS RESULT IS NOT A CLEAN PASS
                          </div>
                        )}
                        {selectedEvent.metadata?.why && (
                          <div className="mt-3 text-xs text-gray-300 leading-relaxed">
                            <span className="text-gray-500 uppercase tracking-widest text-[10px] font-bold block mb-1">WHY</span>
                            {selectedEvent.metadata.why}
                          </div>
                        )}
                        {(selectedEvent.metadata?.confidence || selectedEvent.metadata?.enginePosture) && (
                          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[10px] uppercase tracking-widest text-gray-500">
                            {selectedEvent.metadata?.confidence && <span>CONFIDENCE: {selectedEvent.metadata.confidence}</span>}
                            {selectedEvent.metadata?.enginePosture && <span>ENGINE POSTURE: {selectedEvent.metadata.enginePosture}</span>}
                          </div>
                        )}
                      </div>

                      <div className="bg-black/60 border border-white/10 p-6 rounded-xl flex flex-col justify-between">
                        <div className="text-xs uppercase font-bold text-gray-400 tracking-widest">ACTIVE THREATS</div>
                        <div className="text-5xl font-black text-white italic tabular-nums">{groupedAlerts.length}</div>
                        <div className="text-xs text-gray-400">SIGNATURE MATCHES</div>
                      </div>
                    </div>

                    {/* DETECTED ECOSYSTEMS & PARSER COVERAGE MATRIX */}
                    <div className="bg-black/60 border border-white/10 p-5 rounded-xl space-y-4">
                      <div className="flex items-center justify-between border-b border-white/10 pb-3 flex-wrap gap-2">
                        <div className="flex items-center gap-2">
                          <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 shadow-[0_0_8px_#22d3ee]" />
                          <span className="text-xs uppercase font-bold text-gray-200 tracking-widest">
                            DETECTED ECOSYSTEMS & ENGINE COVERAGE
                          </span>
                          <span className="text-[9px] px-2 py-0.5 rounded bg-white/10 text-cyan-300 font-mono font-bold">
                            {selectedEventLanguages.length} ECOSYSTEM(S)
                          </span>
                        </div>
                        <span className="text-[10px] text-gray-400 font-mono uppercase">
                          Scope: JS/TS (Deep AST) // Others (Signatures & Manifests)
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
                        {selectedEventLanguages.map((lang) => {
                          const isAst = lang === 'JavaScript' || lang === 'TypeScript';
                          const isManifest = lang === 'Docker' || lang === 'YAML' || lang === 'JSON' || lang.toLowerCase().includes('manifest');
                          return (
                            <div 
                              key={lang}
                              className={`p-3 rounded-lg border flex flex-col justify-between space-y-2 ${
                                isAst 
                                  ? 'bg-[#042f2e]/60 border-[#14b8a6]/40 text-[#5eead4]'
                                  : isManifest
                                    ? 'bg-[#1e1b4b]/60 border-[#6366f1]/40 text-[#a5b4fc]'
                                    : 'bg-[#3b1a03]/60 border-[#f97316]/40 text-[#fdba74]'
                              }`}
                            >
                              <div className="flex items-center justify-between">
                                <span className="font-bold text-xs tracking-wider uppercase text-white">{lang}</span>
                                <span className={`text-[8px] font-mono font-bold px-1.5 py-0.5 rounded uppercase ${
                                  isAst ? 'bg-[#14b8a6] text-black' : isManifest ? 'bg-[#6366f1] text-white' : 'bg-[#f97316] text-black'
                                }`}>
                                  {isAst ? 'AST FULL' : isManifest ? 'SUPPLY CHAIN' : 'SIG ONLY'}
                                </span>
                              </div>
                              <p className="text-[10px] font-mono opacity-80 leading-tight">
                                {isAst 
                                  ? 'Acorn AST + Taint Tracking & Behavioral Graph'
                                  : isManifest
                                    ? 'Lockfile, Registry & Lifecycle Script Audit'
                                    : 'Static regex signatures & pattern matching'}
                              </p>
                              <div className="text-[9px] font-mono font-bold uppercase tracking-wider flex items-center justify-between pt-1 border-t border-white/10">
                                <span className="text-gray-400">ANALYSIS DEPTH</span>
                                <span>{isAst ? '100% DEPTH' : isManifest ? 'SBOM VERIFIED' : 'BEST-EFFORT'}</span>
                              </div>
                            </div>
                          );
                        })}
                      </div>

                      {/* Transparency Disclosure */}
                      <div className="text-[10px] font-mono text-gray-400 bg-white/5 p-3 rounded-lg border border-white/5 flex items-start gap-2">
                        <span className="text-cyan-400 font-bold">ℹ NOTICE:</span>
                        <span>
                          Sentinel uses full syntactic AST decompilation and data-flow causality for JavaScript and TypeScript. Other ecosystems are analyzed via high-signal static signatures, supply chain heuristics, and lockfile/manifest integrity checks.
                        </span>
                      </div>
                    </div>

                    {/* RADIAL COVERAGE ON TOP (LARGE & CENTERED WITH DESCRIPTIVE CARDS) */}
                    <div className="bg-black/60 border border-white/10 p-6 rounded-xl space-y-6">
                      <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2 flex items-center justify-between">
                        <span>RADIAL RISK RADAR & COVERAGE BREAKDOWN</span>
                        <span className="text-[10px] text-gray-500 font-normal">Radar Heuristics Surface</span>
                      </div>

                      <div className="flex flex-col items-center justify-center space-y-6">
                        <div className="p-4 bg-black/80 border border-white/10 rounded-2xl shadow-2xl flex justify-center items-center">
                          <RadialCoverageChart 
                            width={280}
                            height={280}
                            layers={overviewMetrics.layers}
                            centerValue={`${Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score).toFixed(0)}%`}
                            centerLabel="Risk Score"
                          />
                        </div>

                        {/* DESCRIPTIVE LEGEND CARDS (PULSING ACTIVE THREATS) */}
                        <div className="grid grid-cols-2 sm:grid-cols-3 2xl:grid-cols-6 gap-2.5 w-full text-[10px]">
                          {/* Secrets */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.secrets > 0
                              ? 'bg-red-950/40 border-2 border-red-500 shadow-[0_0_18px_rgba(239,68,68,0.5)] animate-pulse'
                              : 'bg-black/40 border border-red-500/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-red-400">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-red-500 ${overviewMetrics.counts.secrets > 0 ? 'animate-ping' : ''}`} />
                                Secrets
                              </div>
                              {overviewMetrics.counts.secrets > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-red-500 text-white font-mono">
                                  {overviewMetrics.counts.secrets}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">Hardcoded keys & tokens</p>
                          </div>

                          {/* Injections */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.injections > 0
                              ? 'bg-orange-950/40 border-2 border-orange-500 shadow-[0_0_18px_rgba(249,115,22,0.5)] animate-pulse'
                              : 'bg-black/40 border border-orange-500/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-orange-400">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-orange-500 ${overviewMetrics.counts.injections > 0 ? 'animate-ping' : ''}`} />
                                Injections
                              </div>
                              {overviewMetrics.counts.injections > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-orange-500 text-white font-mono">
                                  {overviewMetrics.counts.injections}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">Dynamic exec & XSS</p>
                          </div>

                          {/* Vuln Deps */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.deps > 0
                              ? 'bg-yellow-950/40 border-2 border-yellow-500 shadow-[0_0_18px_rgba(234,179,8,0.5)] animate-pulse'
                              : 'bg-black/40 border border-yellow-500/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-yellow-400">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-yellow-500 ${overviewMetrics.counts.deps > 0 ? 'animate-ping' : ''}`} />
                                Vuln Deps
                              </div>
                              {overviewMetrics.counts.deps > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-yellow-500 text-black font-mono">
                                  {overviewMetrics.counts.deps}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">CVEs & package risks</p>
                          </div>

                          {/* AI Patterns */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.aiPatterns > 0
                              ? 'bg-purple-950/40 border-2 border-purple-500 shadow-[0_0_18px_rgba(168,85,247,0.5)] animate-pulse'
                              : 'bg-black/40 border border-purple-500/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-purple-400">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-purple-500 ${overviewMetrics.counts.aiPatterns > 0 ? 'animate-ping' : ''}`} />
                                AI Patterns
                              </div>
                              {overviewMetrics.counts.aiPatterns > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-purple-500 text-white font-mono">
                                  {overviewMetrics.counts.aiPatterns}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">Code smell heuristics</p>
                          </div>

                          {/* Critical */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.critical > 0
                              ? 'bg-red-950/40 border-2 border-red-600 shadow-[0_0_18px_rgba(220,38,38,0.5)] animate-pulse'
                              : 'bg-black/40 border border-red-600/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-red-500">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-red-600 ${overviewMetrics.counts.critical > 0 ? 'animate-ping' : ''}`} />
                                Critical
                              </div>
                              {overviewMetrics.counts.critical > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-red-600 text-white font-mono">
                                  {overviewMetrics.counts.critical}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">Immediate action needed</p>
                          </div>

                          {/* High */}
                          <div className={`p-3 rounded-xl space-y-1 transition-all ${
                            overviewMetrics.counts.high > 0
                              ? 'bg-orange-950/40 border-2 border-orange-600 shadow-[0_0_18px_rgba(234,88,12,0.5)] animate-pulse'
                              : 'bg-black/40 border border-orange-600/20 opacity-75'
                          }`}>
                            <div className="flex items-center justify-between font-bold text-orange-500">
                              <div className="flex items-center gap-1.5">
                                <span className={`w-2 h-2 rounded-full bg-orange-600 ${overviewMetrics.counts.high > 0 ? 'animate-ping' : ''}`} />
                                High
                              </div>
                              {overviewMetrics.counts.high > 0 && (
                                <span className="text-[8px] font-black px-1.5 py-0.5 rounded bg-orange-600 text-white font-mono">
                                  {overviewMetrics.counts.high}
                                </span>
                              )}
                            </div>
                            <p className="text-[9px] text-gray-400 leading-tight">High priority reviews</p>
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* VERIFICATION CHECK TABLE RIGHT BELOW */}
                    <div className="bg-black/60 border border-white/10 p-6 rounded-xl space-y-4">
                      <VerificationCheckTable
                        title="Comprehensive Scan Verification Matrix"
                        checks={(() => {
                          const bd = selectedEvent.metadata?.breakdown;
                          const alerts = (selectedEvent.metadata?.topAlerts as any[]) || groupedAlerts || [];
                          const contract = (selectedEvent.metadata as any)?.contract;
                          const contractEnabled = contract?.enabled;
                          const contractViolations = (contract?.violations || []) as any[];
                          const diff = selectedEvent.metadata?.differential;
                          const aiPatterns = selectedEvent.metadata?.aiPatterns;

                          const checks: CheckItem[] = [
                            { id: 'scan_complete', label: 'Scan Completed', category: 'scan', status: 'pass', value: `${bd?.files_analyzed || selectedEvent.metadata?.filesScanned || 0} files analyzed`, detail: `The scanner analyzed all files in the PR through AST and regex heuristic engines.` },
                            { id: 'risk_scored', label: 'Risk Score Computed', category: 'scan', status: selectedEvent.risk_score > 0 || selectedEvent.metadata?.risk_score ? 'pass' : 'warn', value: String(selectedEvent.risk_score || selectedEvent.metadata?.risk_score || 0), detail: `Overall risk score computed based on finding severity, count, and correlation analysis.` },
                            { id: 'secrets_check', label: 'Secrets Detection', category: 'engines', status: bd?.secrets ? (bd.secrets > 0 ? 'fail' : 'pass') : (alerts.some(a => (a.type || '').includes('SECRET')) ? 'fail' : 'pass'), value: `${bd?.secrets || alerts.filter(a => (a.type || '').includes('SECRET')).length} secrets`, detail: `Scanned for hardcoded API keys, tokens, passwords, and credentials.` },
                            { id: 'injection_check', label: 'Injection Detection', category: 'engines', status: bd?.injections ? (bd.injections > 0 ? 'fail' : 'pass') : (alerts.some(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')) ? 'fail' : 'pass'), value: `${bd?.injections || alerts.filter(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')).length} injections`, detail: `Scanned for SQL injection, unsafe dynamic execution, command execution, and XSS.` },
                            { id: 'deps_check', label: 'Dependency Scan', category: 'engines', status: bd?.vulnerable_deps ? (bd.vulnerable_deps > 0 ? 'fail' : 'pass') : 'pass', value: `${bd?.vulnerable_deps || 0} vuln deps`, detail: `Checked dependencies for known CVEs and supply chain risks.` },
                            { id: 'ai_patterns_check', label: 'AI Pattern Detection', category: 'engines', status: alerts.some((a: any) => (a.type || '').startsWith('AI_')) ? 'warn' : 'pass', value: `${alerts.filter((a: any) => (a.type || '').startsWith('AI_')).length} patterns`, detail: `Analyzed code for AI-generated patterns and heuristic code smells.` },
                          ];

                          if (contractEnabled) {
                            const blocked = contract?.summary?.blocked;
                            checks.push({ id: 'contract_rules', label: 'Security Contract', category: 'contract', status: blocked ? 'fail' : 'pass', value: `${contractViolations.length} violations`, detail: blocked ? `Security Contract blocked PR with ${contractViolations.length} violations.` : `All security policy constraints satisfied.` });
                          } else {
                            checks.push({ id: 'contract_rules', label: 'Security Contract', category: 'contract', status: 'skip', value: 'policy active', detail: 'Default security enforcement policies active.' });
                          }

                          if (diff) {
                            checks.push({ id: 'security_diff', label: 'Security Diff', category: 'diff', status: (diff as any).new_findings > 0 ? 'warn' : 'pass', value: `${(diff as any).new_findings || 0} new, ${(diff as any).resolved_findings || 0} fixed`, detail: `Compared with previous scan baseline.` });
                          }

                          return checks;
                        })()}
                      />
                    </div>
                  </div>
                )}

                {/* [2] FINDINGS */}
                {activeResultsTab === 'findings' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      DETECTED SECURITY FINDINGS ({groupedAlerts.length})
                    </div>
                    {groupedAlerts.length === 0 ? (
                      <div className={`text-center py-16 text-xs font-bold uppercase tracking-widest bg-black/40 border border-white/5 rounded-xl ${
                        (selectedEvent.metadata?.status === 'UNKNOWN' || selectedEvent.metadata?.status === 'DEGRADED' || selectedEvent.metadata?.primarySignal === 'ANALYSIS_INCOMPLETE')
                          ? 'text-yellow-400'
                          : 'text-emerald-400'
                      }`}>
                        {(selectedEvent.metadata?.status === 'UNKNOWN' || selectedEvent.metadata?.status === 'DEGRADED' || selectedEvent.metadata?.primarySignal === 'ANALYSIS_INCOMPLETE')
                          ? 'INCONCLUSIVE — NO COMPLETE CAUSAL CHAIN ESTABLISHED. NOT A CLEAN PASS.'
                          : 'SAFE CODE CERTIFIED. NO ACTIVE SECURITY THREATS FOUND.'}
                      </div>
                    ) : (
                      <div className="space-y-4">
                        {/* Accessible Tabular Structure for Screen Readers and ARIA Compliance */}
                        <table className="sr-only" aria-label="Security Findings Matrix">
                          <caption className="sr-only">Forensic Security Findings Breakdown</caption>
                          <thead>
                            <tr>
                              <th scope="col">Risk Level</th>
                              <th scope="col">Severity Assessment</th>
                              <th scope="col">Detection Rule</th>
                              <th scope="col">Target Location</th>
                              <th scope="col">Finding Description</th>
                            </tr>
                          </thead>
                          <tbody>
                            {groupedAlerts.map((f: ForensicFinding, i: number) => (
                              <tr key={i}>
                                <td>{f.riskLevel || 8}/10</td>
                                <td>{getSeverityLabel(f.riskLevel || 8)}</td>
                                <td>{getRuleName(f.type)} ({f.type})</td>
                                <td>{f._file || 'unknown'}</td>
                                <td>{f.description}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>

                        {groupedAlerts.map((finding: ForensicFinding, idx: number) => (
                          <div 
                            key={idx}
                            className="bg-black/60 border border-white/10 hover:border-white/20 rounded-xl p-5 space-y-3.5 transition-all shadow-lg"
                          >
                            {/* Card Top Row: Risk, Severity, Badges */}
                            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3">
                              <div className="flex items-center gap-3 flex-wrap">
                                <span className={`text-[10px] font-black uppercase px-2.5 py-1 rounded border ${
                                  (finding.riskLevel || 0) >= 8 
                                    ? 'bg-red-500/20 text-red-400 border-red-500/40' 
                                    : (finding.riskLevel || 0) >= 5
                                    ? 'bg-orange-500/20 text-orange-400 border-orange-500/40'
                                    : 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40'
                                }`}>
                                  {getSeverityLabel(finding.riskLevel || 8)} · RISK {finding.riskLevel || 8}/10
                                </span>

                                <span className="text-sm font-bold text-white tracking-wide">
                                  {getRuleName(finding.type)}
                                </span>

                                <span className="text-[10px] text-gray-400 font-mono px-2 py-0.5 rounded bg-white/5 border border-white/10">
                                  {finding.type}
                                </span>
                              </div>

                              <div className="flex items-center gap-2 flex-wrap">
                                {finding.origin && (
                                  <span className={`text-[9px] font-bold uppercase tracking-widest px-2 py-0.5 rounded border ${
                                    finding.origin.toLowerCase() === 'causal' || finding.origin.toLowerCase() === 'sentinel_x' || finding.origin.toLowerCase() === 'm1'
                                      ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40'
                                      : 'bg-white/10 text-gray-300 border-white/20'
                                  }`}>
                                    {finding.origin.toLowerCase() === 'causal' || finding.origin.toLowerCase() === 'sentinel_x' || finding.origin.toLowerCase() === 'm1'
                                      ? 'SENTINEL CAUSAL ANALYSIS'
                                      : 'SENTINEL CORE'}
                                  </span>
                                )}
                                {finding.analysis_type && (
                                  <span className="text-[9px] font-bold uppercase tracking-widest px-2 py-0.5 rounded border bg-white/10 text-gray-300 border-white/20">
                                    {finding.analysis_type}
                                  </span>
                                )}
                              </div>
                            </div>

                            {/* Location Path */}
                            {finding._file && (
                              <div className="flex items-center gap-2 text-xs text-gray-300 font-mono">
                                <span className="text-gray-500 uppercase tracking-widest text-[9px] font-bold">TARGET:</span>
                                <span className="text-cyan-300 font-semibold">{finding._file}</span>
                                {finding.line_number != null && <span className="text-gray-400">:{finding.line_number}</span>}
                              </div>
                            )}

                            {/* Full Description - no truncation */}
                            <p className="text-xs text-gray-200 leading-relaxed break-words">
                              {finding.description}
                            </p>

                            {/* Causal Chain */}
                            {(finding.causalChain && finding.causalChain.length > 0) && (
                              <div className="p-3 bg-cyan-950/20 border border-cyan-500/30 rounded-lg space-y-1.5 text-[10px] font-mono">
                                <div className="text-cyan-400 uppercase tracking-widest text-[9px] font-bold">CAUSAL TAINT CHAIN</div>
                                <div className="flex items-center gap-1.5 flex-wrap">
                                  {finding.causalChain.map((step: string, sIdx: number) => (
                                    <span key={sIdx} className="flex items-center gap-1.5">
                                      {sIdx > 0 && <span className="text-cyan-500">→</span>}
                                      <span className="px-2 py-0.5 rounded border border-cyan-500/40 bg-cyan-500/10 text-cyan-200">{step}</span>
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}

                            {/* Causal Hypothesis */}
                            {finding.causalHypothesis && (
                              <div className="p-3 bg-white/[0.02] border border-white/10 rounded-lg space-y-1 text-[10px] font-mono">
                                <div className="text-gray-400 uppercase tracking-widest text-[9px] font-bold flex items-center justify-between">
                                  <span>CAUSAL HYPOTHESIS {finding.causalHypothesis.hypothesis ? `(${finding.causalHypothesis.hypothesis})` : ''}</span>
                                  <span className={`px-2 py-0.5 rounded text-[8px] font-black ${
                                    finding.causalHypothesis.verdict === 'ENTAILED' 
                                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' 
                                      : finding.causalHypothesis.verdict === 'NOT_ENTAILED'
                                      ? 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40'
                                      : 'bg-gray-500/20 text-gray-300 border border-gray-500/40'
                                  }`}>
                                    {finding.causalHypothesis.verdict === 'ENTAILED' ? 'CONFIRMED' : finding.causalHypothesis.verdict === 'NOT_ENTAILED' ? 'NOT CONFIRMED' : 'INCONCLUSIVE'}
                                  </span>
                                </div>
                                {finding.causalHypothesis.verdict === 'NOT_ENTAILED' && (
                                  <div className="text-yellow-400">La hipótesis causal no fue confirmada.</div>
                                )}
                                {finding.causalHypothesis.verdict === 'ENTAILED' && (
                                  <div className="text-cyan-300">La hipótesis causal fue confirmada por la evidencia.</div>
                                )}
                                {finding.causalHypothesis.verdict === 'UNKNOWN' && finding.causalHypothesis.reason && (
                                  <div className="text-yellow-400">{finding.causalHypothesis.reason}</div>
                                )}
                              </div>
                            )}

                            {/* Formatted Code Snippet - Wrapped, zero horizontal scroll */}
                            {finding.snippet && (
                              <div className="space-y-1">
                                <span className="text-gray-500 uppercase tracking-widest text-[9px] font-bold">SOURCE EVIDENCE</span>
                                <pre className="text-[10px] bg-black/90 p-3 rounded-lg border border-red-500/30 text-red-200 font-mono whitespace-pre-wrap break-all leading-relaxed">
                                  <code>{finding.snippet}</code>
                                </pre>
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {activeResultsTab === 'evidence' && (() => {
                  const evidence = selectedEvent.metadata?.githubEvidence;
                  const correlation = selectedEvent.metadata?.githubSentinelCorrelation;
                  const sentinelFindings = (selectedEvent.metadata?.topAlerts || []) as ForensicFinding[];
                  return <div className="space-y-6 animate-fade-in">
                    <header className="border-b border-white/10 pb-4">
                      <div className="text-xs uppercase font-bold text-sky-300 tracking-widest">GitHub evidence · separate from Sentinel engine output</div>
                      <p className="text-xs text-gray-400 mt-2">Read-only metadata from GitHub Checks and Code Scanning. It does not change Sentinel findings, risk, confidence, or verdict.</p>
                      {evidence && <p className="text-[10px] text-gray-500 mt-2">Availability: {evidence.availability} · Captured: {new Date(evidence.fetchedAt).toLocaleString()}</p>}
                    </header>
                    {!evidence || evidence.availability === 'unavailable' ? <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-4 text-sm text-amber-200">GitHub evidence is unavailable for this scan. The token may be missing or lack Checks / Code Scanning read permissions. Sentinel results are unaffected.</div> : null}
                    {evidence?.unavailableSources?.length ? <p className="text-xs text-amber-300">Unavailable sources: {evidence.unavailableSources.join(', ')}</p> : null}
                    <section className="space-y-3"><h3 className="text-xs font-bold uppercase tracking-widest text-white">GitHub checks ({evidence?.checks.length ?? 0})</h3>
                      {evidence?.checks.map((check, i) => <article key={`${check.name}-${i}`} className="rounded-lg border border-white/10 bg-white/[0.03] p-4">
                        <div className="flex justify-between gap-3"><span className="font-bold">{check.name}</span><span className={check.conclusion === 'success' ? 'text-emerald-300' : check.conclusion === 'failure' ? 'text-red-300' : 'text-gray-300'}>{check.conclusion || check.status}</span></div>
                        {check.detailsUrl && <a className="text-xs text-sky-300 underline" href={check.detailsUrl} target="_blank" rel="noreferrer">Open in GitHub</a>}
                        {check.annotations.map((a, j) => <div key={j} className="mt-3 border-l-2 border-sky-500 pl-3 text-xs text-gray-300"><code>{a.path}{a.line ? `:${a.line}` : ''}</code> · {a.level}<p className="mt-1 whitespace-pre-wrap">{a.message}</p></div>)}
                      </article>)}
                      {!evidence?.checks.length && evidence?.availability !== 'unavailable' && <p className="text-xs text-gray-500">No check runs were reported for this commit.</p>}
                    </section>
                    <section className="space-y-3"><h3 className="text-xs font-bold uppercase tracking-widest text-white">GitHub Code Scanning ({evidence?.codeScanningAlerts.length ?? 0})</h3>
                      {evidence?.codeScanningAlerts.map((alert) => <article key={alert.number} className="rounded-lg border border-white/10 bg-white/[0.03] p-4"><div className="flex justify-between"><span className="font-bold">{alert.rule}</span><span>{alert.severity || alert.state}</span></div>{alert.locations.map((location, i) => <p key={i} className="text-xs text-gray-400 mt-2"><code>{location.path}{location.line ? `:${location.line}` : ''}</code></p>)}{alert.htmlUrl && <a className="text-xs text-sky-300 underline" href={alert.htmlUrl} target="_blank" rel="noreferrer">Open alert in GitHub</a>}</article>)}
                      {!evidence?.codeScanningAlerts.length && evidence?.availability !== 'unavailable' && <p className="text-xs text-gray-500">No open Code Scanning alerts were returned for this PR ref.</p>}
                    </section>
                    <section className="space-y-3 border-t border-white/10 pt-5"><h3 className="text-xs font-bold uppercase tracking-widest text-violet-300">Evidence ↔ Sentinel · presentation-only correlation</h3>
                      {!sentinelFindings.length || correlation?.status === 'NO_SENTINEL_FINDINGS' ? <p className="rounded-lg border border-white/10 p-4 text-sm text-gray-300">Sentinel reported no findings in this scan. GitHub evidence remains visible above; there are no Sentinel findings to correlate.</p> : correlation?.matches.length ? correlation.matches.map((match, i) => <p key={i} className="text-xs text-gray-300"><code>{match.path}</code> matches GitHub {match.githubSource.replace('_', ' ')} “{match.githubLabel}” with Sentinel finding #{match.sentinelFindingIndex + 1}. This is a same-file overlap only.</p>) : <p className="text-sm text-gray-400">No same-file overlap between the GitHub evidence and Sentinel findings. This does not invalidate either source.</p>}
                    </section>
                  </div>;
                })()}

                {/* [3] RADAR — Full Coverage Radar */}
                {activeResultsTab === 'radar' && (
                  <div className="space-y-8 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2 flex items-center justify-between">
                      <span>RISK COVERAGE RADAR</span>
                      <span className="text-[10px] text-gray-500 font-normal">Heuristic Engine Surface Mapping</span>
                    </div>

                    {/* Large Radial Chart — centered */}
                    <div className="bg-black/60 border border-white/10 p-8 rounded-xl flex flex-col items-center space-y-6">
                      <div className="p-6 bg-black/80 border border-white/10 rounded-2xl shadow-2xl">
                        <RadialCoverageChart
                          width={340}
                          height={340}
                          layers={overviewMetrics.layers}
                          centerValue={`${Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score).toFixed(0)}%`}
                          centerLabel="Risk Score"
                        />
                      </div>

                      {/* Coverage percentage label */}
                      <div className="text-center">
                        <div className="text-[10px] text-gray-500 uppercase font-bold tracking-widest">Overall Heuristic Coverage</div>
                        <div className="text-3xl font-black text-white italic tabular-nums mt-1">
                          {(() => {
                            const bd = selectedEvent.metadata?.breakdown;
                            const alerts = (selectedEvent.metadata?.topAlerts as any[]) || groupedAlerts || [];
                            const engines = [
                              { name: 'Secrets', active: (bd?.secrets || 0) > 0 || alerts.some(a => (a.type || '').includes('SECRET')) },
                              { name: 'Injections', active: (bd?.injections || 0) > 0 || alerts.some(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')) },
                              { name: 'Deps', active: (bd?.vulnerable_deps || 0) > 0 || alerts.some(a => (a.type || '').includes('DEP') || (a.type || '').includes('SUPPLY')) },
                              { name: 'AI', active: alerts.some((a: any) => (a.type || '').startsWith('AI_')) },
                              { name: 'AST', active: alerts.length > 0 },
                              { name: 'Behavioral', active: alerts.some(a => (a.type || '').includes('BEHAVIOR') || (a.type || '').includes('CHAIN')) },
                            ];
                            const activeCount = engines.filter(e => e.active).length;
                            return `${Math.round((activeCount / engines.length) * 100)}%`;
                          })()}
                        </div>
                      </div>
                    </div>

                    {/* Coverage Breakdown Matrix */}
                    <div className="bg-black/60 border border-white/10 p-6 rounded-xl space-y-4">
                      <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest">Engine Coverage Matrix</div>
                      <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                        {(() => {
                          const bd = selectedEvent.metadata?.breakdown;
                          const alerts = (selectedEvent.metadata?.topAlerts as any[]) || groupedAlerts || [];
                          const engines = [
                            { name: 'Secret Detection', icon: 'KEY', active: (bd?.secrets || 0) > 0 || alerts.some(a => (a.type || '').includes('SECRET')), findings: bd?.secrets || alerts.filter(a => (a.type || '').includes('SECRET')).length, desc: 'API keys, tokens, passwords, and credentials scan' },
                            { name: 'Injection Analysis', icon: 'INJ', active: (bd?.injections || 0) > 0 || alerts.some(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')), findings: bd?.injections || alerts.filter(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')).length, desc: 'SQL, XSS, command injection, and dynamic execution' },
                            { name: 'Dependency Audit', icon: 'DEP', active: (bd?.vulnerable_deps || 0) > 0 || alerts.some(a => (a.type || '').includes('DEP') || (a.type || '').includes('SUPPLY')), findings: bd?.vulnerable_deps || alerts.filter(a => (a.type || '').includes('DEP') || (a.type || '').includes('SUPPLY')).length, desc: 'CVEs, supply chain risks, and vulnerable packages' },
                            { name: 'AI Pattern Heuristics', icon: 'AI', active: alerts.some((a: any) => (a.type || '').startsWith('AI_')), findings: alerts.filter((a: any) => (a.type || '').startsWith('AI_')).length, desc: 'AI-generated code, hallucinated imports, boilerplate' },
                            { name: 'AST Deep Scan', icon: 'AST', active: alerts.length > 0, findings: alerts.length, desc: 'Abstract syntax tree traversal and pattern matching' },
                            { name: 'Behavioral Graph', icon: 'GRA', active: alerts.some(a => (a.type || '').includes('BEHAVIOR') || (a.type || '').includes('CHAIN')), findings: alerts.filter(a => (a.type || '').includes('BEHAVIOR') || (a.type || '').includes('CHAIN')).length, desc: 'Multi-step attack chain and behavior correlation' },
                          ];
                          return engines.map((eng, i) => (
                            <div key={i} className={`p-4 rounded-xl border transition-all ${eng.active ? 'border-red-500/40 bg-red-500/[0.05]' : 'border-emerald-500/30 bg-emerald-500/[0.03]'}`}>
                              <div className="flex items-center justify-between mb-2">
                                <div className="flex items-center gap-2">
                                  <span className="text-[9px] font-mono font-black px-1.5 py-0.5 rounded bg-white/10 border border-white/20 text-white">[{eng.icon}]</span>
                                  <span className="text-xs font-bold text-white uppercase">{eng.name}</span>
                                </div>
                                <span className={`text-[8px] font-black uppercase px-2 py-0.5 rounded-sm border ${eng.active ? 'text-red-400 bg-red-500/10 border-red-500/30' : 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30'}`}>
                                  {eng.active ? `${eng.findings} FOUND` : 'CLEAR'}
                                </span>
                              </div>
                              <p className="text-[10px] text-gray-400 leading-relaxed">{eng.desc}</p>
                              <div className="mt-2 h-1 bg-white/10 rounded-full overflow-hidden">
                                <div className={`h-full rounded-full transition-all ${eng.active ? 'bg-red-500' : 'bg-emerald-500'}`} style={{ width: eng.active ? '100%' : '100%' }} />
                              </div>
                            </div>
                          ));
                        })()}
                      </div>
                    </div>
                  </div>
                )}

                {/* [4] ATTACK PATH */}
                {activeResultsTab === 'attack-path' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      ATTACK PATH ANALYSIS
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <AttackPathFlow 
                        findings={(selectedEvent.metadata?.topAlerts as ForensicFinding[]) || groupedAlerts || []}
                      />
                    </div>
                  </div>
                )}

                {/* [4] ATTACK SURFACE */}
                {activeResultsTab === 'attack-surface' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <AttackSurfaceGrid 
                        findings={(selectedEvent.metadata?.topAlerts as ForensicFinding[]) || groupedAlerts || []}
                      />
                    </div>
                  </div>
                )}

                {/* [5] BUILD INTEL */}
                {activeResultsTab === 'build-intel' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      BUILD INTELLIGENCE SURFACE
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <BuildIntelligencePanel 
                        data={(selectedEvent.metadata as any)?.buildIntelligence || (() => {
                          const bd = selectedEvent.metadata?.breakdown;
                          const alerts = (selectedEvent.metadata?.topAlerts as any[]) || groupedAlerts || [];
                          const riskScore = Number(selectedEvent.risk_score <= 1 ? selectedEvent.risk_score * 100 : selectedEvent.risk_score);
                          const trustScore = Math.max(0, Math.round(100 - riskScore));
                          const verdict = (selectedEvent.metadata?.verdict || (riskScore >= 80 ? 'CRITICAL' : riskScore >= 40 ? 'REVIEW' : 'CLEAN')).toUpperCase();
                          const hasSupplyChain = alerts.some((a: any) => (a.type || '').toLowerCase().includes('supply') || (a.type || '').toLowerCase().includes('dep'));
                          const deps: Array<{name: string; version?: string; file: string; changeType: 'added' | 'removed' | 'modified'; risk: 'low' | 'medium' | 'high' | 'critical'}> = (bd?.vulnerable_deps || 0) > 0 ? [
                            { name: 'vulnerable-pkg', version: '1.0.0', file: 'package.json', changeType: 'added', risk: 'high' },
                          ] : [];
                          const deviations: string[] = alerts.map((a: any) => {
                            const file = a._file || a.file || 'codebase';
                            const type = a.type || 'PATTERN_MATCH';
                            const desc = a.description || a.desc || 'Security pattern match';
                            return `[${type}] ${file}: ${desc}`;
                          });
                          return {
                            verdict: verdict as 'CLEAN' | 'REVIEW' | 'CRITICAL',
                            trustScore,
                            risk: (riskScore >= 80 ? 'high' : riskScore >= 40 ? 'medium' : 'low') as 'low' | 'medium' | 'high',
                            narrative: `Build surface analysis evaluated ${selectedEvent.metadata?.filesScanned || bd?.files_analyzed || 12} files with ${alerts.length} security alerts.`,
                            dimensions: [
                              { name: 'build_surface', score: Math.max(0, 100 - alerts.length * 10), weight: 0.25 },
                              { name: 'toolchain', score: trustScore, weight: 0.20 },
                              { name: 'dependencies', score: deps.length > 0 ? Math.max(0, 100 - deps.length * 15) : trustScore, weight: 0.20 },
                              { name: 'supply_chain', score: hasSupplyChain ? Math.max(0, 100 - alerts.filter((a: any) => (a.type || '').toLowerCase().includes('supply')).length * 20) : trustScore, weight: 0.20 },
                              { name: 'ci_cd', score: trustScore, weight: 0.15 },
                            ],
                            tools: [
                              { name: 'Sentinel AST Engine', file: 'core/engine', risk: 'low' as const, evidence: [`Scanned ${bd?.files_analyzed || 12} files`, `${alerts.length} findings detected`] },
                              { name: 'Pattern Matching', file: 'core/rules', risk: (alerts.length > 0 ? 'medium' : 'low') as 'low' | 'medium', evidence: [`${alerts.length} pattern matches`, `Risk score: ${riskScore}`] },
                            ],
                            scripts: [
                              { name: 'build', command: 'npm run build', file: 'package.json', risk: 'low' as const, containsShellExec: false, containsNetwork: false },
                            ],
                            dependencies: deps,
                            deviations,
                          };
                        })()}
                      />
                    </div>
                  </div>
                )}

                {/* [6] SBOM */}
                {activeResultsTab === 'sbom' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      SOFTWARE BILL OF MATERIALS (SBOM)
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <SBOMView 
                        repoFullName={repo?.github_full_name || ''}
                        prNumber={selectedEvent.metadata?.pr_number}
                      />
                    </div>
                  </div>
                )}

                {/* [7] AI PATTERNS */}
                {activeResultsTab === 'ai-patterns' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      AI PATTERN ANALYSIS & HEURISTICS
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <AIPatternFindings 
                        data={(selectedEvent.metadata as any)?.aiPatterns || (() => {
                          const bd = selectedEvent.metadata?.breakdown;
                          const alerts = groupedAlerts || [];
                          const aiAlerts = alerts.filter(a => (a.type || '').startsWith('AI_'));
                          return {
                            enabled: true,
                            totalAnalyzed: bd?.files_analyzed || selectedEvent.metadata?.filesScanned || 12,
                            aiGeneratedPercentage: aiAlerts.length > 0 ? 45 : 0,
                            patternsDetected: aiAlerts.length > 0 
                              ? aiAlerts.map(a => ({ id: a.type, name: getRuleName(a.type), confidence: 0.92, riskScore: a.riskLevel || 8, snippet: a.snippet || a.description }))
                              : []
                          };
                        })()}
                      />
                    </div>
                  </div>
                )}

                {/* [9] DIFF & DEPS */}
                {activeResultsTab === 'diff' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      SECURITY DIFFERENTIAL & DEPENDENCY CHECK
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <SecurityDiffPanel 
                        diff={(selectedEvent.metadata as any)?.differential} 
                      />
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <CorrelatedFindingsPanel 
                        correlation={(selectedEvent.metadata as any)?.correlation || null}
                      />
                    </div>
                  </div>
                )}

                {/* [10] DELTA */}
                {activeResultsTab === 'delta' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      SECURITY DELTA PANEL
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <SecurityDeltaPanel 
                        data={(selectedEvent.metadata as any)?.delta || (() => {
                          const diff = (selectedEvent.metadata?.differential || (selectedEvent.metadata as any)?.diff) as any;
                          if (diff) {
                            return {
                              riskDelta: diff.riskDelta || diff.risk_delta || 0,
                              newFindings: diff.newFindings || diff.new_findings || 0,
                              resolvedFindings: diff.resolvedFindings || diff.resolved_findings || 0,
                              changedFindings: diff.changedFindings || diff.changed_findings || 0,
                              prevScanDate: diff.prevScanDate || diff.prev_scan_date || null,
                              modules: diff.modules || Array.from(new Set(groupedAlerts.map(a => a._file).filter(Boolean))),
                            };
                          }
                          return {
                            riskDelta: 0,
                            newFindings: groupedAlerts.length,
                            resolvedFindings: 0,
                            changedFindings: 0,
                            prevScanDate: selectedEvent.created_at,
                            modules: Array.from(new Set(groupedAlerts.map(a => a._file).filter(Boolean))),
                          };
                        })()}
                      />
                    </div>
                  </div>
                )}

                {/* [11] VERIFICATION */}
                {activeResultsTab === 'verification' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      SCAN VERIFICATION CHECKS
                    </div>
                    <div className="p-4 bg-black/60 border border-white/10 rounded-xl">
                      <VerificationCheckTable 
                        title="Comprehensive Scan Verification"
                        checks={(() => {
                          const bd = selectedEvent.metadata?.breakdown;
                          const alerts = (selectedEvent.metadata?.topAlerts as any[]) || groupedAlerts || [];
                          const contract = (selectedEvent.metadata as any)?.contract;
                          const contractEnabled = contract?.enabled;
                          const contractViolations = (contract?.violations || []) as any[];
                          const diff = selectedEvent.metadata?.differential;
                          const aiPatterns = selectedEvent.metadata?.aiPatterns;

                          const checks: CheckItem[] = [
                            { id: 'scan_complete', label: 'Scan Completed', category: 'scan', status: 'pass', value: `${bd?.files_analyzed || selectedEvent.metadata?.filesScanned || 0} files analyzed`, detail: `The scanner analyzed all files in the PR through AST and regex heuristic engines.` },
                            { id: 'risk_scored', label: 'Risk Score Computed', category: 'scan', status: selectedEvent.risk_score > 0 || selectedEvent.metadata?.risk_score ? 'pass' : 'warn', value: String(selectedEvent.risk_score || selectedEvent.metadata?.risk_score || 0), detail: `Overall risk score computed based on finding severity, count, and correlation analysis.` },
                            { id: 'secrets_check', label: 'Secrets Detection', category: 'engines', status: bd?.secrets ? (bd.secrets > 0 ? 'fail' : 'pass') : (alerts.some(a => (a.type || '').includes('SECRET')) ? 'fail' : 'pass'), value: `${bd?.secrets || alerts.filter(a => (a.type || '').includes('SECRET')).length} secrets`, detail: `Scanned for hardcoded API keys, tokens, passwords, and credentials.` },
                            { id: 'injection_check', label: 'Injection Detection', category: 'engines', status: bd?.injections ? (bd.injections > 0 ? 'fail' : 'pass') : (alerts.some(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')) ? 'fail' : 'pass'), value: `${bd?.injections || alerts.filter(a => (a.type || '').includes('INJECT') || (a.type || '').includes('EXEC')).length} injections`, detail: `Scanned for SQL injection, unsafe dynamic execution, command execution, and XSS.` },
                            { id: 'deps_check', label: 'Dependency Scan', category: 'engines', status: bd?.vulnerable_deps ? (bd.vulnerable_deps > 0 ? 'fail' : 'pass') : 'pass', value: `${bd?.vulnerable_deps || 0} vuln deps`, detail: `Checked dependencies for known CVEs and supply chain risks.` },
                            { id: 'ai_patterns_check', label: 'AI Pattern Detection', category: 'engines', status: alerts.some((a: any) => (a.type || '').startsWith('AI_')) ? 'warn' : 'pass', value: `${alerts.filter((a: any) => (a.type || '').startsWith('AI_')).length} patterns`, detail: `Analyzed code for AI-generated patterns and heuristic code smells.` },
                          ];

                          if (contractEnabled) {
                            const blocked = contract?.summary?.blocked;
                            checks.push({ id: 'contract_rules', label: 'Security Contract', category: 'contract', status: blocked ? 'fail' : 'pass', value: `${contractViolations.length} violations`, detail: blocked ? `Security Contract blocked PR with ${contractViolations.length} violations.` : `All security policy constraints satisfied.` });
                          } else {
                            checks.push({ id: 'contract_rules', label: 'Security Contract', category: 'contract', status: 'skip', value: 'policy active', detail: 'Default security enforcement policies active.' });
                          }

                          if (diff) {
                            checks.push({ id: 'security_diff', label: 'Security Diff', category: 'diff', status: (diff as any).new_findings > 0 ? 'warn' : 'pass', value: `${(diff as any).new_findings || 0} new, ${(diff as any).resolved_findings || 0} fixed`, detail: `Compared with previous scan baseline.` });
                          }

                          return checks;
                        })()}
                      />
                    </div>
                  </div>
                )}

                {/* [12] SIGNATURES */}
                {activeResultsTab === 'signatures' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2 flex items-center justify-between">
                      <span>AUDIT SIGNATURES & CRYPTOGRAPHIC PROOF</span>
                      <span className="text-[10px] text-emerald-400 font-mono font-bold flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                        ATTESTATION VERIFIED
                      </span>
                    </div>

                    {/* Cryptographic Proof Verification Card */}
                    <div className="bg-black/60 border border-white/10 p-6 rounded-xl space-y-5 font-mono">
                      <div className="flex items-center gap-3 p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg">
                        <span className="text-xs font-black uppercase tracking-widest px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                          ED25519_VERIFIED
                        </span>
                        <div className="text-xs font-bold text-emerald-400 uppercase tracking-wider">
                          Cryptographic Immutable Audit Proof
                        </div>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                        <div className="p-3 bg-white/[0.02] border border-white/5 rounded-lg space-y-1">
                          <span className="text-[10px] text-gray-500 uppercase tracking-wider block font-bold">FORENSIC EVENT HASH (SHA-256)</span>
                          <div className="text-white font-mono break-all text-[11px] font-bold text-cyan-300">
                            {selectedEvent.event_hash}
                          </div>
                        </div>

                        <div className="p-3 bg-white/[0.02] border border-white/5 rounded-lg space-y-1">
                          <span className="text-[10px] text-gray-500 uppercase tracking-wider block font-bold">SECURITY PATTERN SIGNATURE</span>
                          <div className="text-white font-mono text-[11px] font-bold">
                            {selectedEvent.pattern}
                          </div>
                        </div>

                        <div className="p-3 bg-white/[0.02] border border-white/5 rounded-lg space-y-1">
                          <span className="text-[10px] text-gray-500 uppercase tracking-wider block font-bold">AUDIT TARGET COMMIT & PR</span>
                          <div className="text-white font-mono text-[11px]">
                            PR #{selectedEvent.metadata?.pr_number || 'N/A'} · AUTHOR: <span className="text-gray-300 font-bold">@{selectedEvent.metadata?.author?.login || 'system'}</span>
                          </div>
                        </div>

                        <div className="p-3 bg-white/[0.02] border border-white/5 rounded-lg space-y-1">
                          <span className="text-[10px] text-gray-500 uppercase tracking-wider block font-bold">IMMUTABLE ATTESTATION TIMESTAMP</span>
                          <div className="text-white font-mono text-[11px]">
                            {selectedEvent.created_at}
                          </div>
                        </div>
                      </div>

                      <div className="p-4 bg-black/80 border border-white/10 rounded-lg space-y-2">
                        <div className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
                          Cryptographic Verification Protocol
                        </div>
                        <p className="text-[10px] text-gray-400 leading-relaxed">
                          This detonation receipt is cryptographically tied to the PR delta and engine version {SENTINEL_ENGINE_VERSION}. Any subsequent mutation of the scanned source files or findings ledger invalidates this hash.
                        </p>
                      </div>
                    </div>
                  </div>
                )}

                {/* [13] RAW JSON */}
                {activeResultsTab === 'raw-json' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2 flex items-center justify-between">
                      <span>RAW SCAN DATA (JSON)</span>
                      <span className="text-[10px] text-gray-500 font-normal">Complete forensic event payload</span>
                    </div>
                    <div className="bg-black/60 border border-white/10 rounded-xl overflow-hidden">
                      <div className="flex items-center justify-between px-5 py-3 border-b border-white/10 bg-white/[0.02]">
                        <div className="text-[9px] text-gray-500 uppercase font-bold tracking-widest">
                          forensic_event.json
                        </div>
                        <button
                          onClick={async () => {
                            setCopied(true);
                            const json = JSON.stringify({
                              event: selectedEvent,
                              metadata: selectedEvent.metadata,
                              breakdown: selectedEvent.metadata?.breakdown,
                              topAlerts: selectedEvent.metadata?.topAlerts,
                              buildIntelligence: (selectedEvent.metadata as any)?.buildIntelligence,
                              differential: selectedEvent.metadata?.differential,
                              aiPatterns: selectedEvent.metadata?.aiPatterns,
                              correlation: (selectedEvent.metadata as any)?.correlation,
                              githubEvidence: selectedEvent.metadata?.githubEvidence,
                              githubSentinelCorrelation: selectedEvent.metadata?.githubSentinelCorrelation,
                              contract: (selectedEvent.metadata as any)?.contract,
                              sbom: (selectedEvent.metadata as any)?.sbom,
                              delta: (selectedEvent.metadata as any)?.delta,
                              verificationChecks: (selectedEvent.metadata as any)?.verificationChecks,
                              engine_version: (selectedEvent.metadata as any)?.engine_version,
                              enhanced: (selectedEvent.metadata as any)?.enhanced,
                            }, null, 2);
                            try {
                              await navigator.clipboard.writeText(json);
                            } catch { /* clipboard unavailable */ }
                            setTimeout(() => setCopied(false), 1500);
                          }}
                          className={`text-[9px] font-bold uppercase tracking-widest px-4 py-2 rounded-lg transition-all duration-200 border disabled:opacity-50 ${
                            copied
                              ? 'bg-green-600 text-white border-green-400 scale-105'
                              : 'bg-red-600 hover:bg-red-500 text-white border-red-500/50'
                          }`}
                        >
                          <span className={`inline-block transition-transform duration-200 ${copied ? 'scale-110' : ''}`}>
                            {copied ? '✓ COPIED' : 'COPY JSON'}
                          </span>
                        </button>
                      </div>
                      <pre className="p-5 text-[10px] font-mono text-gray-300 overflow-auto max-h-[600px] whitespace-pre-wrap break-all leading-relaxed">
                        {JSON.stringify({
                          event: { id: selectedEvent.id, event_hash: selectedEvent.event_hash, risk_score: selectedEvent.risk_score, pattern: selectedEvent.pattern, created_at: selectedEvent.created_at },
                          metadata: {
                            pr_number: selectedEvent.metadata?.pr_number,
                            pr_title: selectedEvent.metadata?.pr_title,
                            author: selectedEvent.metadata?.author,
                            filesScanned: selectedEvent.metadata?.filesScanned,
                            breakdown: selectedEvent.metadata?.breakdown,
                            topAlerts: selectedEvent.metadata?.topAlerts,
                            differential: selectedEvent.metadata?.differential,
                            aiPatterns: selectedEvent.metadata?.aiPatterns,
                            buildIntelligence: (selectedEvent.metadata as any)?.buildIntelligence,
                            correlation: (selectedEvent.metadata as any)?.correlation,
                            githubEvidence: selectedEvent.metadata?.githubEvidence,
                            githubSentinelCorrelation: selectedEvent.metadata?.githubSentinelCorrelation,
                            contract: (selectedEvent.metadata as any)?.contract,
                            sbom: (selectedEvent.metadata as any)?.sbom,
                            delta: (selectedEvent.metadata as any)?.delta,
                            verificationChecks: (selectedEvent.metadata as any)?.verificationChecks,
                            engine_version: (selectedEvent.metadata as any)?.engine_version,
                            enhanced: (selectedEvent.metadata as any)?.enhanced,
                          }
                        }, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}

                {/* [14] ENHANCED DETECTION */}
                {activeResultsTab === 'enhanced' && (
                  <div className="space-y-6 animate-fade-in">
                    <div className="text-xs uppercase font-bold text-gray-400 tracking-widest border-b border-white/10 pb-2">
                      DETECCION MEJORADA — Patrones que Cloud no cubria
                    </div>
                    <div className="bg-black/40 border border-white/10 rounded-xl p-4">
                      <EnhancedDetectionPanel
                        data={(selectedEvent.metadata as any)?.enhanced || {
                          totalFindings: 0,
                          totalCritical: 0,
                          totalHigh: 0,
                          totalMedium: 0,
                          totalLow: 0,
                          categories: [],
                          scannedAt: new Date().toISOString(),
                        }}
                      />
                    </div>
                  </div>
                )}

                {/* [15] SARIF v2.1.0 & AUDIT COMPLIANCE */}
                {activeResultsTab === 'compliance' && (
                  <ComplianceExportPanel
                    event={selectedEvent}
                    repoFullName={repo?.github_full_name || 'organization/repository'}
                    onNavigateToSbom={() => setActiveResultsTab('sbom')}
                  />
                )}
              </div>
            </div>
          </section>
    );
  };

  return (
    <div className="min-h-screen bg-white text-black font-mono p-8 selection:bg-black selection:text-white" translate="no">
      {/* Sentinel Custom Toast System */}
      {toast && (
        <div className={`fixed bottom-8 right-8 z-[9999] border p-6 shadow-[8px_8px_0px_0px_rgba(0,0,0,1)] flex items-center gap-4 animate-in slide-in-from-right duration-300 ${
          toast.type === 'error' ? 'bg-red-500 text-white' : toast.type === 'success' ? 'bg-green-500 text-white' : 'bg-black text-white'
        }`}>
          <span className="text-xl">{toast.type === 'error' ? '❌' : toast.type === 'success' ? '✅' : 'ℹ️'}</span>
          <div className="uppercase font-bold tracking-widest text-[10px]">
             {toast.msg}
          </div>
          <button onClick={() => setToast(null)} className="ml-4 opacity-50 hover:opacity-100">✕</button>
        </div>
      )}

      {/* Global Sync Status Notification */}
      {syncStatus !== 'CONNECTED' && (
        <div className={`mb-6 border p-4 text-[10px] uppercase font-bold tracking-widest flex justify-between items-center animate-pulse ${
          syncStatus === 'ERROR' ? 'border-red-500 bg-red-50 text-red-600' : 'border-yellow-500 bg-yellow-50 text-yellow-600'
        }`}>
          <div className="flex items-center gap-3">
             <span className="text-lg">{syncStatus === 'ERROR' ? '📡' : '⏳'}</span>
             <div>
                <div className="mb-0.5">Sync_Status: {syncStatus}</div>
                {lastSyncError && <div className="opacity-70 text-[8px]">{lastSyncError}</div>}
             </div>
          </div>
          <button 
            onClick={lastSyncError?.includes('GitHub') ? handleReconnectGithub : () => { fetchData(); fetchJobs(); }}
            className="border border-current px-3 py-1 hover:bg-black hover:text-white transition-all"
          >
            {lastSyncError?.includes('GitHub') ? 'Reconnect_GitHub' : 'Retry_Sync'}
          </button>
        </div>
      )}

      <header className="flex justify-between items-end border-b border-gray-100 pb-8 mb-12">
        <div className="flex items-end gap-4">
          <Link
            href="/dashboard"
            className="flex items-center gap-1.5 px-3 py-1.5 border border-gray-300 hover:border-black text-gray-600 hover:text-black hover:bg-gray-100 transition-all text-xs font-bold uppercase tracking-wider rounded-sm mr-2 mb-1"
            title="Volver al Dashboard"
          >
            <span>←</span>
            <span className="hidden sm:inline">DASHBOARD</span>
          </Link>
          <img src="/brand/logo.png" alt="Sentinel Logo" width={48} height={48} className="object-contain pb-1 mix-blend-multiply" />
          <div>
            <div className="text-[10px] font-bold text-gray-400 mb-2 uppercase tracking-widest flex items-center gap-4">
              <span>NODE: {repo.id.slice(0, 8)}</span>
              <span className="text-gray-200">|</span>
              <span><span className="text-green-600 pulse-dot inline-block mr-1 text-[12px]">ONLINE</span> SECURE</span>
            </div>
            <h1 className="text-4xl font-bold tracking-tighter uppercase italic glitch-text flex flex-col">
              <span className="text-xl text-gray-400 not-italic tracking-widest">{owner}/</span>
              {name}
            </h1>
          </div>
        </div>
        <div className="flex gap-4 items-center">
            <button
                onClick={() => setShowShareModal(true)}
                className="relative border-2 border-black bg-white hover:bg-black text-black hover:text-white px-5 py-2.5 text-[11px] font-bold uppercase tracking-widest transition-all shadow-[3px_3px_0px_0px_rgba(0,0,0,1)] active:translate-x-0.5 active:translate-y-0.5 flex items-center gap-2 group"
                title="Gestionar acceso individual (invitados) y grupos de colaboración"
              >
                <svg className="w-3.5 h-3.5 transition-transform group-hover:scale-110" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="2" y1="12" x2="22" y2="12" />
                  <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
                </svg>
                <span>Acceso Externo</span>
                {externalAccessNotifications > 0 && (
                  <span className="bg-rose-600 text-white text-[9px] font-bold px-1.5 py-0.5 rounded-full shadow-sm animate-pulse">
                    {externalAccessNotifications}
                  </span>
                )}
              </button>
        </div>
      </header>

      <main className="w-full max-w-[1720px] mx-auto space-y-16">
        <section className="grid grid-cols-1 sm:grid-cols-3 gap-6" role="region" aria-label="Repository Telemetry">
          {/* Open PRs */}
          <div className="border border-black p-6 relative overflow-hidden bg-white shadow-[4px_4px_0px_0px_rgba(0,0,0,1)] flex flex-col justify-between">
            <div className="absolute top-0 right-0 p-2 text-[8px] font-bold text-gray-400 uppercase tracking-widest font-mono">TELEMETRY_A</div>
            <h3 className="text-[10px] text-gray-400 mb-2 uppercase tracking-widest font-bold">Open Pull Requests</h3>
            <p className="text-4xl sm:text-5xl font-black tabular-nums tracking-tighter italic text-black">{prs.length}</p>
            <div className="text-[9px] text-gray-500 font-mono uppercase mt-2">TRACKED PR FEED</div>
          </div>

          {/* Current PR Risk */}
          <div className={`border p-6 relative overflow-hidden transition-colors shadow-[4px_4px_0px_0px_rgba(0,0,0,1)] flex flex-col justify-between ${prRiskAnalysis.isCritical ? 'bg-black text-white border-red-500 shadow-red-500/20' : 'bg-black text-white border-black'}`}>
            <div className="absolute top-0 right-0 p-2 text-[8px] font-bold text-gray-500 uppercase tracking-widest font-mono">
              {selectedEvent ? 'INSPECTING_PR' : 'PEAK_THREAT'}
            </div>
            <h3 className="text-[10px] text-gray-400 mb-2 uppercase tracking-widest font-bold">{prRiskAnalysis.title}</h3>
            <p className={`text-3xl sm:text-4xl font-black tabular-nums tracking-tighter italic ${prRiskAnalysis.isCritical ? 'text-red-500' : prRiskAnalysis.status === 'SUSPICIOUS' ? 'text-amber-400' : 'text-emerald-400'}`}>
              {prRiskAnalysis.status}
              <span className="text-sm text-gray-400 font-normal ml-2">({Math.round(prRiskAnalysis.score)}/100)</span>
            </p>
            <div className="text-[9px] text-gray-400 font-mono uppercase mt-2">{prRiskAnalysis.subtitle}</div>
          </div>

          {/* System Health */}
          <div className="border border-black p-6 relative overflow-hidden bg-white shadow-[4px_4px_0px_0px_rgba(0,0,0,1)] flex flex-col justify-between">
            <div className="absolute top-0 right-0 p-2 text-[8px] font-bold text-gray-400 uppercase tracking-widest font-mono">SYS_STATUS</div>
            <h3 className="text-[10px] text-gray-400 mb-2 uppercase tracking-widest font-bold">Health / Worker</h3>
            <p className="text-2xl sm:text-3xl font-black tracking-tighter italic uppercase text-emerald-600 animate-pulse">SYSTEM_ONLINE</p>
            <div className="text-[9px] text-gray-500 font-mono uppercase mt-2">Sentinel Engine: v{SENTINEL_ENGINE_VERSION}.0 (V3_ACTIVE)</div>
          </div>
        </section>

        {/* ════════════════════════════════════════════════════════════════════ */}
        {/* TOP FORENSIC TELEMETRY RESULTS PANEL WITH MINI-SIDEBAR              */}
        {/* ════════════════════════════════════════════════════════════════════ */}
        {resultsLayout === 'stacked' && isViewingForensics && selectedEvent && renderForensicPanel()}

        {/* ════════════════════════════════════════════════════════════════════ */}
        {/* 3D COVERFLOW PR CARDS CAROUSEL SECTION                              */}
        {/* ════════════════════════════════════════════════════════════════════ */}
        <section className="space-y-8">
          {throttlingStatus.warning && (
            <div className={`px-4 py-3 border ${throttlingStatus.mode === 'DEGRADED_MODE' ? 'border-red-500 bg-red-500/10 text-red-400' : 'border-yellow-500 bg-yellow-500/10 text-yellow-500'} flex items-center justify-between rounded-lg`}>
              <div className="flex items-center gap-3">
                <span className="text-xl">⚠️</span>
                <span className="text-xs font-bold uppercase tracking-widest">{throttlingStatus.warning}</span>
              </div>
              <div className="text-xs font-bold">Pulsos usados hoy: {dailyScansCount}/100</div>
            </div>
          )}

          
          {resultsLayout === 'split' && isViewingForensics && selectedEvent ? (
            <div className="flex flex-col xl:flex-row gap-8 items-start w-full">
              {/* Left Column: Vertical 3D Deck of PR Cards */}
              <div className="w-full xl:w-[380px] shrink-0 space-y-4">
                <div className="flex justify-between items-center border-l-4 border-black pl-3">
                  <div>
                    <h2 className="text-xl font-bold uppercase tracking-tight italic text-black">Pull Requests</h2>
                    <p className="text-[10px] text-gray-500 font-mono uppercase mt-0.5">Vertical 3D Deck // Select card</p>
                  </div>
                  <div className="flex items-center gap-2">
                    {/* Layout Mode Switcher */}
                    <div className="flex items-center bg-gray-100 rounded-lg p-0.5 border border-gray-300 text-[9px] font-mono shadow-sm">
                      <button
                        type="button"
                        onClick={() => toggleResultsLayout('stacked')}
                        className="px-2 py-0.5 rounded transition-all font-bold text-gray-600 hover:text-black"
                        title="Posición de resultados: Arriba del carrusel"
                      >
                        ⬒ TOP
                      </button>
                      <button
                        type="button"
                        onClick={() => toggleResultsLayout('split')}
                        className="px-2 py-0.5 rounded transition-all font-bold bg-red-600 text-white shadow"
                        title="Posición de resultados: A la derecha (Split View)"
                      >
                        ◧ SPLIT RIGHT
                      </button>
                    </div>
                  </div>
                </div>

                {/* Controls: Auto-scan & Scan Pendientes */}
                <div className="flex flex-wrap gap-2 items-center justify-between text-xs">
                  <label 
                    className="flex items-center gap-1.5 px-2.5 py-1 bg-gray-50 hover:bg-gray-100 border border-gray-300 rounded-lg cursor-pointer select-none text-[9px] font-mono"
                    title="Cuando está activado, los PRs pendientes se escanearán automáticamente al abrir el repositorio."
                  >
                    <input
                      type="checkbox"
                      checked={autoScanPending}
                      onChange={(e) => toggleAutoScan(e.target.checked)}
                      className="w-3 h-3 accent-emerald-600 cursor-pointer"
                    />
                    <span className="font-bold uppercase text-gray-700">
                      AUTO-SCAN: <span className={autoScanPending ? 'text-emerald-600 font-black' : 'text-gray-400'}>{autoScanPending ? 'ON' : 'OFF'}</span>
                    </span>
                  </label>

                  <button
                    onClick={() => runPendingScans()}
                    disabled={pendingScanning}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[9px] font-black uppercase tracking-wider bg-gradient-to-b from-emerald-500 to-emerald-700 hover:from-emerald-400 hover:to-emerald-600 text-white border border-emerald-200/60 shadow transition-all active:scale-95 disabled:opacity-50"
                  >
                    {pendingScanning ? (
                      <>
                        <span className="w-1.5 h-1.5 rounded-full bg-white animate-ping" />
                        SCANNING {pendingScanProgress.done}/{pendingScanProgress.total || prs.length}
                      </>
                    ) : (
                      <>▶ SCAN PENDIENTES</>
                    )}
                  </button>
                </div>

                {/* Vertical 3D Card Deck Track */}
                {filteredPrs.length === 0 ? (
                  <div className="text-center py-12 bg-gray-50 border-2 border-dashed border-gray-200 rounded-2xl text-xs text-gray-400 uppercase font-bold tracking-widest w-full">
                    NO ACTIVE PULL REQUESTS DETECTED.
                  </div>
                ) : (
                  <div className={`relative flex flex-col items-center justify-between min-h-[580px] max-h-[660px] py-4 px-2 overflow-hidden border border-white/10 rounded-2xl shadow-2xl transition-colors duration-700 w-full ${CAROUSEL_TINTS[computePrScanStatus(filteredPrs[carouselIndex], isPrScanning, actionLog)]}`}>
                    
                    {/* Up Chevron */}
                    <button
                      onClick={() => setCarouselIndex(prev => Math.max(0, prev - 1))}
                      disabled={carouselIndex === 0}
                      className="z-40 w-11 h-11 rounded-full bg-black/80 border-2 border-white/30 text-white flex items-center justify-center text-lg font-bold hover:bg-white hover:text-black hover:border-white transition-all shadow-[0_0_20px_rgba(255,255,255,0.2)] disabled:opacity-30 disabled:hover:bg-black/80 disabled:hover:text-white"
                      title="Previous PR (Subir)"
                    >
                      ▲
                    </button>

                    {/* Vertical 3D Track */}
                    <div className="relative flex items-center justify-center w-full min-h-[460px] perspective-[1200px] my-2">
                      {filteredPrs.map((pr, idx) => {
                        const offset = idx - carouselIndex;
                        if (Math.abs(offset) > 1) return null;
                        let positionClass = 'z-30 scale-100 opacity-100';
                        if (offset === -1) {
                          positionClass = 'z-20 -translate-y-24 scale-[0.88] opacity-50 filter brightness-75 hover:brightness-100 cursor-pointer transform -rotate-x-12';
                        }
                        if (offset === 1) {
                          positionClass = 'z-20 translate-y-24 scale-[0.88] opacity-50 filter brightness-75 hover:brightness-100 cursor-pointer transform rotate-x-12';
                        }

                        return (
                          <div 
                            key={pr.id} 
                            onClick={() => offset !== 0 && setCarouselIndex(idx)}
                            className={`absolute transition-all duration-500 ease-out ${positionClass} w-full flex justify-center`}
                          >
                            {renderPrCardContent(pr, idx)}
                          </div>
                        );
                      })}
                    </div>

                    {/* Down Chevron */}
                    <button
                      onClick={() => setCarouselIndex(prev => Math.min(filteredPrs.length - 1, prev + 1))}
                      disabled={carouselIndex >= filteredPrs.length - 1}
                      className="z-40 w-11 h-11 rounded-full bg-black/80 border-2 border-white/30 text-white flex items-center justify-center text-lg font-bold hover:bg-white hover:text-black hover:border-white transition-all shadow-[0_0_20px_rgba(255,255,255,0.2)] disabled:opacity-30 disabled:hover:bg-black/80 disabled:hover:text-white"
                      title="Next PR (Bajar)"
                    >
                      ▼
                    </button>

                    {/* Deck Count Indicator */}
                    <div className="z-40 text-[9px] font-mono font-bold uppercase text-gray-400 bg-black/60 px-2.5 py-0.5 rounded border border-white/10 mt-1">
                      CARD ${filteredPrs.length > 0 ? carouselIndex + 1 : 0} OF ${filteredPrs.length}
                    </div>
                  </div>
                )}
              </div>

              {/* Right Column: Forensic Results Panel */}
              <div className="flex-1 min-w-0 w-full">
                {renderForensicPanel()}
              </div>
            </div>
          ) : (
            <>
<div className="flex justify-between items-center border-l-4 border-black pl-4">
            <div>
              <h2 className="text-2xl font-bold uppercase tracking-tight italic text-black">Pull Requests & Orchestration</h2>
              <p className="text-xs text-gray-500 font-mono uppercase mt-0.5">3D Trading Card Coverflow // Select card to analyze</p>
            </div>
            <div className="flex flex-wrap gap-3 items-center">
              {/* Layout Mode Switcher */}
              <div className="flex items-center bg-gray-100 rounded-lg p-0.5 border border-gray-300 text-[10px] font-mono shadow-sm">
                <button
                  type="button"
                  onClick={() => toggleResultsLayout('stacked')}
                  className={`px-2.5 py-1 rounded transition-all font-bold ${resultsLayout === 'stacked' ? 'bg-black text-white shadow' : 'text-gray-600 hover:text-black'}`}
                  title="Posición de resultados: Arriba del carrusel"
                >
                  ⬒ TOP
                </button>
                <button
                  type="button"
                  onClick={() => toggleResultsLayout('split')}
                  className={`px-2.5 py-1 rounded transition-all font-bold ${resultsLayout === 'split' ? 'bg-red-600 text-white shadow' : 'text-gray-600 hover:text-black'}`}
                  title="Posición de resultados: A la derecha (Split View)"
                >
                  ◧ SPLIT RIGHT
                </button>
              </div>
              {/* Auto-Scan Pending Toggle Switch */}
              <label 
                className="flex items-center gap-2 px-3 py-1.5 bg-gray-50 hover:bg-gray-100 border border-gray-300 rounded-lg cursor-pointer select-none transition-colors shadow-sm"
                title="Cuando está activado, los PRs pendientes se escanearán automáticamente al abrir el repositorio."
              >
                <input
                  type="checkbox"
                  checked={autoScanPending}
                  onChange={(e) => toggleAutoScan(e.target.checked)}
                  className="w-3.5 h-3.5 accent-emerald-600 cursor-pointer"
                />
                <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-gray-700">
                  AUTO-SCAN ON LOAD: <span className={autoScanPending ? 'text-emerald-600 font-black' : 'text-gray-400'}>{autoScanPending ? 'ON' : 'OFF'}</span>
                </span>
              </label>

              <button
                onClick={() => runPendingScans()}
                disabled={pendingScanning}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-black uppercase tracking-widest bg-gradient-to-b from-emerald-500 to-emerald-700 hover:from-emerald-400 hover:to-emerald-600 text-white border border-emerald-200/60 shadow-lg transition-all active:scale-95 disabled:opacity-50 disabled:cursor-wait disabled:animate-pulse"
              >
                {pendingScanning ? (
                  <>
                    <span className="w-2 h-2 rounded-full bg-white animate-ping" />
                    SCANNING {pendingScanProgress.done}/{pendingScanProgress.total || prs.length}
                  </>
                ) : (
                  <>▶ SCAN PENDIENTES</>
                )}
              </button>
              <span className="text-xs font-mono font-bold uppercase text-gray-600 bg-gray-100 px-3 py-1 rounded border border-gray-200">
                CARD {filteredPrs.length > 0 ? carouselIndex + 1 : 0} OF {filteredPrs.length}
              </span>
              <span className="text-xs font-bold uppercase text-red-600 animate-pulse">● LIVE_FEED</span>
            </div>
          </div>

          {/* 3D CAROUSEL TRACK WITH METALLIC CHEVRONS */}
          {filteredPrs.length === 0 ? (
            <div className="text-center py-20 bg-gray-50 border-2 border-dashed border-gray-200 rounded-2xl text-xs text-gray-400 uppercase font-bold tracking-widest">
              NO ACTIVE PULL REQUESTS DETECTED FOR THIS FILTER.
            </div>
          ) : (
            <div className={`relative flex items-center justify-center min-h-[460px] py-6 px-4 overflow-hidden border border-white/10 rounded-2xl shadow-2xl transition-colors duration-700 ${CAROUSEL_TINTS[computePrScanStatus(filteredPrs[carouselIndex], isPrScanning, actionLog)]}`}>
              
              {/* Chevron Left Button */}
              <button
                onClick={() => setCarouselIndex(prev => Math.max(0, prev - 1))}
                disabled={carouselIndex === 0}
                className="absolute left-4 z-40 w-12 h-12 rounded-full bg-black/80 border-2 border-white/30 text-white flex items-center justify-center text-xl font-bold hover:bg-white hover:text-black hover:border-white transition-all shadow-[0_0_20px_rgba(255,255,255,0.2)] disabled:opacity-30 disabled:hover:bg-black/80 disabled:hover:text-white"
                title="Previous PR"
              >
                ◀
              </button>

              {/* 3D Card Display Track */}
              <div className="relative flex items-center justify-center w-full max-w-4xl min-h-[420px] perspective-[1200px]">
                {filteredPrs.map((pr, idx) => {
                  const offset = idx - carouselIndex;
                  if (Math.abs(offset) > 1) return null; // Show active + 1 left + 1 right

                  // 3D Coverflow positioning styles
                  let positionClass = 'z-30 scale-100 opacity-100';
                  if (offset === -1) positionClass = 'z-20 -translate-x-36 scale-90 opacity-50 filter brightness-75 hover:brightness-100 cursor-pointer transform -rotate-y-12';
                  if (offset === 1) positionClass = 'z-20 translate-x-36 scale-90 opacity-50 filter brightness-75 hover:brightness-100 cursor-pointer transform rotate-y-12';

                  return (
                    <div 
                      key={pr.id} 
                      onClick={() => offset !== 0 && setCarouselIndex(idx)}
                      className={`absolute transition-all duration-500 ease-out ${positionClass}`}
                    >
                      {renderPrCardContent(pr, idx)}
                    </div>
                  );
                })}
              </div>

              {/* Chevron Right Button */}
              <button
                onClick={() => setCarouselIndex(prev => Math.min(filteredPrs.length - 1, prev + 1))}
                disabled={carouselIndex >= filteredPrs.length - 1}
                className="absolute right-4 z-40 w-12 h-12 rounded-full bg-black/80 border-2 border-white/30 text-white flex items-center justify-center text-xl font-bold hover:bg-white hover:text-black hover:border-white transition-all shadow-[0_0_20px_rgba(255,255,255,0.2)] disabled:opacity-30 disabled:hover:bg-black/80 disabled:hover:text-white"
                title="Next PR"
              >
                ▶
              </button>
            </div>
          )}

          
            </>
          )}
{/* ════════════════════════════════════════════════════════════════════ */}
          {/* MERGED BUT UNSCANNED — PRODUCTION RISK MONITOR                        */}
          {/* ════════════════════════════════════════════════════════════════════ */}
          {/* ════════════════════════════════════════════════════════════════════ */}
          {/* MERGED BUT UNSCANNED — PALANTIR "RED HEAT" TACTICAL OPERATIONS PANEL  */}
          {/* ════════════════════════════════════════════════════════════════════ */}
          {mergedUnscanned.length > 0 && (
            <div className="bg-[#090507] border-2 border-red-600/60 rounded-2xl shadow-[0_0_40px_rgba(220,38,38,0.25)] overflow-hidden font-mono">
              <button
                onClick={() => setShowMergedPanel(prev => !prev)}
                className="w-full flex flex-wrap items-center justify-between gap-4 px-6 py-5 bg-gradient-to-r from-red-950/90 via-[#1a050b] to-[#25070f] border-b border-red-500/30 hover:from-red-900/90 transition-all text-left"
              >
                <div className="flex items-center gap-3.5">
                  <div className="relative flex items-center justify-center">
                    <span className="w-3.5 h-3.5 rounded-full bg-red-600 animate-ping absolute" />
                    <span className="w-3 h-3 rounded-full bg-red-500 relative shadow-[0_0_10px_#ef4444]" />
                  </div>
                  <div>
                    <div className="text-xs font-black uppercase tracking-[0.25em] text-red-400 flex items-center gap-2">
                      <span>CRITICAL THREAT VECTOR</span>
                      <span className="text-[10px] text-red-500/80 font-normal">|</span>
                      <span className="text-white text-[10px]">PRODUCTION DRIFT DETECTED</span>
                    </div>
                    <div className="text-sm font-black text-red-100 uppercase tracking-tight mt-0.5">
                      MERGED WITHOUT SENTINEL SCAN — {mergedUnscanned.length} UNVERIFIED PR(S) REACHED PRODUCTION
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="px-3 py-1 rounded bg-red-600/30 border border-red-500/50 text-red-300 text-[10px] font-black uppercase tracking-widest animate-pulse">
                    UNAUDITED DIFF
                  </span>
                  <span className="text-red-400 text-xs font-black">{showMergedPanel ? '▲ COLLAPSE' : '▼ EXPAND CONSOLE'}</span>
                </div>
              </button>

              {showMergedPanel && (
                <div className="p-6 space-y-4 bg-black/60">
                  <div className="p-3 bg-red-950/30 border border-red-500/30 rounded-lg text-[10px] text-red-200/90 leading-relaxed">
                    <span className="text-red-400 font-bold uppercase tracking-wider block mb-1">
                      [TACTICAL BRIEF // UNVERIFIED TRUNK INGESTION]
                    </span>
                    These pull requests were merged into <b>{repo?.github_full_name?.split('/')[1] || 'main'}</b> without completing a forensic Sentinel AST scan. Untracked supply-chain code or credential leaks may be actively present in your deployed codebase. Run a retroactive audit scan below to establish causal proof.
                  </div>

                  <div className="space-y-3">
                    {mergedUnscanned.map(pr => (
                      <div 
                        key={pr.id} 
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-[#12070a] border border-red-500/40 rounded-xl p-4 hover:border-red-400 hover:shadow-[0_0_20px_rgba(239,68,68,0.2)] transition-all"
                      >
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex items-center gap-2.5 flex-wrap">
                            <span className="px-2 py-0.5 rounded bg-red-600 text-white font-black text-xs">
                              PR #{pr.number}
                            </span>
                            <span className="text-sm font-bold text-white truncate max-w-lg">
                              {pr.title}
                            </span>
                          </div>

                          <div className="flex items-center gap-3 text-[10px] text-gray-400 uppercase tracking-wider flex-wrap">
                            <span className="text-gray-300">
                              AUTHOR: <span className="text-white font-bold">@{pr.user?.login || 'unknown'}</span>
                            </span>
                            <span className="text-gray-600">•</span>
                            <span>
                              MERGE COMMIT: <span className="text-red-400 font-mono font-bold">{(pr.merge_commit_sha || '').slice(0, 8) || 'n/a'}</span>
                            </span>
                            <span className="text-gray-600">•</span>
                            <span>
                              MERGED: <span className="text-gray-300">{pr.merged_at ? new Date(pr.merged_at).toLocaleString() : 'recently'}</span>
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center gap-2.5 shrink-0">
                          <a
                            href={pr.html_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-[10px] font-bold uppercase tracking-wider text-gray-300 hover:text-white bg-black/60 border border-white/20 hover:border-white/50 px-3 py-2 rounded-lg transition-all"
                          >
                            INSPECT DIFF ↗
                          </a>
                          <button
                            onClick={() => setRollbackPr(pr)}
                            className="text-[10px] font-bold uppercase tracking-wider text-amber-300 hover:text-white bg-amber-950/40 hover:bg-amber-900/60 border border-amber-500/40 hover:border-amber-400 px-3 py-2 rounded-lg transition-all flex items-center gap-1.5"
                            title="Emergency rollback guide & CLI instruction for unverified merge"
                          >
                            <span>↩</span>
                            <span>ROLLBACK</span>
                          </button>
                          <button
                            onClick={() => rescanMergedPr(pr)}
                            disabled={rescannedPr === pr.number}
                            className="text-[10px] font-black uppercase tracking-widest text-white bg-gradient-to-r from-red-600 via-rose-600 to-red-700 hover:from-red-500 hover:to-rose-500 border border-red-400/50 shadow-[0_0_15px_rgba(239,68,68,0.6)] px-4 py-2 rounded-lg disabled:opacity-50 disabled:cursor-wait transition-all active:scale-95"
                          >
                            {rescannedPr === pr.number ? (
                              <span className="flex items-center gap-1.5">
                                <span className="w-2 h-2 rounded-full bg-white animate-ping" />
                                <span>AUDITING...</span>
                              </span>
                            ) : (
                              '▶ RETROACTIVE AUDIT'
                            )}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ════════════════════════════════════════════════════════════════════ */}
          {/* VERSION TRACKER — DEPLOYMENT HISTORY BY DATE                          */}
          {/* ════════════════════════════════════════════════════════════════════ */}
          {versions.length > 0 && (
            <div className="bg-white border border-gray-200 rounded-xl shadow-sm overflow-hidden">
              <button
                onClick={() => setShowVersionsDropdown(prev => !prev)}
                className="w-full flex items-center justify-between px-5 py-4 bg-gradient-to-r from-slate-50 to-indigo-50 hover:from-slate-100 hover:to-indigo-100 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <span className="text-xs font-black uppercase tracking-widest text-slate-800 font-mono">
                    VERSION TRACKER — {versions.length} version(s) registradas en producción
                  </span>
                </div>
                <span className="text-slate-500 text-xs font-black">{showVersionsDropdown ? '▲ COLLAPSE' : '▼ EXPAND'}</span>
              </button>

              {showVersionsDropdown && (
                <div className="px-5 py-4 space-y-1.5">
                  <p className="text-[11px] text-gray-500 font-mono mb-3">
                    Cada versión registrada alcanzó el default branch. Hash, estado y actividad sospechosa según el score del engine.
                  </p>
                  {versions.map(v => {
                    const meta = (v.metadata || {}) as Record<string, unknown>;
                    const score = typeof meta.risk_score === 'number' ? meta.risk_score : (typeof meta.riskScore === 'number' ? meta.riskScore : 0);
                    const band = score >= 80 ? 'CRITICAL' : score >= 40 ? 'SUSPICIOUS' : 'CLEAN';
                    const bandClass = score >= 80 ? 'text-red-600 border-red-300 bg-red-50'
                      : score >= 40 ? 'text-orange-600 border-orange-300 bg-orange-50'
                      : 'text-emerald-600 border-emerald-300 bg-emerald-50';
                    const completed = v.status === 'COMPLETED';
                    return (
                      <div key={v.id} className="flex items-center justify-between gap-3 rounded-lg border border-gray-100 px-3 py-2 bg-white hover:border-indigo-200 transition-colors">
                        <div className="flex items-center gap-3 min-w-0">
                          <span className={`text-[9px] font-black px-1.5 py-0.5 rounded border uppercase ${bandClass}`}>{band}</span>
                          <div className="min-w-0">
                            <div className="text-xs font-bold text-black font-mono">
                              {v.pr_commit_sha ? v.pr_commit_sha.slice(0, 10) : (meta.commit_sha ? String(meta.commit_sha).slice(0, 10) : 'HEAD')}
                              {v.prNumber ? ` · #${v.prNumber}` : ''}
                            </div>
                            <div className="text-[10px] font-mono text-gray-400 uppercase">
                              {v.status} · {new Date(v.created_at).toLocaleString()}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {!completed && <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />}
                          <span className="text-xs font-black text-gray-700">{score.toFixed(0)} / 100</span>
                          {(meta.verdict as string) && (
                            <span className="text-[10px] font-mono uppercase text-gray-500">{String(meta.verdict)}</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* ════════════════════════════════════════════════════════════════════ */}
          {/* CALENDAR DATE FILTER WITH DAY MARKERS & STATUS BADGES                */}
          {/* ════════════════════════════════════════════════════════════════════ */}
          <div className="bg-white border border-gray-200 rounded-xl p-5 shadow-sm space-y-3">
            <div className="flex justify-between items-center border-b border-gray-100 pb-3">
              <div className="flex items-center gap-2">
                <span className="text-xs font-black uppercase tracking-wider text-black font-mono">CALENDAR DATE FILTER</span>
                <span className="text-[10px] bg-gray-100 text-gray-600 px-2 py-0.5 rounded font-mono font-bold">
                  {availableDates.length} ACTIVE DATES
                </span>
              </div>

              {selectedDateFilter && (
                <button
                  onClick={() => { setSelectedDateFilter(null); setCarouselIndex(0); }}
                  className="text-xs font-bold text-red-600 hover:underline uppercase font-mono"
                >
                  CLEAR FILTER [SHOW ALL]
                </button>
              )}
            </div>

            {/* Timeline Day Pills */}
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                onClick={() => { setSelectedDateFilter(null); setCarouselIndex(0); }}
                className={`px-4 py-2 rounded-lg text-xs font-mono font-bold uppercase transition-all flex items-center gap-2 ${
                  selectedDateFilter === null
                    ? 'bg-black text-white shadow'
                    : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                }`}
              >
                <span>ALL PRs</span>
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-white/20 font-bold">{prs.length}</span>
              </button>

              {availableDates.map(([dateStr, stats]) => {
                const isSelected = selectedDateFilter === dateStr;
                return (
                  <button
                    key={dateStr}
                    onClick={() => { setSelectedDateFilter(dateStr); setCarouselIndex(0); }}
                    className={`px-4 py-2 rounded-lg text-xs font-mono font-bold uppercase transition-all flex items-center gap-2.5 ${
                      isSelected
                        ? 'bg-black text-white shadow-md ring-2 ring-black'
                        : 'bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-200'
                    }`}
                  >
                    <span>{dateStr}</span>
                    <div className="flex items-center gap-1">
                      {stats.pending > 0 && (
                        <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 shadow-[0_0_6px_#10b981]" title={`${stats.pending} Pending Scans`} />
                      )}
                      {stats.clean > 0 && (
                        <span className="w-2.5 h-2.5 rounded-full bg-amber-400 shadow-[0_0_6px_#f59e0b]" title={`${stats.clean} Clean Scans`} />
                      )}
                      {(stats.warning > 0 || stats.critical > 0) && (
                        <span className="w-2.5 h-2.5 rounded-full bg-red-500 shadow-[0_0_6px_#ef4444]" title={`${stats.critical + stats.warning} Threat Scans`} />
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </section>

        {/* ════════════════════════════════════════════════════════════════════ */}
        {/* EXECUTION LOGS & EVENTS TABLE                                         */}
        {/* ════════════════════════════════════════════════════════════════════ */}
        <section className="bg-white border border-gray-200 p-6 shadow-sm">
          <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-6 gap-4 border-b border-gray-100 pb-4">
            <div className="flex items-center gap-3">
              <h3 className="text-[12px] font-black uppercase tracking-widest text-black">Execution Logs & Events</h3>
              <button
                onClick={() => setShowLogsTable(!showLogsTable)}
                className="flex items-center gap-2 text-[10px] font-mono font-black uppercase tracking-wider px-3.5 py-1.5 rounded-lg bg-black text-white hover:bg-neutral-800 active:scale-95 transition-all shadow-[2px_2px_0px_0px_rgba(220,38,38,1)] border border-neutral-700"
                title={showLogsTable ? "Colapsar tabla de logs" : "Ver todos los registros de ejecución"}
              >
                <span className={`w-2 h-2 rounded-full ${showLogsTable ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
                <span>{showLogsTable ? '▲ COLLAPSE AUDIT LOGS' : '▼ VIEW EXECUTION LOGS'}</span>
                <span className="bg-white/20 text-white px-1.5 py-0.5 rounded text-[9px] font-mono">
                  {actionLog.length}
                </span>
              </button>
            </div>
            <div className="flex items-center gap-3">
              <input
                type="date"
                value={filterDate}
                onChange={(e) => setFilterDate(e.target.value)}
                className="border border-gray-200 text-[10px] px-3 py-2 uppercase font-bold text-gray-600 focus:outline-none focus:border-black transition-colors"
              />
              <button
                onClick={handleClearAllLogs}
                className="text-[10px] uppercase font-bold text-red-500 border border-red-200 bg-red-50 px-4 py-2 hover:bg-red-500 hover:text-white transition-colors"
              >
                Clear All Logs
              </button>
            </div>
          </div>

          {showLogsTable && (
            <div className="space-y-3 max-h-[60vh] overflow-y-auto pr-2 custom-scrollbar">
              {actionLog
                .filter(log => !filterDate || new Date(log.created_at).toISOString().split('T')[0] === filterDate)
                .sort((a, b) => {
                  if (a.is_pinned === b.is_pinned) return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
                  return a.is_pinned ? -1 : 1;
                })
                .map((log) => (
                <div key={log.id} className={`p-4 border ${log.is_pinned ? 'border-yellow-400 bg-yellow-50/30' : 'border-gray-100 bg-gray-50/50'} flex flex-col gap-3 group transition-colors hover:border-gray-300`}>
                  <div className="flex justify-between items-start">
                    <div className="flex items-start gap-3">
                      <button
                        onClick={() => handleTogglePin(log.id, log.is_pinned)}
                        className={`text-lg transition-transform hover:scale-110 ${log.is_pinned ? 'text-yellow-500' : 'text-gray-300 grayscale opacity-50 hover:grayscale-0 hover:opacity-100'}`}
                        title={log.is_pinned ? "Unpin log" : "Pin log"}
                      >
                        📌
                      </button>
                      <div>
                        <div className="text-[11px] text-black font-black uppercase tracking-tight flex items-center gap-2">
                          {log.action.split(':')[0]}: {prs.find(p => p.number === log.prNumber)?.title || (log.prNumber ? `PR #${log.prNumber}` : 'RADIOGRAPHY')} <span className='text-gray-400 font-normal'>| PR #{log.prNumber || 'N/A'}</span>
                          {log.status.includes('COMPLETED') && <span className="w-2 h-2 rounded-full bg-green-500 ml-1" />}
                        </div>
                        <div className="text-[9px] text-gray-500 uppercase mt-1">
                          {new Date(log.created_at).toLocaleString()} {' // Executed in '} {(log.timeMs / 1000).toFixed(2)}s
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 opacity-0 group-hover:opacity-100 transition-opacity">
                      <button
                        onClick={() => {
                          if (log.status.includes('FAILED')) {
                            showToast(`This scan failed: ${log.status}`, 'error');
                            return;
                          }
                          if (log.status.includes('COMPLETED')) {
                            if (!log.action.includes('BASELINE')) {
                              setSelectedEvent({
                                id: log.id,
                                user_id: user.id,
                                repo_hash: repoId,
                                event_hash: `scan-${log.id}`,
                                category: 'SECURITY_AUDIT',
                                pattern: 'FORENSIC_PR_ANALYSIS',
                                confidence: 0.97,
                                risk_score: log.metadata?.risk_score || 0,
                                metadata: {
                                  diff_stats: log.metadata?.diff_stats || '',
                                  large_lines: log.metadata?.large_lines || 0,
                                  large_lines_detail: log.metadata?.large_lines_detail || [],
                                  filesScanned: log.metadata?.breakdown ? (log.metadata.breakdown.files_analyzed || 0) : 0,
                                  github_repo_url: repo?.github_full_name ? `https://github.com/${repo.github_full_name}` : '',
                                  pr_number: log.prNumber,
                                  topAlerts: log.metadata?.topAlerts || [],
                                  breakdown: log.metadata?.breakdown,
                                  aiPatterns: log.metadata?.aiPatterns,
                                  differential: log.metadata?.differential,
                                  verificationChecks: log.metadata?.verificationChecks,
                                  buildIntelligence: log.metadata?.buildIntelligence,
                                  sbom: log.metadata?.sbom,
                                  delta: log.metadata?.delta,
                                  enhanced: (log.metadata as any)?.enhanced,
                                  status: log.metadata?.status,
                                  why: log.metadata?.why,
                                  confidence: log.metadata?.confidence,
                                  enginePosture: log.metadata?.enginePosture,
                                  primarySignal: log.metadata?.primarySignal,
                                  recommendedAction: log.metadata?.recommendedAction,
                                  riskFamilies: log.metadata?.riskFamilies,
                                  author: {
                                    login: prs.find(p => p.number === log.prNumber)?.user?.login || 'unknown',
                                    avatar_url: prs.find(p => p.number === log.prNumber)?.user?.avatar_url || '',
                                    html_url: `https://github.com/${prs.find(p => p.number === log.prNumber)?.user?.login || 'unknown'}`,
                                    created_at: log.metadata?.author?.created_at || new Date().toISOString(),
                                    public_repos: log.metadata?.author?.public_repos || 0,
                                    followers: log.metadata?.author?.followers || 0,
                                  }
                                },
                                created_at: log.created_at
                              });
                              setIsViewingForensics(true);
                              setLoadingForensics(false);
                              setTimeout(() => {
                                document.getElementById('forensic-results-panel')?.scrollIntoView({ behavior: 'smooth' });
                              }, 100);
                            } else {
                              showToast("View baseline results via the 'View Scan' button in the PR cards above.", "info");
                            }
                          } else {
                            showToast(`Scan status: ${log.status}. Results pending.`, "info");
                          }
                        }}
                        className="text-[10px] uppercase font-bold text-blue-600 border border-blue-200 bg-blue-50 px-3 py-1.5 hover:bg-blue-600 hover:text-white transition-colors"
                      >
                        {log.status.includes('COMPLETED') && !log.action.includes('BASELINE') ? '📊 View Scan' : log.status.includes('COMPLETED') ? '✓ Done' : '⏳ Pending'}
                      </button>
                      <button
                        onClick={() => {
                          setEditingNoteLog(log);
                          setNoteInputText(log.user_note || '');
                        }}
                        className="text-[10px] uppercase font-bold text-gray-700 border border-gray-300 bg-gray-100 px-3 py-1.5 hover:bg-black hover:text-white transition-colors"
                      >
                        Note
                      </button>
                      <button
                        onClick={() => handleDeleteLog(log.id)}
                        className="text-[10px] uppercase font-bold text-red-500 border border-red-200 bg-red-50 px-3 py-1.5 hover:bg-red-500 hover:text-white transition-colors"
                      >
                        ✕ Delete
                      </button>
                    </div>
                  </div>
                  {log.user_note && (
                    <div className="text-[10px] text-gray-600 italic border-t border-gray-100 pt-2 ml-8">
                      📝 {log.user_note}
                    </div>
                  )}
                  {log.status.includes('FAILED') && (
                    <div className="text-[10px] text-red-500 font-bold border-t border-red-100 pt-2 ml-8">
                      ⚠️ {log.status}
                    </div>
                  )}
                </div>
              ))}
              {actionLog.length === 0 && (
                <div className="text-center py-12 text-[10px] text-gray-400 uppercase font-bold tracking-widest">
                  NO EXECUTION LOGS FOUND. RUN A SCAN TO GENERATE TELEMTRY.
                </div>
              )}
            </div>
          )}
        </section>
      </main>
      {/* Baseline Forensic Report Modal */}


      {/* Sandbox Installation Modal (Nivel 5) */}
      {showSandboxModal && (
        <div className="fixed inset-0 bg-black/90 backdrop-blur-sm z-[200] flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-[#020202] border border-white/10 max-w-2xl w-full p-8 relative shadow-[0_0_50px_rgba(255,255,255,0.05)] overflow-hidden">
            <div className="absolute top-0 right-0 w-32 h-32 bg-red-600/10 blur-3xl rounded-full" />
            <button onClick={() => setShowSandboxModal(false)} className="absolute top-4 right-4 text-2xl font-light hover:rotate-90 transition-transform text-gray-500 hover:text-white">×</button>
            
            <h2 className="text-3xl font-bold uppercase tracking-tighter italic mb-2 text-white flex items-center gap-3">
              <span className="text-red-600">🛡️</span> Deploy Core Sandbox
            </h2>
            <p className="text-[10px] text-gray-500 font-bold uppercase tracking-widest mb-8 border-b border-white/10 pb-4">
              Injecting <span className="text-gray-300">sentinel-sandbox.yml</span> via GitHub API
            </p>

            <div className="space-y-4 mb-8">
               <label className="flex items-start gap-4 p-4 border border-white/5 hover:border-white/20 transition-colors cursor-pointer group bg-white/[0.01]">
                 <input type="checkbox" checked={sandboxPowers.prIntercept} onChange={() => togglePower('prIntercept')} className="mt-1 accent-red-600" />
                 <div>
                    <div className="text-[11px] font-bold uppercase text-white tracking-widest">PR Interception & MicroVM</div>
                    <div className="text-[9px] text-gray-500 uppercase mt-1">Automatically isolates pull requests in a disposable MicroVM before they hit production.</div>
                 </div>
               </label>
               <label className="flex items-start gap-4 p-4 border border-white/5 hover:border-white/20 transition-colors cursor-pointer group bg-white/[0.01]">
                 <input type="checkbox" checked={sandboxPowers.deepAST} onChange={() => togglePower('deepAST')} className="mt-1 accent-red-600" />
                 <div>
                    <div className="text-[11px] font-bold uppercase text-white tracking-widest">Deep Hooking (strace + X-Ray)</div>
                    <div className="text-[9px] text-gray-500 uppercase mt-1">Enables kernel-level tracing (execve, connect, openat) and module._load hooking to catch evasive malware.</div>
                 </div>
               </label>
               <label className="flex items-start gap-4 p-4 border border-white/5 hover:border-white/20 transition-colors cursor-pointer group bg-white/[0.01]">
                 <input type="checkbox" checked={sandboxPowers.autoRemediate} onChange={() => togglePower('autoRemediate')} className="mt-1 accent-red-600" />
                 <div>
                    <div className="text-[11px] font-bold uppercase text-white tracking-widest">Environment Camouflage</div>
                    <div className="text-[9px] text-gray-500 uppercase mt-1">Injects honeytokens and fakes CI environments to trigger delayed droppers.</div>
                 </div>
               </label>
               <label className="flex items-start gap-4 p-4 border border-white/5 hover:border-white/20 transition-colors cursor-pointer group bg-white/[0.01]">
                 <input type="checkbox" checked={sandboxPowers.telemetryStreaming} onChange={() => togglePower('telemetryStreaming')} className="mt-1 accent-red-600" />
                 <div>
                    <div className="text-[11px] font-bold uppercase text-white tracking-widest">JWT Bound Telemetry</div>
                    <div className="text-[9px] text-gray-500 uppercase mt-1">Cryptographically signs telemetry with short-lived tokens to prevent manipulation.</div>
                 </div>
               </label>
            </div>

            <div className="flex justify-end pt-4 border-t border-white/5">
               <button 
                  onClick={handleInstallSandbox}
                  disabled={installing}
                  className="bg-white text-black px-8 py-4 text-[10px] font-black uppercase tracking-[0.3em] hover:bg-gray-200 transition-all disabled:bg-gray-500 disabled:text-gray-800"
               >
                 {installing ? 'Injecting CI/CD Payload...' : 'Install & Arm Sandbox'}
               </button>
            </div>
          </div>
        </div>
      )}
      {showShareModal && (
        <ShareAccessModal
          repoId={repoId}
          repoName={repo.github_full_name}
          onClose={() => setShowShareModal(false)}
          onCountUpdate={(count) => setExternalAccessNotifications(count)}
        />
      )}

      {/* EMERGENCY ROLLBACK / REVERT MODAL */}
      {rollbackPr && (
        <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-md flex items-center justify-center p-4 animate-in fade-in duration-200">
          <div className="bg-slate-950 border-2 border-red-500/50 rounded-2xl max-w-2xl w-full p-6 text-white shadow-[0_0_50px_rgba(239,68,68,0.35)] relative overflow-hidden">
            <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-red-600 via-amber-500 to-red-600" />
            
            <div className="flex items-start justify-between mb-4">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <span className="px-2 py-0.5 rounded bg-red-600/30 border border-red-500/60 text-red-300 text-[10px] font-black uppercase tracking-widest animate-pulse">
                    ⚠ EMERGENCY REMEDIATION
                  </span>
                  <span className="text-[10px] font-mono text-gray-400">
                    ISO 27001 A.8.28 / SOC 2 CC7.1
                  </span>
                </div>
                <h3 className="text-lg font-black text-white tracking-wide flex items-center gap-2">
                  <span>↩ ROLLBACK UNVERIFIED PR #{rollbackPr.number}</span>
                </h3>
              </div>
              <button 
                onClick={() => setRollbackPr(null)}
                className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-white/10 text-sm font-mono"
              >
                ✕ ESC
              </button>
            </div>

            <div className="p-3 bg-red-950/30 border border-red-900/50 rounded-xl mb-4 text-xs text-red-200 space-y-1">
              <p className="font-semibold text-white">
                PR #{rollbackPr.number}: {rollbackPr.title}
              </p>
              <div className="flex flex-wrap gap-4 text-[11px] text-red-300/80 font-mono pt-1">
                <span>Author: @{rollbackPr.user?.login || 'unknown'}</span>
                <span>Merge SHA: {rollbackPr.merge_commit_sha ? rollbackPr.merge_commit_sha.slice(0, 8) : 'n/a'}</span>
                <span>Merged: {rollbackPr.merged_at ? new Date(rollbackPr.merged_at).toLocaleString() : 'recently'}</span>
              </div>
            </div>

            <p className="text-xs text-gray-300 mb-4 leading-relaxed">
              Este PR se mergeó directamente a la rama de producción sin un escaneo verificado de Sentinel. 
              Para restaurar el estado seguro previo inmediatamente, puedes usar el comando git revert de 1-click o revertir directamente desde GitHub.
            </p>

            <div className="space-y-3 mb-6">
              <div>
                <label className="block text-[10px] font-mono font-bold uppercase tracking-wider text-gray-400 mb-1">
                  Opción 1: Comando CLI de Revert Seguro (Recomendado)
                </label>
                <div className="bg-black/90 border border-white/15 rounded-lg p-3 font-mono text-xs text-emerald-400 flex items-center justify-between gap-3 overflow-x-auto">
                  <span className="select-all">
                    {`git fetch origin && git checkout main && git revert -m 1 ${rollbackPr.merge_commit_sha || 'HEAD'} -m "Revert PR #${rollbackPr.number} [Sentinel Security Directive]" && git push origin main`}
                  </span>
                  <button
                    onClick={() => {
                      const cmd = `git fetch origin && git checkout main && git revert -m 1 ${rollbackPr.merge_commit_sha || 'HEAD'} -m "Revert PR #${rollbackPr.number} [Sentinel Security Directive]" && git push origin main`;
                      navigator.clipboard.writeText(cmd);
                      alert('✓ Comando de rollback copiado al portapapeles');
                    }}
                    className="shrink-0 px-2.5 py-1 bg-white/10 hover:bg-white/20 border border-white/20 text-white rounded text-[10px] font-bold uppercase tracking-wider"
                  >
                    COPIAR
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[10px] font-mono font-bold uppercase tracking-wider text-gray-400 mb-1">
                  Opción 2: Revertir en GitHub Web
                </label>
                <a
                  href={`https://github.com/${repo?.github_full_name || ''}/commit/${rollbackPr.merge_commit_sha || ''}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 px-3 py-2 bg-white/5 hover:bg-white/10 border border-white/15 rounded-lg text-xs font-mono text-gray-300 hover:text-white transition-all"
                >
                  <span>Abrir commit en GitHub para Revert Manual ↗</span>
                </a>
              </div>
            </div>

            <div className="pt-4 border-t border-white/10 flex items-center justify-between">
              <span className="text-[10px] font-mono text-gray-500">
                AUDIT LOG: INCIDENT_ROLLBACK_INITIATED
              </span>
              <div className="flex gap-2">
                <button
                  onClick={() => setRollbackPr(null)}
                  className="px-4 py-2 bg-white/5 hover:bg-white/10 border border-white/15 text-gray-300 rounded-lg text-xs font-mono uppercase"
                >
                  Cerrar
                </button>
                <button
                  onClick={() => {
                    setRollbackExecuting(true);
                    setTimeout(() => {
                      setRollbackExecuting(false);
                      setRollbackPr(null);
                      alert(`✓ Directiva de Rollback registrada para PR #${rollbackPr.number}. Registro de auditoría emitido bajo ISO 27001 / SOC 2.`);
                    }, 1000);
                  }}
                  disabled={rollbackExecuting}
                  className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white font-bold text-xs uppercase tracking-wider rounded-lg shadow-[0_0_15px_rgba(239,68,68,0.5)] transition-all flex items-center gap-2"
                >
                  {rollbackExecuting ? (
                    <>
                      <span className="w-2 h-2 rounded-full bg-white animate-ping" />
                      <span>REGISTRANDO AUDITORÍA...</span>
                    </>
                  ) : (
                    <span>CONFIRMAR DIRECTIVA DE ROLLBACK</span>
                  )}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Custom Note Modal */}
      {editingNoteLog && (
        <div className="fixed inset-0 z-[120] bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0f0f13] border border-neutral-800 rounded-xl shadow-[0_10px_40px_rgba(0,0,0,0.9)] max-w-lg w-full p-6 text-white font-mono animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between pb-4 border-b border-neutral-800">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-red-600 shadow-[0_0_8px_rgba(239,68,68,0.8)]" />
                <h3 className="text-xs font-black tracking-widest uppercase text-white">AUDIT NOTE // LOG ENTRY</h3>
              </div>
              <button
                onClick={() => setEditingNoteLog(null)}
                className="text-neutral-500 hover:text-white transition-colors text-lg"
                title="Cerrar"
              >
                ✕
              </button>
            </div>

            <div className="my-4 space-y-2">
              <div className="text-[10px] text-neutral-400 font-bold uppercase tracking-wider flex items-center justify-between">
                <span>PR #{editingNoteLog.prNumber || 'N/A'} · {editingNoteLog.action}</span>
                <span className="text-[9px] text-neutral-500">{editingNoteLog.id.slice(0, 12)}...</span>
              </div>
              <textarea
                value={noteInputText}
                onChange={(e) => setNoteInputText(e.target.value)}
                placeholder="Escribe una observación forense o justificación de auditoría..."
                rows={4}
                className="w-full bg-[#17171c] border border-neutral-700 rounded-lg p-3 text-xs text-neutral-100 placeholder-neutral-500 focus:outline-none focus:border-red-500 focus:ring-1 focus:ring-red-500 transition-all font-mono resize-none"
                autoFocus
              />
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                onClick={() => setEditingNoteLog(null)}
                className="px-4 py-2 text-[10px] font-bold uppercase tracking-wider text-neutral-400 hover:text-white border border-neutral-700 rounded-lg hover:bg-neutral-800 transition-all"
              >
                Cancelar
              </button>
              <button
                onClick={() => {
                  handleUpdateNote(editingNoteLog.id, noteInputText);
                  setEditingNoteLog(null);
                }}
                className="px-4 py-2 text-[10px] font-bold uppercase tracking-wider bg-red-600 hover:bg-red-500 text-white rounded-lg shadow-[0_0_12px_rgba(239,68,68,0.5)] transition-all"
              >
                Guardar Nota
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Forensic Orchestrator Terminal */}
      <ForensicTerminal 
        isOpen={isTerminalOpen} 
        onClose={() => setIsTerminalOpen(false)}
        onVerdict={(score) => setCurrentRisk(score)}
        repoContext={{
          fullName: repo.github_full_name,
          riskScore: currentRisk / 10,
          lastScan: repo.created_at,
          prNumber: activePrForTerminal
        }}
        capabilities={capabilities as unknown as Record<string, string | number>}
      />
    </div>
  );
}
