'use client';

interface EnhancedScanResult {
  scannedAt?: string;
  categories?: EnhancedCategory[];
  totalFindings?: number;
  totalCritical?: number;
  totalHigh?: number;
  totalMedium?: number;
  totalLow?: number;
  error?: string;
}

interface EnhancedCategory {
  category: string;
  label: string;
  findings: EnhancedFinding[];
  summary: { total: number; critical: number; high: number; medium: number; low: number };
}

interface EnhancedFinding {
  type: string;
  severity: string;
  message: string;
  _file?: string;
  line_number?: number;
  snippet?: string;
  impact?: string;
  remediation?: string;
  evidence?: string;
}

interface Props {
  data: EnhancedScanResult;
}

const CATEGORY_COLORS: Record<string, string> = {
  secretos: 'from-yellow-900/40 to-amber-900/20 border-yellow-700/30',
  ofuscacion: 'from-purple-900/40 to-violet-900/20 border-purple-700/30',
  workflow: 'from-cyan-900/40 to-sky-900/20 border-cyan-700/30',
  imports: 'from-orange-900/40 to-amber-900/20 border-orange-700/30',
  filesystem: 'from-blue-900/40 to-indigo-900/20 border-blue-700/30',
  lifecycle: 'from-red-900/40 to-rose-900/20 border-red-700/30',
};

const CATEGORY_ICONS: Record<string, string> = {
  secretos: 'KEY',
  ofuscacion: 'SCR',
  workflow: 'CI',
  imports: 'MOD',
  filesystem: 'FS',
  lifecycle: 'HOK',
};

function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    CRITICAL: 'bg-red-600/30 text-red-400 border-red-500/50',
    HIGH: 'bg-orange-600/30 text-orange-400 border-orange-500/50',
    MEDIUM: 'bg-yellow-600/30 text-yellow-400 border-yellow-500/50',
    LOW: 'bg-blue-600/30 text-blue-400 border-blue-500/50',
  };
  return (
    <span className={`text-[9px] font-bold px-2 py-0.5 rounded border ${colors[severity] || colors.LOW}`}>
      {severity}
    </span>
  );
}

function FindingRow({ finding }: { finding: EnhancedFinding }) {
  return (
    <div className="border border-white/5 rounded-lg p-3 bg-black/30 hover:bg-black/50 transition-colors space-y-2">
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[11px] font-bold text-white uppercase tracking-wider">
              {finding.type.replace(/^ENHANCED_/, '')}
            </span>
            <SeverityBadge severity={finding.severity} />
          </div>
          <p className="text-[10px] text-gray-400 mt-1 leading-relaxed">
            {finding.message}
          </p>
        </div>
      </div>

      {finding.snippet && (
        <div className="bg-black/60 border border-white/5 rounded p-2">
          <code className="text-[9px] font-mono text-gray-500 break-all">
            {finding.snippet}
          </code>
        </div>
      )}

      <div className="grid grid-cols-2 gap-2 text-[9px]">
        {finding._file && (
          <div className="text-gray-500">
            <span className="text-gray-600 uppercase tracking-wider mr-1">FILE:</span>
            {finding._file}
            {finding.line_number != null && <span> :{finding.line_number}</span>}
          </div>
        )}
        {finding.evidence && (
          <div className="text-gray-500">
            <span className="text-gray-600 uppercase tracking-wider mr-1">MATCH:</span>
            <code className="text-gray-400">{finding.evidence}</code>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[9px] pt-1 border-t border-white/5">
        {finding.impact && (
          <div>
            <span className="text-gray-600 uppercase tracking-wider">IMPACTO:</span>
            <p className="text-gray-400 mt-0.5">{finding.impact}</p>
          </div>
        )}
        {finding.remediation && (
          <div>
            <span className="text-gray-600 uppercase tracking-wider">REMEDIACION:</span>
            <p className="text-gray-400 mt-0.5">{finding.remediation}</p>
          </div>
        )}
      </div>
    </div>
  );
}

export default function EnhancedDetectionPanel({ data }: Props) {
  if (data.error) {
    return (
      <div className="p-4 bg-red-900/20 border border-red-700/30 rounded-xl">
        <p className="text-xs text-red-400">{data.error}</p>
      </div>
    );
  }

  const categories = data.categories || [];

  return (
    <div className="space-y-6">
      {/* Summary bar */}
      <div className="flex flex-wrap items-center gap-3 p-3 bg-white/[0.02] border border-white/10 rounded-xl">
        <span className="text-[10px] text-gray-400 uppercase tracking-wider font-bold">Hallazgos mejorados:</span>
        <div className="flex gap-2 text-[10px] font-mono">
          <span className="text-red-400 font-bold">{data.totalCritical || 0} CRITICOS</span>
          <span className="text-orange-400 font-bold">{data.totalHigh || 0} ALTOS</span>
          <span className="text-yellow-400 font-bold">{data.totalMedium || 0} MEDIOS</span>
          <span className="text-blue-400 font-bold">{data.totalLow || 0} BAJOS</span>
        </div>
        <span className="text-[10px] text-gray-500 ml-auto">Total: {data.totalFindings || 0}</span>
      </div>

      {/* Clean Explanatory Empty State */}
      {categories.length === 0 && (
        <div className="p-6 bg-black/40 border border-white/10 rounded-xl space-y-4 font-mono">
          <div className="flex items-center gap-3 p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg">
            <span className="text-[10px] font-black uppercase tracking-widest px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
              ZERO THREATS
            </span>
            <div className="text-xs font-bold text-emerald-400 uppercase tracking-wider">
              No Enhanced Vulnerability Patterns Detected
            </div>
          </div>

          <p className="text-[10px] text-gray-400 leading-relaxed">
            The PR delta was checked against Sentinel&apos;s 6 deep-tier heuristic analyzers. All target files and workflows passed inspection:
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2.5 text-[9px]">
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">1. SECRETS & KEY EXPOSURE</div>
              <div className="text-gray-500">High-entropy tokens, private certificates & cloud keys.</div>
            </div>
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">2. OBFUSCATION & PACKERS</div>
              <div className="text-gray-500">Charcode arrays, hex escapes & disguised eval traps.</div>
            </div>
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">3. CI/CD WORKFLOWS</div>
              <div className="text-gray-500">Action injection, PR target triggers & runner escalation.</div>
            </div>
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">4. DEPENDENCY & IMPORTS</div>
              <div className="text-gray-500">Typosquatting homoglyphs & scoped registry bypass.</div>
            </div>
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">5. FILESYSTEM & DROP</div>
              <div className="text-gray-500">Path traversal, hidden payloads & binary executables.</div>
            </div>
            <div className="p-2.5 bg-white/[0.02] border border-white/5 rounded">
              <div className="font-bold text-gray-200 uppercase mb-1">6. LIFECYCLE SCRIPTS</div>
              <div className="text-gray-500">Pre/postinstall execution hooks & transitive tampering.</div>
            </div>
          </div>
        </div>
      )}

      {/* Categories */}
      {categories.map((cat) => {
        if (cat.findings.length === 0) return null;
        const color = CATEGORY_COLORS[cat.category] || 'from-gray-900/40 to-gray-800/20 border-gray-700/30';
        const icon = CATEGORY_ICONS[cat.category] || '??';

        return (
          <div key={cat.category} className={`bg-gradient-to-br ${color} border rounded-xl overflow-hidden`}>
            {/* Category header */}
            <div className="px-4 py-3 border-b border-white/10 flex items-center justify-between bg-black/20">
              <div className="flex items-center gap-2">
                <span className="text-[9px] font-bold text-white bg-white/10 px-2 py-1 rounded">{icon}</span>
                <span className="text-xs font-bold text-white uppercase tracking-wider">{cat.label}</span>
              </div>
              <div className="flex items-center gap-2 text-[9px] font-mono">
                {cat.summary.critical > 0 && <span className="text-red-400">{cat.summary.critical} C</span>}
                {cat.summary.high > 0 && <span className="text-orange-400">{cat.summary.high} H</span>}
                {cat.summary.medium > 0 && <span className="text-yellow-400">{cat.summary.medium} M</span>}
                <span className="text-gray-500">Total: {cat.summary.total}</span>
              </div>
            </div>

            {/* Findings list */}
            <div className="p-3 space-y-2">
              {cat.findings.map((f, i) => (
                <FindingRow key={`${f.type}-${f._file}-${f.line_number}-${i}`} finding={f} />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
