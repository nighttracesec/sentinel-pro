'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { generateSBOM, type ManifestFiles, type SBOMResult } from '@/lib/scanner/sbom';

interface SBOMViewProps {
  repoFullName: string;
  providerToken?: string;
  prNumber?: number;
}

const MANIFEST_CANDIDATES = [
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'requirements.txt',
  'go.mod',
  'Cargo.toml',
];

export default function SBOMView({ repoFullName, providerToken, prNumber }: SBOMViewProps) {
  const [sbomResult, setSbomResult] = useState<SBOMResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [format, setFormat] = useState<'cyclonedx' | 'spdx'>('cyclonedx');

  const generate = useCallback(async () => {
    setLoading(true);
    setError(null);
    setSbomResult(null);

    const ref = prNumber ? `pull/${prNumber}/head` : 'master';
    const headers: Record<string, string> = {
      'User-Agent': 'Sentinel-Cloud-UI',
      'Accept': 'application/vnd.github.v3.raw',
    };
    if (providerToken) headers['Authorization'] = `Bearer ${providerToken}`;

    const manifestFiles: ManifestFiles = {};

    for (const candidate of MANIFEST_CANDIDATES) {
      try {
        const res = await fetch(
          `https://api.github.com/repos/${repoFullName}/contents/${candidate}?ref=${ref}`,
          { headers }
        );
        if (res.ok) {
          manifestFiles[candidate] = await res.text();
        }
      } catch {
        // best-effort fetch
      }
    }

    if (Object.keys(manifestFiles).length === 0) {
      setError('No manifest files found in this repository.');
      setLoading(false);
      return;
    }

    try {
      const result = generateSBOM(manifestFiles, repoFullName.split('/')[1] || repoFullName, undefined, format);
      setSbomResult(result);
    } catch (e) {
      setError(`SBOM generation failed: ${e instanceof Error ? e.message : 'Unknown error'}`);
    } finally {
      setLoading(false);
    }
  }, [repoFullName, providerToken, prNumber, format]);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) {
        generate();
      }
    });
    return () => {
      active = false;
    };
  }, [generate]);

  const parsedBom = React.useMemo(() => {
    if (!sbomResult || sbomResult.format !== 'cyclonedx') return null;
    try { return JSON.parse(sbomResult.content); } catch { return null; }
  }, [sbomResult]);

  const vulnerabilities = parsedBom?.vulnerabilities || [];

  return (
    <div className="space-y-4 font-mono">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-4">
        <div>
          <h3 className="text-xs font-black uppercase tracking-[0.2em] text-white">
            SOFTWARE BILL OF MATERIALS (SBOM) & DEPENDENCY INVENTORY
          </h3>
          <p className="text-[10px] text-gray-400 mt-0.5">Automated manifest parsing, CVE vulnerability correlation, and provenance licensing.</p>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as 'cyclonedx' | 'spdx')}
            className="bg-black border border-white/20 text-gray-200 text-[10px] p-2 focus:border-white/50 focus:outline-none uppercase font-bold rounded"
          >
            <option value="cyclonedx">CycloneDX 1.5 (OWASP)</option>
            <option value="spdx">SPDX 2.3 (Linux Foundation)</option>
          </select>
          <button
            onClick={generate}
            disabled={loading}
            className="text-[9px] font-bold uppercase tracking-widest border border-white/20 text-gray-300 px-3 py-2 hover:border-white/50 hover:text-white rounded transition-colors disabled:opacity-40"
          >
            {loading ? 'Generating...' : '⟳ Regenerate'}
          </button>
        </div>
      </div>

      {/* SBOM Standard Explanation Legend */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3 bg-white/[0.02] border border-white/10 rounded-lg text-[10px]">
        <div className="space-y-1">
          <span className="font-bold text-cyan-400 uppercase">CycloneDX 1.5 Standard</span>
          <p className="text-[9px] text-gray-400 leading-relaxed">
            OWASP standard tailored for application security and supply chain risk. Tracks components, direct/transitive dependency trees, and integrated VEX vulnerability telemetry.
          </p>
        </div>
        <div className="space-y-1">
          <span className="font-bold text-amber-400 uppercase">SPDX 2.3 / 2.5 Standard</span>
          <p className="text-[9px] text-gray-400 leading-relaxed">
            Linux Foundation standard (ISO/IEC 5962:2021) focused on open source licensing compliance, package provenance hashes, and cryptographic integrity verification.
          </p>
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-8">
          <div className="w-4 h-4 border-2 border-white/20 border-t-white rounded-full animate-spin" />
          <span className="text-[10px] text-gray-500 uppercase tracking-widest">Fetching manifest files & generating SBOM...</span>
        </div>
      )}

      {error && (
        <div className="border border-red-500/30 bg-red-500/5 p-4">
          <p className="text-[10px] text-red-400 font-bold uppercase tracking-widest">{error}</p>
        </div>
      )}

      {sbomResult && !loading && (
        <div className="space-y-4">
          {/* Stats Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="bg-white/[0.02] border border-white/5 p-4">
              <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-1">Format</div>
              <div className="text-white font-bold text-[11px] uppercase">{sbomResult.format === 'cyclonedx' ? 'CycloneDX 1.5' : 'SPDX 2.3'}</div>
            </div>
            <div className="bg-white/[0.02] border border-white/5 p-4">
              <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-1">Components</div>
              <div className="text-white font-bold text-[18px] tabular-nums">{sbomResult.components}</div>
            </div>
            <div className="bg-white/[0.02] border border-white/5 p-4">
              <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-1">Dependencies</div>
              <div className="text-white font-bold text-[18px] tabular-nums">{sbomResult.dependencies}</div>
            </div>
            <div className="bg-white/[0.02] border border-white/5 p-4">
              <div className="text-[8px] text-gray-500 uppercase font-bold tracking-widest mb-1">Vulnerabilities</div>
              <div className={`font-bold text-[18px] tabular-nums ${vulnerabilities.length > 0 ? 'text-red-500' : 'text-green-500'}`}>
                {vulnerabilities.length}
              </div>
            </div>
          </div>

          {/* Vulnerabilities List */}
          {vulnerabilities.length > 0 && (
            <div className="border border-red-500/20 bg-red-500/[0.03] rounded-sm overflow-hidden">
              <div className="px-4 py-3 border-b border-red-500/10 flex items-center gap-2">
                <span className="text-red-500 text-[10px]">⚠</span>
                <span className="text-[9px] font-black uppercase tracking-widest text-red-400">
                  {vulnerabilities.length} Known Vulnerabilit{vulnerabilities.length === 1 ? 'y' : 'ies'}
                </span>
              </div>
              <div className="divide-y divide-red-500/10">
                {vulnerabilities.map((vuln: Record<string, unknown>, i: number) => (
                  <div key={i} className="px-4 py-3 space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] text-red-400 font-bold">{vuln.id as string}</span>
                      {(vuln.ratings as Array<Record<string, unknown>> | undefined) && Array.isArray(vuln.ratings) && (vuln.ratings as Array<Record<string, unknown>>).map((r, ri) => (
                        <span
                          key={ri}
                          className={`text-[7px] font-black uppercase px-1.5 py-0.5 border rounded-sm ${
                            r.severity === 'CRITICAL' ? 'text-red-500 border-red-500/30 bg-red-500/10' :
                            r.severity === 'HIGH' ? 'text-orange-500 border-orange-500/30 bg-orange-500/10' :
                            r.severity === 'MEDIUM' ? 'text-yellow-500 border-yellow-500/30 bg-yellow-500/10' :
                            'text-green-500 border-green-500/30 bg-green-500/10'
                          }`}
                        >
                          {r.severity as string} {r.score as number}
                        </span>
                      ))}
                    </div>
                    <p className="text-[9px] text-gray-400">{vuln.description as string}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Component List */}
          {parsedBom?.components && parsedBom.components.length > 0 && (
            <div className="border border-white/5 rounded-sm overflow-hidden">
              <div className="px-4 py-3 border-b border-white/5 bg-white/[0.02]">
                <span className="text-[9px] font-black uppercase tracking-widest text-gray-400">
                  Components ({parsedBom.components.length})
                </span>
              </div>
              <div className="divide-y divide-white/10 max-h-80 overflow-y-auto custom-scrollbar">
                {parsedBom.components.map((comp: Record<string, unknown>, i: number) => (
                  <div key={i} className="px-4 py-2.5 flex items-center justify-between hover:bg-white/[0.04] transition-colors">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[10px] text-gray-200 font-bold truncate">{comp.name as string}</span>
                      <span className="text-[9px] text-gray-400 shrink-0">@ {comp.version as string}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {(() => {
                        const licArr = comp.licenses;
                        if (!Array.isArray(licArr) || licArr.length === 0) return null;
                        const first = licArr[0] as Record<string, unknown>;
                        const licObj = first?.license as Record<string, unknown> | undefined;
                        const licId = licObj?.id;
                        return licId ? (
                          <span className="text-[8px] text-cyan-400 bg-cyan-950/40 border border-cyan-500/30 px-1.5 py-0.5 rounded uppercase font-bold">{String(licId)}</span>
                        ) : null;
                      })()}
                      {(comp.purl as string | undefined) && (
                        <span className="text-[8px] text-gray-400 font-mono max-w-[160px] truncate" title={comp.purl as string}>
                          {comp.purl as string}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw SBOM Toggle */}
          <div>
            <button
              onClick={() => setShowRaw(!showRaw)}
              className="text-[9px] font-bold uppercase tracking-widest text-gray-400 hover:text-white transition-colors flex items-center gap-2"
            >
              {showRaw ? '▼' : '▶'} {showRaw ? 'Hide' : 'Show'} Raw {sbomResult.format === 'cyclonedx' ? 'CycloneDX 1.5 JSON' : 'SPDX Document'}
            </button>
            {showRaw && (
              <pre className="mt-2 bg-black/80 border border-white/10 p-5 text-[10px] text-emerald-400 font-mono overflow-y-auto max-h-[480px] whitespace-pre-wrap break-all leading-relaxed rounded-lg custom-scrollbar">
                {sbomResult.content}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
