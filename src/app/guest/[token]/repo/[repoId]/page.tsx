'use client';

import React, { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { createClient } from '@/utils/supabase/client';

interface AccessInfo {
  repo: { github_full_name: string | null };
  owner: string;
  requiresPassword: boolean;
}

interface ScanJob {
  id: string;
  user_id: string;
  repo_full_name: string;
  repo_hash: string;
  pr_number: number | null;
  status: string;
  created_at: string;
  metadata: {
    risk_score?: number;
    findings?: Array<{ type: string; severity: string; message: string }>;
    breakdown?: {
      secrets: number;
      injections: number;
      vulnerable_deps: number;
      files_analyzed: number;
    };
  };
}

export default function GuestRepoPage() {
  const params = useParams();
  const router = useRouter();
  const token = params.token as string;
  const repoId = params.repoId as string;
  const supabase = createClient();

  const [loading, setLoading] = useState(true);
  const [accessInfo, setAccessInfo] = useState<AccessInfo | null>(null);
  const [scanJobs, setScanJobs] = useState<ScanJob[]>([]);

  useEffect(() => {
    const init = async () => {
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) {
        router.push(`/guest/${token}`);
        return;
      }

      const cookies = document.cookie.split('; ').reduce<Record<string, string>>((acc, c) => {
        const [k, v] = c.split('=');
        acc[k] = v;
        return acc;
      }, {});
      if (!cookies.guest_token && !cookies['__Host-guest_token']) {
        router.push(`/guest/${token}`);
        return;
      }

      try {
        const res = await fetch(`/api/access/${token}`);
        if (!res.ok) {
          router.push(`/guest/${token}`);
          return;
        }
        const data: AccessInfo = await res.json();
        setAccessInfo(data);

        const jobsRes = await fetch(`/api/access/${token}/jobs`);
        if (jobsRes.ok) {
          const { jobs } = await jobsRes.json();
          if (Array.isArray(jobs)) setScanJobs(jobs);
        }
      } catch {
        router.push(`/guest/${token}`);
        return;
      } finally {
        setLoading(false);
      }
    };

    init();
  }, [token, repoId, supabase, router]);

  if (loading) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center font-mono uppercase tracking-[0.5em] text-[10px]">
        <div className="flex flex-col items-center gap-4">
          <div className="w-12 h-[2px] bg-black animate-pulse"></div>
          <span>Cargando_Vista_Compartida...</span>
        </div>
      </div>
    );
  }

  const repoName = accessInfo?.repo?.github_full_name ?? 'Repositorio';
  const ownerName = accessInfo?.owner ?? '';

  return (
    <div className="min-h-screen bg-white text-black font-mono p-8 selection:bg-black selection:text-white">
      <header className="border-b border-gray-100 pb-8 mb-12">
        <div className="flex justify-between items-start">
          <div>
            <div className="text-[10px] text-gray-400 font-bold uppercase tracking-widest mb-2">
              🔍 Vista Compartida
            </div>
            <h1 className="text-4xl font-bold tracking-tighter uppercase italic">{repoName}</h1>
            {ownerName && (
              <p className="text-[9px] text-gray-400 uppercase tracking-widest mt-2 font-bold">
                Compartido por {ownerName}
              </p>
            )}
            <div className="mt-3 inline-flex items-center gap-1.5 border border-gray-300 px-2.5 py-1 text-[8px] font-bold uppercase tracking-widest text-gray-500">
              👁️ Read-only access · Collaborator view
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-4xl mx-auto space-y-16">
        <section className="border border-black p-8">
          <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-400 mb-6">Información del Repositorio</h2>
          <div className="space-y-3 text-[11px]">
            <div className="flex justify-between border-b border-gray-100 pb-2">
              <span className="text-gray-400 uppercase tracking-widest font-bold">Nombre</span>
              <span className="font-bold uppercase tracking-tighter">{repoName.split('/')[1] || repoName}</span>
            </div>
            <div className="flex justify-between border-b border-gray-100 pb-2">
              <span className="text-gray-400 uppercase tracking-widest font-bold">Full Name</span>
              <span className="font-bold uppercase tracking-tighter">{repoName}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-400 uppercase tracking-widest font-bold">Owner ID</span>
              <span className="font-bold uppercase tracking-tighter text-[9px]">{ownerName}</span>
            </div>
          </div>
        </section>

        <section className="border border-black p-8">
          <h2 className="text-[10px] font-bold uppercase tracking-[0.3em] text-gray-400 mb-6">Escaneos Recientes</h2>
          {scanJobs.length === 0 ? (
            <p className="text-gray-300 text-[10px] uppercase tracking-widest font-bold text-center py-8">
              No hay escaneos disponibles.
            </p>
          ) : (
            <div className="space-y-4">
              {scanJobs.map((job) => (
                <div key={job.id} className="border border-gray-200 p-4">
                  <div className="flex justify-between items-start mb-2">
                    <div className="text-[10px] font-bold uppercase tracking-tighter">
                      PR #{job.pr_number || '—'}
                    </div>
                    <div className="text-[8px] text-gray-400 uppercase tracking-widest">
                      {new Date(job.created_at).toLocaleDateString('es-ES', {
                        year: 'numeric', month: 'short', day: 'numeric',
                      })}
                    </div>
                  </div>
                  <div className="flex gap-4 text-[9px] text-gray-500 uppercase tracking-widest font-bold">
                    <span>Estado: {job.status}</span>
                    {job.metadata?.risk_score !== undefined && (
                      <span>Riesgo: {job.metadata.risk_score}</span>
                    )}
                  </div>
                  {job.metadata?.breakdown && (
                    <div className="mt-2 flex gap-4 text-[8px] text-gray-400 uppercase tracking-widest">
                      <span>🔑 {job.metadata.breakdown.secrets}</span>
                      <span>💉 {job.metadata.breakdown.injections}</span>
                      <span>📦 {job.metadata.breakdown.vulnerable_deps}</span>
                      <span>📁 {job.metadata.breakdown.files_analyzed}</span>
                    </div>
                  )}
                  {job.metadata?.findings && job.metadata.findings.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-gray-100">
                      <div className="text-[8px] text-gray-400 uppercase tracking-widest font-bold mb-2">
                        Hallazgos ({job.metadata.findings.length})
                      </div>
                      <div className="space-y-1">
                        {job.metadata.findings.slice(0, 5).map((f, i) => (
                          <div key={i} className="text-[8px] flex gap-2">
                            <span className={
                              f.severity === 'CRITICAL' || f.severity === 'HIGH'
                                ? 'text-red-600'
                                : 'text-gray-500'
                            }>
                              [{f.severity}]
                            </span>
                            <span className="text-gray-600 truncate">{f.message}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </main>

      <footer className="mt-32 pt-8 border-t border-gray-100 text-[9px] text-gray-300 uppercase font-bold tracking-[0.4em] italic">
        Sentinel — Vista Compartida
      </footer>
    </div>
  );
}
