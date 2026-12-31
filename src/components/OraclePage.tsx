'use client';

import React from 'react';
import Link from 'next/link';
import Image from 'next/image';

/* ───────── helper components ───────── */

function CodeBlock({ lines }: { lines: string[] }) {
  return (
    <div className="bg-black/60 text-gray-900 p-5 border border-gray-200 select-all overflow-x-auto">
      <pre className="text-xs font-mono leading-relaxed whitespace-pre m-0">
        {lines.map((line, i) => (
          <React.Fragment key={i}>{line}{'\n'}</React.Fragment>
        ))}
      </pre>
    </div>
  );
}

function NoteBox({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={`border-l-4 border-orange-600/50 bg-orange-950/20 p-4 text-xs text-gray-600 leading-relaxed ${className}`}>
      {children}
    </div>
  );
}

function AttackerEntry({ name, description }: { name: string; description: string }) {
  return (
    <div className="border border-gray-200 bg-gray-50 p-4">
      <div className="text-xs font-bold uppercase tracking-wider text-orange-500 mb-1">{name}</div>
      <div className="text-xs text-gray-600 leading-relaxed">{description}</div>
    </div>
  );
}

function SpecTable({ rows }: { rows: { label: string; value: string }[] }) {
  return (
    <div className="overflow-hidden border border-gray-300 divide-y divide-gray-200">
      {rows.map((r, i) => (
        <div key={i} className="grid grid-cols-1 gap-1 px-4 py-3 text-xs sm:grid-cols-[14rem_minmax(0,1fr)] sm:gap-4 sm:px-5">
          <span className="min-w-0 break-words font-mono text-gray-500">{r.label}</span>
          <span className="min-w-0 break-words font-mono text-gray-800">{r.value}</span>
        </div>
      ))}
    </div>
  );
}

/* ───────── section: architecture diagram ───────── */

function DeviceCard({ name, role, color, children }: { name: string; role: string; color: string; children: React.ReactNode }) {
  const borderColors: Record<string, string> = { gray: 'border-gray-600', blue: 'border-blue-500', orange: 'border-orange-500' };
  const bgHeaders: Record<string, string> = { gray: 'bg-gray-800/50', blue: 'bg-blue-950/30', orange: 'bg-orange-950/30' };
  return (
    <div className={`border-t-4 ${borderColors[color]} bg-gray-900 border-x border-b border-gray-200`}>
      <div className={`px-4 py-3 ${bgHeaders[color]}`}>
        <div className="text-xs font-bold uppercase tracking-wider text-black">{name}</div>
        <div className="text-[10px] font-mono text-gray-500">{role}</div>
      </div>
      <div className="px-4 py-3 text-xs text-gray-600 leading-relaxed space-y-1">
        {children}
      </div>
    </div>
  );
}

function ArchitectureDiagram() {
  return (
    <div className="bg-white border-2 border-black p-6 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.1)]">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-stretch">
        <DeviceCard name="Workstation" role="untrusted" color="gray">
          <div>Browser dashboard</div>
          <div>Polls oracle via Tailscale</div>
          <div>Displays QR challenges</div>
          <div className="text-gray-600 text-[10px] pt-1 border-t border-gray-200 mt-1">No merge credentials</div>
        </DeviceCard>

        <div className="hidden md:flex items-center justify-center gap-2">
          <div className="flex flex-col items-center text-gray-600">
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M17 8l4 4m0 0l-4 4m4-4H3" /></svg>
            <span className="text-[9px] font-mono mt-0.5">HTTPS</span>
          </div>
          <span className="text-gray-700 text-2xl font-thin">|</span>
          <div className="flex flex-col items-center text-orange-500">
            <span className="text-[9px] font-mono">QR</span>
            <span className="text-2xl font-mono leading-none">&#8652;</span>
          </div>
        </div>

        <DeviceCard name="Phone" role="identity proof" color="blue">
          <div>WebAuthn passkey</div>
          <div>Biometric authentication</div>
          <div>Scans QR via camera</div>
          <div className="text-gray-600 text-[10px] pt-1 border-t border-gray-200 mt-1">No GitHub access</div>
        </DeviceCard>

        <div className="hidden md:flex items-center justify-center">
          <div className="flex flex-col items-center text-gray-600">
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M17 8l4 4m0 0l-4 4m4-4H3" /></svg>
            <span className="text-[9px] font-mono mt-0.5">HTTPS</span>
          </div>
        </div>

        <DeviceCard name="Oracle Server" role="trusted authority" color="orange">
          <div>HMAC challenge generation</div>
          <div>WebAuthn assertion verification</div>
          <div>GitHub merge API execution</div>
          <div className="text-gray-600 text-[10px] pt-1 border-t border-gray-200 mt-1">Holds merge credentials (PAT or GitHub App installation token)</div>
        </DeviceCard>
      </div>

      <div className="mt-6 flex items-center justify-center gap-2 text-[10px] font-mono text-gray-600 border-t border-gray-200 pt-4">
        <svg className="w-3.5 h-3.5 text-gray-600" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" /></svg>
        <span>ALL TRAFFIC VIA TAILSCALE MESH &mdash; WireGuard encrypted, zero-trust, no public ports by default</span>
      </div>
    </div>
  );
}

/* ───────── section: flow timeline ───────── */

function FlowTimeline() {
  const steps = [
    { n: 1, device: 'WS', text: 'Open dashboard on workstation browser' },
    { n: 2, device: 'OR', text: 'Poll GitHub for open PRs that passed CI' },
    { n: 3, device: 'OR', text: 'Generate HMAC-SHA256 challenge (120s TTL, bound to PR)' },
    { n: 4, device: 'OR', text: 'Store challenge in SQLite database' },
    { n: 5, device: 'OR', text: 'Return QR payload to workstation dashboard' },
    { n: 6, device: 'WS', text: 'Display QR code on workstation screen' },
    { n: 7, device: 'PH', text: 'Scan QR with phone camera' },
    { n: 8, device: 'PH', text: 'Parse challenge payload from QR' },
    { n: 9, device: 'PH', text: 'WebAuthn biometric prompt on phone' },
    { n: 10, device: 'PH', text: 'Sign assertion with passkey private key' },
    { n: 11, device: 'PH', text: 'POST signed assertion to /api/authorize' },
    { n: 12, device: 'OR', text: 'Verify HMAC signature integrity on challenge' },
    { n: 13, device: 'OR', text: 'Verify WebAuthn assertion validity' },
    { n: 14, device: 'OR', text: 'Verify PR number matches challenge binding' },
    { n: 15, device: 'OR', text: 'Mark challenge as consumed (atomic)' },
    { n: 16, device: 'OR', text: 'Call GitHub merge API with PAT' },
    { n: 17, device: 'OR', text: 'Return merge result to workstation dashboard' },
  ];
  const dot: Record<string, string> = {
    WS: 'bg-gray-500',
    OR: 'bg-orange-500',
    PH: 'bg-blue-500',
  };
  const label: Record<string, string> = {
    WS: 'Workstation',
    OR: 'Oracle',
    PH: 'Phone',
  };
  return (
    <div className="bg-white border border-gray-300">
      <div className="px-5 py-3 border-b border-gray-200 flex items-center gap-4 text-[10px] text-gray-600 font-mono">
        <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-orange-500" /> Oracle</span>
        <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-blue-500" /> Phone</span>
        <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-gray-500" /> Workstation</span>
      </div>
      <div className="divide-y divide-gray-800/50 px-5 py-2">
        {steps.map((s) => (
          <div key={s.n} className="flex items-center gap-4 py-2 text-xs font-mono">
            <span className="text-gray-700 w-5 shrink-0 text-right">{s.n}</span>
            <span className={`flex items-center gap-1.5 text-${s.device === 'WS' ? 'gray' : s.device === 'OR' ? 'orange' : 'blue'}-400 w-24 shrink-0`}>
              <span className={`w-1.5 h-1.5 rounded-full ${dot[s.device]}`} />
              <span className="text-[10px] uppercase tracking-wider">{label[s.device]}</span>
            </span>
            <span className="text-gray-600">{s.text}</span>
          </div>
        ))}
      </div>
      <div className="flex items-center justify-center gap-4 text-[10px] text-gray-600 font-mono border-t border-gray-200 px-5 py-3 bg-gray-50">
        <span>Round trip: ~10-20s</span>
        <span className="text-gray-700">|</span>
        <span>Critical window: 40s</span>
        <span className="text-gray-700">|</span>
        <span>Challenge TTL: 120s</span>
      </div>
    </div>
  );
}

/* ───────── section: network topology ───────── */

function NetworkTopology() {
  return (
    <div className="bg-white border border-gray-300 p-5">
      <div className="border-2 border-dashed border-gray-700 p-5 rounded">
        <div className="text-center text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-4">
          Tailscale Tailnet &mdash; 100.x.y.z / WireGuard Mesh
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {[
            { name: 'Workstation', ip: '100.1.2.3', inbound: 'OFF', service: 'dashboard (browser)', color: 'bg-gray-500' },
            { name: 'Phone', ip: '100.1.2.4', inbound: 'OFF', service: 'webauthn (browser)', color: 'bg-blue-500' },
            { name: 'Oracle', ip: '100.1.2.5', inbound: '3443 (HTTPS)', service: 'oracle API (node)', color: 'bg-orange-500' },
          ].map((d) => (
            <div key={d.name} className="bg-white border border-gray-300 p-3">
              <div className="flex items-center gap-2 mb-2">
                <div className={`w-2 h-2 rounded-full ${d.color}`} />
                <span className="text-xs font-bold uppercase tracking-wider text-gray-900">{d.name}</span>
              </div>
              <div className="text-[10px] font-mono text-gray-500 space-y-0.5">
                <div>{d.ip}</div>
                <div>inbound: {d.inbound}</div>
                <div>service: {d.service}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex justify-center my-3">
        <div className="flex flex-col items-center text-gray-600">
          <span className="text-[10px] font-mono">outbound HTTPS only</span>
          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 14l-7 7m0 0l-7-7m7 7V3" /></svg>
        </div>
      </div>

      <div className="border-2 border-dashed border-gray-700 p-4 rounded">
        <div className="text-center text-[10px] font-mono text-gray-500 uppercase tracking-widest mb-3">
          Public Internet
        </div>
        <div className="flex flex-wrap gap-4 justify-center">
          {[
            { name: 'GitHub API', addr: 'api.github.com:443', note: 'oracle only (outbound)' },
            { name: 'NTP', addr: 'pool.ntp.org:123', note: 'all devices (clock sync)' },
          ].map((s) => (
            <div key={s.name} className="border border-gray-200 px-4 py-2 bg-gray-950">
              <div className="text-xs font-bold text-gray-900">{s.name}</div>
              <div className="text-[10px] font-mono text-gray-500">{s.addr}</div>
              <div className="text-[9px] text-gray-600">{s.note}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ───────── main page ───────── */

export default function OraclePage() {
  return (
    <main className="bg-white text-black min-h-screen font-mono selection:bg-black selection:text-black">
      {/* nav */}
      <nav className="flex justify-between items-center p-8 border-b border-gray-100 sticky top-0 bg-white/80 backdrop-blur-md z-50">
        <div className="flex items-center gap-4">
          <Link href="/" className="flex items-center gap-4">
            <Image 
              src="/brand/logo.png" 
              alt="Sentinel Logo" 
              width={40} 
              height={40} 
              className="object-contain mix-blend-multiply" 
            />
            <div className="text-xl font-bold tracking-tighter uppercase">SENTINEL</div>
          </Link>
          <span className="hidden sm:inline-block border border-gray-300 text-gray-700 text-[9px] font-bold px-2 py-0.5 uppercase tracking-widest">
            Oracle
          </span>
        </div>

        <div className="hidden md:flex gap-12 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/sentinel-cloud" className="hover:line-through transition-all">Cloud</Link>
          <Link href="/cli" className="hover:line-through transition-all">CLI</Link>
          <Link href="/sentinel-audit" className="hover:line-through transition-all">Audit</Link>
          <Link href="/sentinel-oracle" className="text-orange-600 font-black hover:line-through transition-all">Oracle</Link>
          <a href="#architecture" className="hover:line-through transition-all">Arquitectura</a>
          <a href="#agent-skills" className="hover:line-through transition-all">Skills</a>
          <a href="#quick-start" className="hover:line-through transition-all">Instalación</a>
          <a 
            href="https://github.com/javier20dev25/sentinel-oracle" 
            target="_blank" 
            rel="noopener noreferrer" 
            className="bg-black text-white px-6 py-2 hover:bg-gray-800 transition-all text-[10px] uppercase font-bold tracking-widest"
          >
            GitHub Repo →
          </a>
        </div>
      </nav>

      <div className="mx-auto max-w-6xl px-5 py-12 sm:px-8 sm:py-20">

        {/* hero */}
        <div className="relative mb-16 overflow-hidden rounded-3xl border border-gray-200 bg-gray-50 border-2 border-black p-7 sm:p-12">
          <div aria-hidden="true" className="pointer-events-none absolute -right-20 -top-28 h-96 w-96 rounded-full bg-orange-500/10 blur-3xl" />
          <div className="relative grid gap-12 lg:grid-cols-[1.1fr_.9fr] lg:items-center">
            <div>
              <div className="flex flex-wrap items-center gap-3 mb-6">
                <span className="inline-block border border-orange-600/50 bg-orange-500/[.06] text-orange-300 text-[10px] font-bold px-3 py-1.5 uppercase tracking-[0.2em]">Merge authorization · PR intelligence</span>
                <span className="rounded-full border border-gray-200 px-3 py-1.5 text-[10px] font-semibold text-gray-800">Descarga gratuita · BUSL-1.1</span>
              </div>
              <h1 className="max-w-3xl text-4xl font-semibold leading-[1.02] tracking-[-.05em] sm:text-6xl">
                Separa la revisión del permiso para fusionar.
              </h1>
              <p className="mt-6 max-w-2xl text-sm leading-7 text-gray-800 sm:text-base">
                Sentinel Oracle mantiene las credenciales de merge en un servidor dedicado. La workstation muestra la cola; el teléfono firma una aprobación WebAuthn; Oracle valida el desafío y solicita el merge a GitHub.
              </p>
              <p className="mt-3 max-w-2xl text-xs leading-6 text-gray-500">La separación reduce la exposición de credenciales en la máquina de desarrollo. Configura protección de ramas para impedir rutas de merge que no pasen por Oracle.</p>
              <div className="mt-8 flex flex-wrap gap-3">
            <a
              href="https://github.com/javier20dev25/sentinel-oracle"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 bg-orange-600 text-white px-8 py-3.5 font-bold uppercase text-xs tracking-widest hover:bg-orange-500 transition-all"
            >
              <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 16 16"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" /></svg>
                  Leer documentación y código <span aria-hidden="true">↗</span>
            </a>
            <a
              href="https://github.com/javier20dev25/sentinel-oracle/blob/main/LICENSE"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 border border-gray-700 text-gray-800 px-8 py-3.5 font-bold uppercase text-xs tracking-widest hover:border-orange-600 hover:text-orange-400 transition-all"
            >
                  Descargar gratis · BUSL-1.1
            </a>
                <a href="#architecture" className="inline-flex items-center rounded-lg border border-gray-700 px-5 py-3.5 text-xs font-semibold text-gray-900 transition hover:border-orange-500/50 hover:text-orange-200">Ver el flujo de autorización</a>
              </div>
            </div>
            <div className="rounded-2xl border border-gray-200 bg-gray-50 border border-gray-200 p-5 sm:p-6">
              <div className="flex items-center justify-between border-b border-gray-200 pb-4"><div><p className="text-[9px] font-mono uppercase tracking-[.2em] text-gray-500">Flujo de aprobación</p><p className="mt-1 text-sm font-semibold text-black">Tres dispositivos · una autorización</p></div><span className="rounded-full border border-orange-300/20 bg-orange-300/[.07] px-2.5 py-1 text-[9px] font-mono text-orange-200">BOUND TO PR</span></div>
              <div className="mt-4 space-y-3">
                {[
                  ['01', 'Workstation', 'Presenta la PR y el desafío QR. No conserva credenciales de merge.', 'border-gray-600 text-gray-800'],
                  ['02', 'Teléfono', 'Autentica a la persona con una passkey WebAuthn y firma el desafío.', 'border-blue-400/60 text-blue-200'],
                  ['03', 'Oracle', 'Verifica firma, PR y consumo único; después llama al merge API de GitHub.', 'border-orange-400/60 text-orange-200'],
                ].map(([step, name, detail, tone]) => <div key={step} className={`rounded-xl border-l-2 bg-white/[.025] p-4 ${tone}`}><div className="flex items-baseline gap-2"><span className="font-mono text-[9px] opacity-60">{step}</span><h2 className="text-xs font-bold uppercase tracking-wide">{name}</h2></div><p className="mt-2 text-[11px] leading-5 text-gray-600">{detail}</p></div>)}
              </div>
              <p className="mt-4 border-t border-gray-200 pt-4 text-[10px] leading-5 text-gray-500">Los análisis de PR aportan contexto para revisar. No aprueban ni sustituyen el paso WebAuthn.</p>
            </div>
          </div>
        </div>

        <div className="mb-20 grid gap-4 md:grid-cols-3">
          {[
            ['Autorizar', 'Una passkey WebAuthn aprueba el desafío ligado a la PR; Oracle verifica y ejecuta el merge con sus credenciales.'],
            ['Analizar', 'Reglas e inteligencia de PR muestran señales sobre cambios, dependencias, secretos, permisos y CI.'],
            ['Asistir', 'MCP y endpoints de skills exponen contexto estructurado para agentes configurados.'],
          ].map(([title, detail], index) => <article key={title} className="rounded-2xl border border-gray-200 bg-gray-50 border-gray-200 p-5"><span className="font-mono text-[10px] text-orange-300">0{index + 1}</span><h2 className="mt-5 text-sm font-semibold text-black">{title}</h2><p className="mt-2 text-xs leading-5 text-gray-600">{detail}</p></article>)}
        </div>
        <div className="-mt-12 mb-20 flex flex-col gap-4 rounded-2xl border border-violet-300/15 bg-violet-300/[.035] p-5 sm:flex-row sm:items-center sm:justify-between sm:p-6">
          <div><p className="text-xs font-semibold text-violet-100">¿Hace falta una revisión más amplia?</p><p className="mt-1 max-w-3xl text-xs leading-5 text-gray-600">Si una PR presenta señales de riesgo y Sentinel Audit está instalado y configurado, Oracle puede abrir un workbench separado para revisar cobertura y evidencia. Audit no cambia el resultado del scan de Oracle ni autoriza el merge.</p></div>
          <Link href="/sentinel-audit" className="shrink-0 text-xs font-semibold text-violet-200 underline underline-offset-4 hover:text-black">Conocer Sentinel Audit ↗</Link>
        </div>

        {/* 1. Abstract */}
        <section id="overview" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">01</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">Abstract</h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4">
            <p>
              Sentinel Oracle addresses a fundamental weakness in software supply chain security:
              the conflation of development capability with deployment authority. In conventional
              CI/CD pipelines, the same workstation used to write, build, and test code also holds
              the credentials (SSH keys, API tokens, GitHub personal access tokens) to merge pull
              requests and deploy to production. This creates a single point of compromise: any
              vulnerability that grants remote code execution on a developer workstation&mdash;a
              malicious npm package, a compromised VS Code extension, a phishing attack&mdash;gives
              the attacker full merge and deploy authority.
            </p>
            <p>
              Sentinel Oracle separates these privileges across three physically independent devices
              connected via a zero-trust mesh network (Tailscale/WireGuard). The workstation
              displays merge authorization requests. The oracle server executes merge operations
              using credentials it holds exclusively. The phone provides biometric identity
              verification via WebAuthn. The workstation cannot authorize a merge by itself. The Oracle server remains the trusted authority that holds merge credentials, so compromise of that host still puts merge authority at risk.
            </p>
            <p>
              Beyond physical isolation, Sentinel Oracle functions as an AI-powered security
              intelligence engine. It bridges local coding environments with autonomous agents via the
              Model Context Protocol (MCP), providing real-time pre-commit SAST analysis, SecuriGit commit
              forensics, lockfile integrity audits, and multi-provider LLM support (including air-gapped local
              models via Ollama) without ever exposing deployment credentials to untrusted environments.
            </p>
            <p>
              The protocol uses HMAC-SHA256 challenge-response with cryptographic binding to
              specific pull request identifiers, one-time challenge consumption, a 120-second TTL
              (configurable via challengeTtlMs), and a global emergency lockdown mechanism. The system has no cloud dependency, exposes
              no public ports by default, and operates entirely within the operator&apos;s local network or
              tailnet (Tailscale Funnel can optionally expose a public HTTPS URL when explicitly enabled).
            </p>
          </div>
        </section>

        {/* 2. Architecture */}
        <section id="architecture" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">02</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Architecture &mdash; Three-Device Trust Model
            </h2>
          </div>
          <ArchitectureDiagram />
          <div className="mt-8 text-sm text-gray-600 leading-relaxed space-y-4">
            <p>
              <strong className="text-gray-900">Workstation (Device 1, Untrusted).</strong> The developer&apos;s daily machine.
              Runs the IDE, browser, node_modules, third-party extensions. Polls the oracle
              dashboard via HTTPS over Tailscale. Displays merge authorization requests (QR
              codes) and their status. The workstation never holds GitHub credentials with merge
              scope. The oracle dashboard is read-only: no API endpoint on the oracle server
              accepts merge commands from the workstation.
            </p>
            <p>
              <strong className="text-gray-900">Oracle Server (Device 2, Trusted).</strong> A dedicated physical device
              (Raspberry Pi, Intel NUC, thin client, mini PC, or an old Android phone running
              Termux) running the sentinel-oracle server. Connects to GitHub via a fine-grained
              personal access token or a GitHub App installation token, both scoped to merge
              pull requests. Polls GitHub for open PRs that have passed CI. Generates HMAC-signed
              challenges. Verifies WebAuthn assertions. Executes merge operations. Exposes an
              HTTPS dashboard bound to the Tailscale interface only. No ports are open to the
              public internet.
            </p>
            <p>
              <strong className="text-gray-900">Phone (Device 3, Identity Proof).</strong> The operator&apos;s personal smartphone.
              Registers a WebAuthn passkey (platform authenticator, biometric-bound) with the
              oracle server. When a merge requires authorization, the phone scans a QR code
              displayed on the workstation dashboard, performs biometric verification, and sends
              a cryptographically signed assertion back to the oracle server. The assertion
              includes the challenge, the PR number, and a timestamp, all signed by the passkey&apos;s
              private key.
            </p>
          </div>
          <NoteBox className="mt-6">
            <strong className="text-gray-900">Rationale for physical isolation.</strong> A virtual machine or container
            on the same host does not provide sufficient separation. If the host kernel is
            compromised, all guest operating systems are compromised. A separate physical device
            with its own network interface, power supply, and boot chain ensures that a
            workstation compromise cannot reach the merge authority. The oracle server should
            be a dedicated device running no other workloads.
          </NoteBox>
        </section>

        {/* 2.5 AI Security Assistant & MCP Core */}
        <section id="agent-skills" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-orange-500 font-bold">AI // MCP</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              AI Security Intelligence &amp; Model Context Protocol (MCP)
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-6">
            <p>
              In addition to merge authorization, Sentinel Oracle acts as an intelligent security
              co-processor. Modern software development increasingly delegates code generation and
              dependency management to autonomous AI coding agents (Claude Code, Cursor, Windsurf,
              Cline, OpenCode). Without guardrails, these agents routinely execute unverified scripts,
              introduce typosquatted packages, or bypass security rules.
            </p>
            <p>
              Oracle implements a native <strong className="text-gray-900">Model Context Protocol (MCP)</strong> server
              that exposes deterministic forensic capabilities directly into agent toolsets, eliminating
              probabilistic security guessing:
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">
            <div className="bg-white border border-gray-300 p-5 rounded">
              <div className="text-xs font-bold uppercase text-orange-400 font-mono mb-2">
                Multi-Provider AI Intelligence
              </div>
              <p className="text-xs text-gray-600 leading-relaxed mb-3">
                Seamlessly bridges security telemetry with top-tier AI models or local offline LLMs:
              </p>
              <ul className="text-xs text-gray-600 space-y-1.5 list-disc pl-4 font-mono">
                <li><strong className="text-gray-900">Anthropic Claude &amp; OpenAI:</strong> Deep reasoning over pre-filtered SARIF and AST evidence.</li>
                <li><strong className="text-gray-900">Google Gemini &amp; Groq:</strong> Ultra-fast triage of complex commit histories and multi-repo diffs.</li>
                <li><strong className="text-gray-900">Local Ollama:</strong> Air-gapped, zero-network LLM inference on isolated hardware.</li>
              </ul>
            </div>

            <div className="bg-white border border-gray-300 p-5 rounded">
              <div className="text-xs font-bold uppercase text-orange-400 font-mono mb-2">
                SecuriGit &amp; Commit Forensics
              </div>
              <p className="text-xs text-gray-600 leading-relaxed mb-3">
                Continuous repository hygiene and git tree provenance:
              </p>
              <ul className="text-xs text-gray-600 space-y-1.5 list-disc pl-4 font-mono">
                <li><strong className="text-gray-900">Commit Forensics:</strong> Detects ghost commits, author impersonation, and unsigned merges.</li>
                <li><strong className="text-gray-900">Pre-Commit Gate:</strong> AST source-sink verification before diffs reach GitHub.</li>
                <li><strong className="text-gray-900">Secret Interception:</strong> Zero-entropy token detection with immediate redaction.</li>
              </ul>
            </div>
          </div>

          <div className="border border-gray-200 bg-gray-900 p-5 mb-6">
            <div className="text-xs font-bold uppercase tracking-wider text-gray-800 mb-3 font-mono">
              MCP Tools Exposed to Coding Agents
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 font-mono text-[11px]">
              {[
                ['sentinel_scan', 'Executes SAST & AST taint on paths or diffs'],
                ['sentinel_install', 'Gates npm/pip package installations in sandbox'],
                ['sentinel_securigit', 'Audits git commit author & signature integrity'],
                ['sentinel_verify_lockfile', 'SHA-512 cryptographic lockfile audit'],
                ['sentinel_threat_intel', 'Queries local and network IOC databases'],
                ['sentinel_merge_status', 'Checks biometric WebAuthn authorization state'],
              ].map(([tool, desc]) => (
                <div key={tool} className="border border-gray-200 bg-black/40 p-3 rounded">
                  <div className="text-orange-400 font-bold">{tool}</div>
                  <div className="text-gray-500 text-[10px] mt-1">{desc}</div>
                </div>
              ))}
            </div>
          </div>
          <div className="rounded-2xl border border-orange-300/15 bg-gradient-to-br from-orange-400/[.07] to-transparent p-5 sm:p-7">
            <div className="flex flex-col gap-5 sm:flex-row sm:items-start sm:justify-between">
              <div className="max-w-xl"><p className="text-[10px] font-mono font-bold uppercase tracking-[.2em] text-orange-300">Skills de API para agentes</p><h3 className="mt-3 text-lg font-semibold text-black">Contexto de Oracle en JSON estructurado.</h3><p className="mt-2 text-xs leading-5 text-gray-600">Las skills consultan información de escaneos mediante endpoints autenticados. Son distintas de la aprobación de merge: leer un reporte no otorga permiso para fusionar.</p></div>
              <a href="https://github.com/javier20dev25/sentinel-oracle#ai-skills-agent-toolkit" target="_blank" rel="noopener noreferrer" className="shrink-0 text-xs font-semibold text-orange-200 underline underline-offset-4 hover:text-black">Guía de integración ↗</a>
            </div>
            <div className="mt-6 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {[
                ['scan_results', 'Resultados por PR, estado o nivel de riesgo', 'GET /api/skills/scan-results'],
                ['scan_pr_files', 'Detalle de archivos de una PR', 'GET /api/skills/scan-pr-files/:prNumber'],
                ['scan_history', 'Historial y tendencias de análisis', 'GET /api/skills/scan-history'],
                ['security_dna', 'Snapshot de capacidades del repositorio', 'GET /api/skills/security-dna'],
                ['scan_stats', 'Estadísticas agregadas de scans', 'GET /api/skills/scan-stats'],
              ].map(([skill, detail, endpoint]) => <div key={skill} className="rounded-lg border border-white/[.07] bg-gray-50 p-3"><p className="font-mono text-[10px] font-bold text-orange-200">{skill}</p><p className="mt-1 text-[10px] leading-4 text-gray-600">{detail}</p><p className="mt-2 break-all font-mono text-[9px] leading-4 text-gray-600">{endpoint}</p></div>)}
            </div>
          </div>
        </section>

        {/* 3. Cryptographic Protocol */}
        <section id="protocol" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">03</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Cryptographic Protocol Specification
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              The protocol consists of four phases: challenge generation, QR encoding, WebAuthn
              assertion, and verifiable merge execution. All cryptographic operations use the
              Web Crypto API (subtle) on both the server and client sides.
            </p>
          </div>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mb-4">3.1 Challenge Generation</h3>
          <CodeBlock lines={[
            'HMAC_KEY = HKDF-SHA256(masterSecret, salt="sentinel-oracle-v1", info=serverFingerprint)',
            '',
            'function GenerateChallenge(prNumber: number, sessionId: string): Challenge {',
            '  nonce = crypto.getRandomValues(new Uint8Array(32))   // 256-bit random',
            '  payload = JSON.stringify({',
            '    pr:     prNumber,',
            '    nonce:  hex(nonce),',
            '    sessionId,',
            '    ttl:    Date.now() + 120_000,     // 120 second validity window',
            '  })',
            '  signature = HMAC-SHA256(HMAC_KEY, payload)',
            '  return { payload, signature }',
            '}',
          ]} />
          <ul className="text-xs text-gray-500 mt-3 space-y-1 list-disc pl-5">
            <li>The HMAC key is derived once at server startup via HKDF from the configured master secret.</li>
            <li>Each challenge is bound to exactly one PR number. A challenge generated for PR #42 cannot authorize PR #17.</li>
            <li>The nonce ensures uniqueness. If two challenges are generated for the same PR, they have different nonces.</li>
            <li>The TTL (120 seconds) limits the window for replay. The server rejects challenges with expired TTL.</li>
          </ul>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">3.2 QR Encoding</h3>
          <CodeBlock lines={[
            'challengeId = SHA256(payload + signature).slice(0, 16)   // 8-byte challenge ID',
            'qrPayload = JSON.stringify({',
            '  v:     1,                              // protocol version',
            '  cid:   challengeId,                     // challenge identifier',
            '  sig:   hex(signature),                  // HMAC signature',
            '  host:  "https://100.x.y.z:3443",        // oracle server Tailscale IP',
            '})',
            '',
            '// QR is displayed on the workstation dashboard as an HTML canvas QR code.',
            '// The phone scans it via the device camera using a WebRTC-based QR scanner.',
          ]} />
          <ul className="text-xs text-gray-500 mt-3 space-y-1 list-disc pl-5">
            <li>The QR is displayed once and never re-displayed for the same challenge.</li>
            <li>The host field tells the phone which Tailscale IP to send the assertion to.</li>
            <li>The challenge ID is used by the server to look up challenge state on assertion receipt.</li>
          </ul>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">3.3 WebAuthn Assertion</h3>
          <CodeBlock lines={[
            '// On the phone, after scanning the QR:',
            'assertion = await navigator.credentials.get({',
            '  publicKey: {',
            '    challenge:      new Uint8Array(challengeId),           // bound to challenge',
            '    allowCredentials: [{ id: credentialId, type: "public-key" }],',
            '    userVerification: "required",                          // forces biometric',
            '    timeout:          40_000,                              // 40 second window',
            '  }',
            '})',
            '',
            '// The assertion is sent to the oracle server:',
            'POST https://100.x.y.z:3443/api/authorize',
            'Content-Type: application/json',
            '',
            '{',
            '  "challengeId": "a1b2c3d4e5f6a7b8",',
            '  "credentialId": hex(assertion.id),',
            '  "authenticatorData": base64(assertion.response.authenticatorData),',
            '  "clientDataJSON": base64(assertion.response.clientDataJSON),',
            '  "signature": base64(assertion.response.signature),',
            '  "prNumber": 42',
            '}',
          ]} />
          <NoteBox className="mt-6">
            <strong className="text-gray-900">Why challenge is the WebAuthn challenge field.</strong> The WebAuthn
            specification defines the <code className="text-orange-400">challenge</code> field as a cryptographic random
            value that the authenticator signs along with other data. By using the challenge
            ID (derived from the HMAC-signed challenge payload) as the WebAuthn challenge, we
            create a cryptographic chain: the phone&apos;s assertion cannot be forged without both
            the HMAC key (held only by the oracle server) and the WebAuthn private key (held
            only by the phone&apos;s secure enclave).
          </NoteBox>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">3.4 Verifiable Merge Execution</h3>
          <CodeBlock lines={[
            'function HandleAuthorize(req): MergeResult {',
            '  // 1. Look up challenge by challengeId',
            '  challenge = db.challenges.get(req.challengeId)',
            '  if (!challenge)                return { error: "challenge not found" }',
            '  if (challenge.consumed)         return { error: "challenge already used" }',
            '  if (Date.now() > challenge.ttl) return { error: "challenge expired" }',
            '',
            '  // 2. Verify HMAC integrity',
            '  expected = HMAC-SHA256(HMAC_KEY, challenge.payload)',
            '  if (!constantTimeEqual(expected, challenge.signature))',
            '    return { error: "challenge integrity check failed" }',
            '',
            '  // 3. Verify WebAuthn assertion',
            '  assertionOk = VerifyWebAuthnAssertion(req.assertion, challengeId)',
            '  if (!assertionOk) return { error: "WebAuthn assertion invalid" }',
            '',
            '  // 4. Verify PR binding',
            '  payload = JSON.parse(challenge.payload)',
            '  if (payload.pr !== req.prNumber)',
            '    return { error: "PR number mismatch" }',
            '',
            '  // 5. Mark challenge consumed (atomic)',
            '  db.challenges.markConsumed(challengeId)',
            '',
            '  // 6. Execute GitHub merge',
            '  result = github.mergePullRequest({',
            '    owner:  config.ghOwner,',
            '    repo:   config.ghRepo,',
            '    prNumber: req.prNumber,',
            '    mergeMethod: "squash",',
            '  })',
            '',
            '  return { success: true, mergeResult: result }',
            '}',
          ]} />
          <ul className="text-xs text-gray-500 mt-3 space-y-1 list-disc pl-5">
            <li>Steps 1-4 are designed such that any single failure aborts the operation with no state mutation.</li>
            <li>Challenge consumption (step 5) is the first state mutation. It happens <em>before</em> the GitHub API call to prevent race conditions on retry.</li>
            <li>If the GitHub API call fails, the challenge remains consumed (a consumed challenge is never re-usable). The operator must generate a new challenge.</li>
            <li>The HMAC comparison uses constant-time comparison to prevent timing side-channel attacks.</li>
          </ul>
        </section>

        {/* 4. Authorization Flow */}
        <section id="authorization" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">04</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Authorization Flow &mdash; Step by Step
            </h2>
          </div>
          <p className="text-sm text-gray-600 leading-relaxed mb-6">
            17 steps across 4 phases involving all 3 devices. Each step is color-coded by
            device: <span className="text-orange-500">oracle server</span>,
            <span className="text-blue-500 ml-1">phone</span>,
            <span className="text-gray-600 ml-1">workstation</span>.
          </p>
          <FlowTimeline />
          <div className="mt-8 text-sm text-gray-600 leading-relaxed space-y-4">
            <p>
              The flow guarantees that all three devices participate in every merge
              authorization. If any device is unavailable, the flow cannot complete. If the
              workstation is compromised, the attacker can display arbitrary QR codes but
              cannot authenticate them (they lack the phone&apos;s biometric). If the phone is
              compromised, the attacker has identity but no HMAC challenge (the oracle
              generates challenges on demand and only displays them on the workstation). If
              the oracle server is compromised, all merges are at risk&mdash;this is the
              single trusted component and must be physically secured.
            </p>
          </div>
        </section>

        {/* 5. Network Topology */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">05</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Network Topology
            </h2>
          </div>
          <NetworkTopology />
          <div className="mt-8 text-sm text-gray-600 leading-relaxed space-y-4">
            <p>
              <strong className="text-gray-900">Key properties.</strong> The oracle server listens on port 3443 (HTTPS)
              bound to the Tailscale interface only. No ports are exposed on the physical
              ethernet/Wi-Fi interface. The workstation and phone connect exclusively via
              Tailscale IP addresses. The only outbound connection from the oracle server to
              the public internet is to api.github.com:443 for merge operations and to NTP
              servers for clock synchronization.
            </p>
            <p>
              <strong className="text-gray-900">TLS configuration.</strong> The oracle server uses a self-signed
              certificate generated at setup time. Tailscale provides transport encryption
              (WireGuard) between all nodes. The self-signed certificate protects against
              non-Tailscale attackers on the local network. Within a tailnet, Tailscale&apos;s
              WireGuard encryption is sufficient; the self-signed TLS is a defense-in-depth
              measure. For production deployments, replace the self-signed certificate with
              a Tailscale-issued certificate (via <code className="text-orange-400">tailscale cert</code>) or a Let&apos;s
              Encrypt certificate.
            </p>
          </div>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">5.1 Traffic Flow Matrix</h3>
          <SpecTable rows={[
            { label: 'workstation &rarr; oracle', value: 'HTTPS GET /api/dashboard, /api/status' },
            { label: 'phone &rarr; oracle', value: 'HTTPS POST /api/authorize (WebAuthn assertion)' },
            { label: 'oracle &rarr; github', value: 'HTTPS POST /repos/:owner/:repo/pulls/:number/merge' },
            { label: 'oracle &rarr; phone', value: 'HTTPS response to /api/authorize (result)' },
            { label: 'oracle &rarr; workstation', value: 'HTTPS response to /api/dashboard (QR + status)' },
            { label: 'phone &rarr; workstation', value: 'NONE (QR is optical, out-of-band)' },
            { label: 'workstation &rarr; github', value: 'NONE (workstation has no merge token)' },
          ]} />
        </section>

        {/* 6. Threat Model */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">06</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Threat Model &amp; Attack Vector Analysis
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              Each attack vector is analyzed for assets at risk, controls, and residual risk.
              Assumes the oracle server is physically secured and runs no other workloads.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <AttackerEntry name="Workstation RCE" description="Assets at risk: oracle dashboard session (read-only). Controls: no merge credentials stored on workstation; dashboard is read-only; no API endpoint accepts merge commands from workstation. Residual risk: attacker can display fake QR codes, but cannot complete the authorization flow without phone biometric." />
            <AttackerEntry name="Phone theft / loss" description="Assets at risk: WebAuthn passkey private key. Controls: passkey is biometric-bound (Face ID / fingerprint); device PIN required after restart; remote wipe via MDM. Residual risk: advanced attacker with device unlock and live biometric could authorize merges within the challenge TTL window (default 120s)." />
            <AttackerEntry name="Oracle server physical theft" description="Assets at risk: GitHub PAT with merge scope, HMAC master secret, WebAuthn credential IDs. Controls: full-disk encryption (LUKS/BitLocker); BIOS password; secure boot; tamper-evident enclosure. Residual risk: attacker with unlimited physical access, FDE passphrase, and no lockdown trigger can extract all secrets." />
            <AttackerEntry name="Oracle server remote compromise" description="Assets at risk: all merge authority. Controls: oracle runs no other services; minimal OS install; Tailscale ACLs restrict access to oracle server port 3443; HTTPS-only API; no writable endpoints without authentication. Residual risk: zero-day in Node.js or Tailscale daemon." />
            <AttackerEntry name="Network MITM" description="Assets at risk: challenge payload, WebAuthn assertion in transit. Controls: Tailscale WireGuard encrypts all traffic; self-signed TLS provides defense-in-depth; challenges are single-use with 120s TTL. Residual risk: attacker on the tailnet node itself (see Tailscale ACLs)." />
            <AttackerEntry name="Replay attack" description="Assets at risk: re-use of captured challenge. Controls: challenges are consumed on first use (atomic DB update); TTL of 120 seconds; challenge is bound to specific PR number. Residual risk: zero (challenge is single-use by design)." />
            <AttackerEntry name="QR phishing" description="Assets at risk: phone sends WebAuthn assertion to attacker server. Controls: user must visually verify the PR number on the workstation dashboard matches the PR they intend to merge; QR contains the oracle server host field. Residual risk: user error if the operator does not verify the PR number or host." />
            <AttackerEntry name="Timing side-channel" description="Assets at risk: HMAC key recovery. Controls: constant-time comparison (crypto.timingSafeEqual in Node.js). Residual risk: negligible with constant-time implementation." />
            <AttackerEntry name="Denial of service" description="Assets at risk: legitimate merges blocked. Controls: rate limiting on challenge generation (max 5/min/session); challenge GC (expired challenges purged). Residual risk: temporary disruption, no permanent data loss." />
            <AttackerEntry name="Emergency lockdown bypass" description="Assets at risk: lockdown does not take effect. Controls: lockdown status stored on disk, checked on every API request, persists across restarts. Residual risk: file system corruption (redundant: lockdown re-applied on startup via script)." />
          </div>
          <NoteBox className="mt-6">
            <strong className="text-gray-900">Emergency lockdown procedure.</strong> When lockdown is activated (via the
            dashboard or a physical button on the oracle server), the server immediately: (1)
            invalidates all pending challenges in the database, (2) sets all open PRs to a
            failure/blocked state, (3) rejects all new challenge generation requests, and (4)
            persists the lockdown flag to disk. Lockdown is deactivated manually by the
            operator with physical access to the oracle server. This is the nuclear option:
            it stops all merges until the operator can investigate the security incident.
          </NoteBox>
        </section>

        {/* 7. Configuration */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">07</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Configuration Reference
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed mb-8">
            <p>
              All configuration is stored in <code className="text-orange-400 bg-gray-50 px-1">~/.sentinel-oracle/config.json</code>.
              The file is created automatically on first run with default values.
            </p>
          </div>
          <SpecTable rows={[
            { label: 'githubOwner', value: 'GitHub repository owner (string)' },
            { label: 'githubRepo', value: 'GitHub repository name (string)' },
            { label: 'githubToken', value: 'GitHub PAT with pull-requests:write scope. Optional if using GitHub App.' },
            { label: 'githubAppId', value: 'GitHub App ID for JWT authentication. Optional if using PAT.' },
            { label: 'githubInstallationId', value: 'GitHub App installation ID. Required with githubAppId.' },
            { label: 'githubPrivateKeyPath', value: 'Path to GitHub App private key PEM file. Required with githubAppId.' },
            { label: 'githubStatusContext', value: 'Commit status context name (default: "Sentinel Authorization")' },
            { label: 'port', value: 'HTTPS listen port (default: 3443)' },
            { label: 'host', value: 'Bind address (default: "0.0.0.0")' },
            { label: 'challengeTtlMs', value: 'Challenge time-to-live in milliseconds (default: 120000, i.e. 120s)' },
            { label: 'rateLimitAuth', value: 'Max authentication attempts per window (default: 5)' },
            { label: 'rateLimitWindowMs', value: 'Rate limit window in milliseconds (default: 60000)' },
            { label: 'approveReasonRequired', value: 'Require reason for approval (boolean, default: false)' },
            { label: 'enrollmentTokenTtlMs', value: 'Enrollment token refresh interval (default: 120000)' },
            { label: 'githubWebhookSecret', value: 'Secret for verifying GitHub webhook payloads (optional)' },
            { label: 'encryptionKey', value: 'AES-256-GCM key for database encryption (auto-generated)' },
          ]} />
        </section>

        {/* 7.1 Authentication Modes */}
        <section className="mb-20">
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">7.1 Authentication Modes</h3>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              Sentinel Oracle supports two authentication modes for GitHub API access:
            </p>
            <p>
              <strong className="text-gray-900">PAT mode (classic).</strong> Uses a fine-grained PAT with pull-requests:write scope. Simple to set up. Token is long-lived and must be rotated manually every 90 days.
            </p>
            <p>
              <strong className="text-gray-900">GitHub App mode (recommended).</strong> Creates a GitHub App that generates installation tokens. Tokens expire every 60 minutes and auto-refresh. Repo-scoped, no user account dependency. See the full setup guide at the sentinel-oracle repository for step-by-step GitHub App creation instructions.
            </p>
            <p>
              If both are configured, GitHub App mode takes precedence.
            </p>
          </div>
        </section>

        {/* 8. Quick Start / Install */}
        <section id="quick-start" className="mb-20 scroll-mt-24">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">08</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Quick Start
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              Choose any always-on device with a network connection and Node.js support:
              Raspberry Pi (2W+), Intel NUC, thin client, old Android phone via Termux,
              or a low-power VPS. The device must join the same Tailscale tailnet as your
              workstation and phone.
            </p>
          </div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mb-4">8.1 Clone and Install</h3>
          <CodeBlock lines={[
            'git clone https://github.com/javier20dev25/sentinel-oracle.git',
            'cd sentinel-oracle',
            'npm install',
            'npm run build',
          ]} />
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-8 mb-4">8.2 Configure</h3>
          <p className="text-xs text-gray-600 mb-4">Two authentication modes are supported. GitHub App mode is recommended. See GITHUB_APP_SETUP.md for setup instructions.</p>
          <CodeBlock lines={[
            '# Create config file manually or let the server generate defaults on first run:',
            'mkdir -p ~/.sentinel-oracle',
            'cat > ~/.sentinel-oracle/config.json << \'EOF\'',
            '',
            '# Option A: PAT mode',
            '{',
            '  "githubToken": "github_pat_...",',
            '  "githubOwner": "your-org",',
            '  "githubRepo": "your-repo"',
            '}',
            '',
            '# Option B: GitHub App mode (recommended)',
            '{',
            '  "githubAppId": "123456",',
            '  "githubInstallationId": "654321",',
            '  "githubPrivateKeyPath": "/home/sentinel/.sentinel-oracle/key.pem",',
            '  "githubOwner": "your-org",',
            '  "githubRepo": "your-repo"',
            '}',
            'EOF',
            '',
            '# Set secrets via environment variables (recommended):',
            'export ORACLE_MASTER_SECRET="$(openssl rand -hex 32)"',
          ]} />
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-8 mb-4">8.3 Start</h3>
          <CodeBlock lines={[
            'npm start',
            '',
            '# Server listens on https://100.x.y.z:3443',
            '# Open in browser on your phone via Tailscale to register a passkey.',
          ]} />
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-8 mb-4">8.4 Branch Protection Verification</h3>
          <p className="text-sm text-gray-600 leading-relaxed mb-4">
            Sentinel Oracle includes a branch protection verification endpoint (GET /api/status/branch-protection)
            that checks whether the main branch has the Sentinel Authorization status check configured as a required
            check. The polling cycle also verifies branch protection every 30 seconds and logs warnings if issues
            are detected. The dashboard displays the current branch protection status with any issues listed.
          </p>
          <p className="text-sm text-gray-600 leading-relaxed mb-4">
            Required branch protection settings:
          </p>
          <ul className="text-xs text-gray-500 space-y-1 list-disc pl-5">
            <li>Require status checks to pass before merging</li>
            <li>Sentinel Authorization must be a required status check</li>
            <li>Do not allow bypassing the above settings (admins must pass too)</li>
            <li>Require pull request reviews before merging (at least 1)</li>
            <li>Dismiss stale pull request approvals when new commits are pushed</li>
          </ul>
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-8 mb-4">8.5 Webhook Receiver</h3>
          <p className="text-sm text-gray-600 leading-relaxed mb-4">
            Sentinel Oracle exposes a webhook receiver at POST /api/webhook/github that accepts GitHub webhook
            events. When configured, the receiver processes pull_request events (opened, synchronize, closed/merged)
            and push events to main. If an unauthorized merge is detected (a PR merged without passing through
            Oracle authorization), the event is logged to the audit log as an alert.
          </p>
          <p className="text-sm text-gray-600 leading-relaxed">
            Configure the webhook in your GitHub repository Settings &gt; Webhooks with the Payload URL pointing
            to your oracle server. Set the content type to application/json. The webhook secret is optional but
            recommended and can be configured via the githubWebhookSecret field in config.json.
          </p>
          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-8 mb-4">8.6 PR Check Details and Metrics</h3>
          <p className="text-sm text-gray-600 leading-relaxed mb-4">
            Sentinel Oracle provides detailed check run information for each pull request. The
            GET /api/prs/{'{'}number{'}'}/checks endpoint returns the full list of check runs for the PR&apos;s
            commit, including check name, conclusion (success/failure/pending), duration, and diff
            statistics (files changed, lines added, lines removed). The dashboard displays this
            information in an expandable section on each PR card.
          </p>
          <p className="text-sm text-gray-600 leading-relaxed mb-4">
            The GET /api/metrics endpoint returns aggregated data for audit and analysis:
            summary counts (total PRs, pending, authorized, rejected, expired), per-PR merge times
            with approval wait duration, and per-author statistics (merged count, rejected count,
            average wait time). This data can be used for trend analysis and auditing.
          </p>
          <div className="flex gap-4 mt-8">
            <a
              href="https://github.com/javier20dev25/sentinel-oracle"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 bg-orange-600 text-white px-8 py-3.5 font-bold uppercase text-xs tracking-widest hover:bg-orange-500 transition-all"
            >
              <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 16 16"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" /></svg>
              Clone on GitHub
            </a>
          </div>
        </section>

        {/* 9. Deployment */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">09</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Deployment Guide
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              The oracle server runs on any device with Node.js 20+ and Tailscale. Common
              choices include a Raspberry Pi 2W+ (always-on, 5W power), an old Android phone
              running Termux, a repurposed thin client, or any Linux server. The device must
              have Tailscale installed and connected to the same tailnet as the workstation
              and phone.
            </p>
          </div>

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mb-4">9.1 Linux (systemd)</h3>
          <CodeBlock lines={[
            '# /etc/systemd/system/sentinel-oracle.service',
            '[Unit]',
            'Description=Sentinel Oracle - Merge Authority Isolation Server',
            'After=network-online.target tailscaled.service',
            'Requires=tailscaled.service',
            '',
            '[Service]',
            'Type=simple',
            'User=sentinel',
            'Group=sentinel',
            'WorkingDirectory=/opt/sentinel-oracle',
            'Environment=NODE_ENV=production',
            'Environment=GITHUB_TOKEN=ghp_xxxx...',
            'Environment=ORACLE_MASTER_SECRET=$(cat /opt/sentinel-oracle/secret.key)',
            'ExecStart=/usr/bin/node /opt/sentinel-oracle/dist/index.js',
            'Restart=always',
            'RestartSec=10',
            'TimeoutStopSec=30',
            '',
            '[Install]',
            'WantedBy=multi-user.target',
          ]} />
          <div className="text-xs text-gray-500 mt-3">
            Enable and start:
          </div>
          <CodeBlock lines={[
            'sudo systemctl daemon-reload',
            'sudo systemctl enable --now sentinel-oracle',
            'sudo systemctl status sentinel-oracle',
          ]} />

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">9.2 Windows (NSSM)</h3>
          <CodeBlock lines={[
            'nssm install SentinelOracle "C:\\Program Files\\nodejs\\node.exe"',
            'nssm set SentinelOracle AppParameters "C:\\sentinel-oracle\\dist\\index.js"',
            'nssm set SentinelOracle AppDirectory "C:\\sentinel-oracle"',
            'nssm set SentinelOracle AppEnvironmentExtra NODE_ENV=production GITHUB_TOKEN=... ORACLE_MASTER_SECRET=...',
            'nssm set SentinelOracle Start SERVICE_AUTO_START',
            'nssm start SentinelOracle',
          ]} />

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">9.3 macOS (LaunchAgent)</h3>
          <CodeBlock lines={[
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"',
            '  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0">',
            '<dict>',
            '  <key>Label</key>',
            '  <string>com.sentinel.oracle</string>',
            '  <key>ProgramArguments</key>',
            '  <array>',
            '    <string>/usr/local/bin/node</string>',
            '    <string>/opt/sentinel-oracle/dist/index.js</string>',
            '  </array>',
            '  <key>WorkingDirectory</key>',
            '  <string>/opt/sentinel-oracle</string>',
            '  <key>EnvironmentVariables</key>',
            '  <dict>',
            '    <key>NODE_ENV</key>',
            '    <string>production</string>',
            '    <key>GITHUB_TOKEN</key>',
            '    <string>ghp_xxxx...</string>',
            '    <key>ORACLE_MASTER_SECRET</key>',
            '    <string>xxxx</string>',
            '  </dict>',
            '  <key>KeepAlive</key>',
            '  <true/>',
            '  <key>RunAtLoad</key>',
            '  <true/>',
            '</dict>',
            '</plist>',
          ]} />

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">9.4 Android / Termux</h3>
          <CodeBlock lines={[
            '# Install Termux from F-Droid (not Play Store)',
            'pkg update && pkg upgrade',
            'pkg install nodejs git tailscale',
            '',
            'git clone https://github.com/javier20dev25/sentinel-oracle.git',
            'cd sentinel-oracle',
            'npm install && npm run build',
            '',
            '# Keep the phone plugged in and the screen on',
            '# Use termux-wake-lock to prevent CPU sleep',
          ]} />

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">9.5 Tailscale Setup</h3>
          <CodeBlock lines={[
            '# On each device:',
            'sudo tailscale up --authkey tskey-xxxx',
            '',
            '# Verify all devices are visible:',
            'tailscale status',
            '#   100.1.2.3   workstation    linux   active; direct',
            '#   100.1.2.4   phone-iphone   iOS     active; direct',
            '#   100.1.2.5   oracle         linux   active; direct',
            '',
            '# Test connectivity:',
            'curl -k https://100.1.2.5:3443/api/status',
          ]} />

          <h3 className="text-xs font-bold uppercase tracking-wider text-gray-600 mt-10 mb-4">9.6 Verification Checklist</h3>
          <ul className="text-xs text-gray-500 space-y-2 list-disc pl-5">
            <li>All three devices visible in <code className="text-orange-400 bg-gray-50 px-1">tailscale status</code></li>
            <li>Oracle dashboard accessible from workstation: <code className="text-orange-400 bg-gray-50 px-1">https://100.1.2.5:3443</code></li>
            <li>Oracle dashboard accessible from phone browser (via Tailscale)</li>
            <li>GitHub PAT works: <code className="text-orange-400 bg-gray-50 px-1">curl -H &quot;Authorization: token $GITHUB_TOKEN&quot; https://api.github.com/repos/owner/repo</code></li>
            <li>WebAuthn passkey registration works (register from phone browser)</li>
            <li>Challenge generation and QR display works on the workstation dashboard</li>
            <li>Full end-to-end merge: generate challenge &rarr; scan QR &rarr; biometric &rarr; merge</li>
            <li>Emergency lockdown activates and deactivates correctly</li>
            <li>Lockdown persists across server restart</li>
            <li>Server restart does not corrupt the database</li>
            <li>Clock sync (NTP) is enabled on the oracle server</li>
            <li>Branch protection verification shows &quot;Secure&quot; with no issues</li>
            <li>GitHub App installation token acquisition works (if using GitHub App mode)</li>
            <li>Branch protection changes are detected within one polling cycle</li>
            <li>Unauthorized merge detection logs an alert (if webhook is configured)</li>
            <li>PR check details expandable section shows check run information</li>
            <li>Metrics endpoint returns data with correct PR counts and statistics</li>
          </ul>
        </section>

        {/* 10. Security Considerations */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">10</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Security Considerations
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4">
            <p>
              <strong className="text-gray-900">Physical security of the oracle server is critical.</strong> The oracle
              server is the single trusted component in the architecture. It should be located
              in a locked room or a locked enclosure. Full-disk encryption (LUKS for Linux,
              BitLocker for Windows) must be enabled. The boot process must require a
              passphrase. The BIOS/UEFI must be password-protected and configured to boot only
              from the internal drive. Secure Boot should be enabled.
            </p>
            <p>
              <strong className="text-gray-900">GitHub PAT management.</strong> The GitHub PAT should
              be a fine-grained token with &quot;pull requests: write&quot; scope only.
              Rotate the token every 90 days. Use <code className="text-orange-400">expires_at</code>
              when creating the token.
            </p>
            <p>
              <strong className="text-gray-900">Master secret entropy.</strong> The <code className="text-orange-400">ORACLE_MASTER_SECRET</code>
              must have at least 256 bits of entropy (32 bytes):
            </p>
            <CodeBlock lines={[
              'openssl rand -hex 32 > /opt/sentinel-oracle/secret.key',
              'chmod 600 /opt/sentinel-oracle/secret.key',
            ]} />
            <p>
              <strong className="text-gray-900">Clock synchronization.</strong> WebAuthn relies on accurate timestamps.
              The oracle server must run NTP. A clock skew of more than 30 seconds will cause
              WebAuthn assertion verification to fail.
            </p>
            <p>
              <strong className="text-gray-900">Logging and auditing.</strong> All merge authorization events should be
              logged with: timestamp, PR number, challenge ID, credential ID, client IP, and
              result (success/failure/denied). Forward logs to a centralized system for
              alerting and forensic analysis.
            </p>
            <p>
              <strong className="text-gray-900">Regular key rotation.</strong> Rotate the master secret every 6 months.
              Rotate the GitHub PAT every 90 days. Existing challenges become invalid on key
              rotation, which is acceptable because challenges have a 45-second TTL.
            </p>
            <p>
              <strong className="text-gray-900">GitHub App mode advantages.</strong> When using GitHub App
              authentication, installation tokens expire every 60 minutes and auto-refresh. There is no
              long-lived PAT to leak or rotate. The token is repo-scoped and cannot access other
              repositories. If the private key is compromised, it can be revoked from the GitHub App
              settings without affecting other services.
            </p>
            <p>
              <strong className="text-gray-900">Branch protection auto-verification.</strong> The server
              periodically checks branch protection settings and logs warnings if the Sentinel Authorization
              status check is missing, admin bypass is enabled, or force pushes are allowed. These checks
              are read-only and do not modify GitHub settings.
            </p>
            <p>
              <strong className="text-gray-900">Webhook integrity.</strong> If a webhook secret is
              configured, incoming webhook payloads are verified against the secret before processing.
              This prevents spoofed webhook events. The webhook receiver does not accept merge commands
              or any state-changing operations.
            </p>
            <p>
              <strong className="text-gray-900">Backup strategy.</strong> The only persistent state is the SQLite database
              and config file. Back up the database daily, encrypted, and stored separately
              from the oracle server. Test restoration quarterly.
            </p>
          </div>
        </section>

        {/* 11. FAQ */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">11</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Frequently Asked Questions
            </h2>
          </div>
          <div className="space-y-8 text-sm text-gray-600 leading-relaxed">
            <div>
              <p className="font-bold text-gray-900 mb-2">Why a separate physical device instead of a VM or container?</p>
              <p>A VM or container shares the host kernel. If the host is compromised, all VMs and containers on that host are compromised. A separate physical device ensures workstation compromise cannot reach the merge authority. The cost of a Raspberry Pi or NUC is negligible compared to the cost of a supply chain security incident.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">Why Tailscale instead of a VPN or direct LAN?</p>
              <p>Tailscale provides zero-config WireGuard mesh networking with automatic NAT traversal, consistent IP namespace (100.x.y.z) independent of physical topology, ACL-based access control, and no public ports by default. Direct LAN would work but requires manual IP configuration and port forwarding for phone access. Tailscale Funnel is supported as an opt-in to expose a public HTTPS URL without port forwarding, but the oracle rejects non-tailnet peers unless explicitly enabled.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">Why 120 seconds for the challenge TTL?</p>
              <p>Long enough for the operator to look at the workstation screen, pick up their phone, open the camera, scan the QR, and complete biometric auth. Short enough to make replay attacks impractical. The default of 120 seconds covers the WebAuthn timeout (40 seconds) with ample margin and is configurable via challengeTtlMs.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">What happens if the oracle server loses power?</p>
              <p>No data is lost (SQLite WAL mode is crash-safe). When power is restored, the server resumes polling GitHub and accepting new authorizations. Lockdown state persists across power loss. NTP corrects clock drift automatically within minutes.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">Can multiple operators share one oracle server?</p>
              <p>Yes. Each operator registers their own WebAuthn passkey. Credential IDs are mapped to operator identities. The dashboard shows which operator authorized each merge. Designed for teams of 2-5 developers on a shared tailnet.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">How does this protect against supply chain attacks on the oracle server itself?</p>
              <p>The oracle server runs only sentinel-oracle and a minimal OS. No browser, no package manager (after setup), no interactive login except SSH. Attack surface is limited to: Node.js runtime, Tailscale daemon, Linux kernel, and the sentinel-oracle application code (minimal dependencies, audited with npm audit and Socket.dev).</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">Can I run this on an old Android phone?</p>
              <p>Yes. Install Termux from F-Droid, then Node.js and Tailscale via pkg. Keep the phone plugged in and use termux-wake-lock to prevent CPU sleep. An old phone is a perfectly viable oracle server: ARM CPU, built-in battery backup, no moving parts, and you likely already have one in a drawer.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">What is the performance impact of the authorization flow?</p>
              <p>The authorization flow adds 10-20 seconds to the merge process (including human interaction). The oracle server polls GitHub every 15 seconds (configurable). The merge itself takes 1-3 seconds. Total overhead is negligible compared to the security benefit.</p>
            </div>
            <div>
              <p className="font-bold text-gray-900 mb-2">How do I choose between PAT and GitHub App authentication?</p>
              <p>GitHub App mode is recommended for production deployments. Installation tokens expire every 60 minutes and auto-refresh, eliminating long-lived credentials. PAT mode is simpler to set up and suitable for evaluation or personal use. Both modes are fully supported and can be switched between without data loss. If both are configured, GitHub App mode takes precedence.</p>
            </div>
          </div>
        </section>

        {/* 12. Galería de Interfaz y Telemetría Operativa */}
        <section className="mb-20">
          <div className="flex items-center gap-3 mb-6">
            <span className="text-xs font-mono text-gray-700">12</span>
            <h2 className="text-xs font-bold uppercase tracking-[0.25em] text-gray-800">
              Galería de Interfaz y Telemetría Operativa
            </h2>
          </div>
          <div className="text-sm text-gray-600 leading-relaxed space-y-4 mb-8">
            <p>
              Capturas reales del servidor Sentinel Oracle operando en enclave aislado sobre Tailscale.
              Demuestra la experiencia de usuario, las vistas de escaneo diferencial, la gestión de llaves
              criptográficas y las métricas de verificación en vivo.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {[
              {
                src: '/screenshots/oracle/oracle-dashboard-overview.png',
                title: 'Dashboard Principal Zero-Trust',
                desc: 'Consola de control principal de Sentinel Oracle corriendo sobre Tailscale, con estado del enclave, dispositivos biométricos y PRs pendientes.'
              },
              {
                src: '/screenshots/oracle/oracle-pull-requests.png',
                title: 'Cola de Pull Requests Activos',
                desc: 'Visualización en tiempo real de PRs sincronizados desde GitHub con veredictos preliminares y estado de pasarela.'
              },
              {
                src: '/screenshots/oracle/oracle-fullscreen-pr-card.png',
                title: 'Tarjeta de Auditoría en Pantalla Completa',
                desc: 'Modo expandido optimizado para reducir scroll y enfocar toda la atención en los hallazgos y el diff de seguridad.'
              },
              {
                src: '/screenshots/oracle/oracle-security-radar-diff.png',
                title: 'Radar de Seguridad Multidimensional',
                desc: 'Evaluación gráfica de vectores de riesgo junto a métricas de líneas añadidas/eliminadas y veredicto de fusión.'
              },
              {
                src: '/screenshots/oracle/oracle-audit-findings.png',
                title: 'Desglose de Hallazgos Críticos',
                desc: 'Listado forense de patrones maliciosos detectados (ejecución dinámica, sockets de exfiltración, inyecciones).'
              },
              {
                src: '/screenshots/oracle/oracle-passkey-devices.png',
                title: 'Dispositivos Biométricos WebAuthn',
                desc: 'Registro y gestión de credenciales FIDO2 vinculadas criptográficamente al hardware del operador.'
              },
              {
                src: '/screenshots/oracle/oracle-isolation-node.png',
                title: 'Nodo de Aislamiento Físico',
                desc: 'Telemetría del servidor dedicado donde reside el token de merge sin exposición al host de desarrollo.'
              },
              {
                src: '/screenshots/oracle/oracle-telemetry-metrics.png',
                title: 'Métricas y Telemetría Operativa',
                desc: 'Tiempos de respuesta de escaneo, latencia de verificación y estadísticas globales de auditoría.'
              },
              {
                src: '/screenshots/oracle/oracle-audit-log.png',
                title: 'Registro Inmutable de Auditoría',
                desc: 'Historial append-only de eventos de fusión, autorizaciones biométricas ejecutadas y rechazos.'
              },
              {
                src: '/screenshots/oracle/oracle-trend-analytics.png',
                title: 'Analítica de Tendencias de Riesgo',
                desc: 'Seguimiento visual de la evolución temporal del riesgo y distribución por severidad en los repositorios.'
              },
              {
                src: '/screenshots/oracle/oracle-scan-history.png',
                title: 'Historial de Escaneos Archivados',
                desc: 'Archivo cronológico con evidencia reproducible para trazabilidad y auditorías de seguridad externas.'
              },
              {
                src: '/screenshots/oracle/oracle-github-settings.png',
                title: 'Configuración GitHub App & Webhook',
                desc: 'Parámetros de autenticación por GitHub App, validación de firmas HMAC y políticas de branch protection.'
              },
              {
                src: '/screenshots/oracle/oracle-full-report-modal.png',
                title: 'Informe Forense Completo',
                desc: 'Modal estructurado con toda la evidencia técnica, bloques de código afectados y opciones de exportación.'
              }
            ].map((item, idx) => (
              <div key={idx} className="border border-gray-200 rounded-lg overflow-hidden bg-white shadow-sm hover:shadow-md transition-shadow flex flex-col">
                <div className="bg-gray-100 border-b border-gray-200 aspect-video relative overflow-hidden group">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={item.src}
                    alt={item.title}
                    className="w-full h-full object-cover object-top hover:scale-105 transition-transform duration-300"
                    loading="lazy"
                  />
                </div>
                <div className="p-4 flex-1 flex flex-col justify-between">
                  <div>
                    <h3 className="font-bold text-gray-900 text-sm mb-1">{item.title}</h3>
                    <p className="text-gray-600 text-xs leading-relaxed">{item.desc}</p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-gray-100 flex items-center justify-between text-[10px] text-gray-400 font-mono">
                    <span>ORACLE-SCREENSHOT-{idx + 1}</span>
                    <a
                      href={item.src}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-orange-600 hover:text-orange-700 font-semibold uppercase tracking-wider"
                    >
                      Ver en grande &rarr;
                    </a>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* footer */}
        <div className="border-t border-gray-200 pt-8 mt-20">
          <div className="flex items-center justify-between text-xs text-gray-600">
            <span>Sentinel Oracle &mdash; Technical Specification v1.0.2</span>
            <span>BUSL-1.1</span>
          </div>
          <div className="mt-4 flex gap-6 text-xs">
            <Link href="/" className="text-gray-600 hover:text-orange-400 transition-colors underline underline-offset-2">&larr; Back to Sentinel Cloud</Link>
            <a href="https://github.com/javier20dev25/sentinel-oracle" target="_blank" rel="noopener noreferrer" className="text-gray-600 hover:text-orange-400 transition-colors underline underline-offset-2">Source Code</a>
          </div>
        </div>

      </div>
    </main>
  );
}
