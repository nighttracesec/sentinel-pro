'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import Image from 'next/image';

interface BenchmarkMetric {
  stage: string;
  module: string;
  measured: string;
  target: string;
  description: string;
}

const BENCHMARKS: BenchmarkMetric[] = [
  { stage: 'Priority Bus Dispatch', module: 'core.reactive.ReactiveEventBus', measured: '1.88 ms', target: '< 50 ms', description: 'Thread-safe priority queue with preemption for critical security events' },
  { stage: 'Kernel Stream Detection', module: 'adapters.tetragon_stream.TetragonStreamAdapter', measured: '17.09 ms', target: '< 100 ms', description: 'Continuous eBPF stream consumer with sensitive kprobe & network socket filtering' },
  { stage: 'Multi-Source Correlation', module: 'core.intelligence.EventCorrelator', measured: '0.79 ms', target: '< 20 ms', description: 'Deterministic timeline reconstruction with epistemic gap and contradiction detection' },
  { stage: 'Deterministic Triage', module: 'core.intelligence.TriageEngine', measured: '18.49 ms', target: '< 50 ms', description: 'JSON Schema-validated verdict generation (CONFIRMED / PARTIAL / UNKNOWN / FALSE_POSITIVE)' },
  { stage: 'Policy Evaluation (AUTOMATIC)', module: 'core.policy.PolicyEngine', measured: '0.20 ms', target: '< 10 ms', description: 'Pre-approved defensive action authorization without manual human friction' },
  { stage: 'Quarantine & Rollback Plan', module: 'adapters.defense_lab.DefenseLabAdapter', measured: '15.20 ms', target: '< 50 ms', description: 'Reversible state modification with pre-computed recovery plan' },
];

const ARCHITECTURE_DOMAINS = [
  { domain: 'core', count: 10, risk: 'R0 / R1', desc: 'Discovery, session lifecycle, task dispatch, append-only JSONL audit logging.' },
  { domain: 'intelligence', count: 6, risk: 'R0 / R1', desc: 'Temporal event correlation, incident management, deterministic triage evaluation.' },
  { domain: 'policy', count: 7, risk: 'R0 / R3', desc: 'Risk tiers (R0-R3), time-bound one-time approval tokens, emergency kill-switches.' },
  { domain: 'observer', count: 8, risk: 'R0', desc: 'Host process/file/socket telemetry, agent audit observer, web DNS/headers, Tetragon eBPF stream.' },
  { domain: 'sentinel', count: 4, risk: 'R1', desc: 'Sentinel CLI adapter: SAST, CI/CD audit, supply chain scanning, report generation.' },
  { domain: 'defense', count: 5, risk: 'R2 / R3 / R4', desc: 'Lab quarantine, permission tagging, simulated isolation, automated rollback execution.' },
  { domain: 'memory', count: 11, risk: 'R0 / R1 / R2', desc: 'Incident case management, notes, SHA256 evidence integrity linking, follow-ups, canonical export.' },
];

const ADAPTERS = [
  { id: 'adapter.observer.tetragon.stream', status: 'AVAILABLE', scope: 'Real-time eBPF kernel telemetry stream consumer with sensitive kprobe filtering' },
  { id: 'adapter.sentinel.cli', status: 'AVAILABLE', scope: 'Mediated local subprocess execution of Sentinel SAST, CI/CD and supply-chain engines' },
  { id: 'adapter.observer.host', status: 'AVAILABLE', scope: 'Read-only local host inspection: processes, file checksums, and listening sockets' },
  { id: 'adapter.observer.agent', status: 'AVAILABLE', scope: 'Audit log inspection of agent operational behavior, tool calls, and policy denials' },
  { id: 'adapter.observer.web', status: 'AVAILABLE', scope: 'Network HTTP response header security validation and DNS record verification' },
  { id: 'adapter.defense.lab', status: 'AVAILABLE', scope: 'Controlled containment lab: quarantine, tagging, isolation, and determinist rollback' },
];

export default function NoartexPage() {
  const [copied, setCopied] = useState(false);
  const cloneCmd = 'git clone --recurse-submodules https://github.com/javier20dev25/NOARTEX.git';

  const handleCopy = () => {
    navigator.clipboard.writeText(cloneCmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="min-h-screen bg-white text-black font-mono selection:bg-black selection:text-white">
      {/* Top Banner */}
      <div className="bg-black text-white text-[11px] py-2 px-4 text-center tracking-widest uppercase border-b border-gray-800">
        NIGHTTRACE Security Intelligence · Product Architecture Specification · Release v0.9.2
      </div>

      {/* Navigation */}
      <nav className="flex justify-between items-center p-6 sm:p-8 border-b border-gray-100 sticky top-0 bg-white/90 backdrop-blur-md z-50">
        <div className="flex items-center gap-4">
          <Link href="/" className="flex items-center gap-3">
            <Image src="/brand/logo.png" alt="Sentinel Logo" width={32} height={32} className="object-contain mix-blend-multiply" />
            <span className="text-lg font-bold tracking-tighter uppercase">SENTINEL</span>
          </Link>
          <span className="text-gray-300">/</span>
          <span className="text-sm font-bold tracking-widest text-red-600 uppercase">NOARTEX</span>
        </div>

        <div className="hidden md:flex gap-6 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/" className="hover:line-through transition-all text-gray-500">Overview</Link>
          <Link href="/sentinel-cloud" className="hover:line-through transition-all text-gray-500">Cloud</Link>
          <Link href="/cli" className="hover:line-through transition-all text-gray-500">CLI</Link>
          <Link href="/sentinel-audit" className="hover:line-through transition-all text-gray-500">Audit</Link>
          <Link href="/sentinel-oracle" className="hover:line-through transition-all text-gray-500">Oracle</Link>
          <Link href="/nighttrace" className="text-black border-b-2 border-black pb-0.5">NIGHTTRACE</Link>
          <a
            href="https://github.com/javier20dev25/NOARTEX"
            target="_blank"
            rel="noopener noreferrer"
            className="bg-black text-white px-4 py-2 hover:bg-gray-800 transition-all"
          >
            GitHub Repo →
          </a>
        </div>
      </nav>

      {/* Hero Section */}
      <header className="pt-16 pb-12 px-6 sm:px-12 border-b border-gray-100 max-w-7xl mx-auto">
        <div className="mb-8">
          <Image src="/brand/noartex.jpg" alt="NOARTEX" width={200} height={200} className="object-contain" />
        </div>
        <div className="flex flex-wrap items-center gap-3 mb-6">
          <span className="bg-red-600 text-white text-[10px] font-bold px-3 py-1 uppercase tracking-widest">
            Autonomous Threat Defense
          </span>
          <span className="bg-gray-100 text-gray-700 text-[10px] font-bold px-3 py-1 uppercase tracking-widest">
            Release v0.9.2
          </span>
          <span className="bg-gray-100 text-gray-700 text-[10px] font-bold px-3 py-1 uppercase tracking-widest">
            220 / 220 Verification Checks Passed
          </span>
        </div>

        <h1 className="text-3xl sm:text-5xl lg:text-6xl font-bold uppercase tracking-tight leading-[1.05] mb-6">
          NOARTEX: Defensive Coordination Control Plane for AI Agents
        </h1>

        <p className="text-base sm:text-lg text-gray-600 max-w-4xl leading-relaxed mb-8">
          Infraestructura de gobernanza y plano de control que convierte agentes de IA en operadores defensivos supervisados. Diseñado específicamente para detectar, correlacionar y contener amenazas autónomas a velocidad de máquina (como la clase ARTEX) en entornos de producción y laboratorio sin incurrir en acciones destructivas no autorizadas.
        </p>

        {/* Action Panel */}
        <div className="bg-gray-50 border border-gray-200 p-6 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-6">
          <div className="flex-1 overflow-x-auto">
            <span className="text-[10px] uppercase font-bold text-gray-400 block mb-1">Clone with Natural Stack Submodules:</span>
            <code className="text-xs text-gray-900 bg-white border border-gray-200 px-3 py-2 block font-mono">
              {cloneCmd}
            </code>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={handleCopy}
              className="bg-black text-white px-6 py-3 text-xs font-bold uppercase tracking-widest hover:bg-gray-800 transition-all cursor-pointer"
            >
              {copied ? 'Copied to Clipboard' : 'Copy Clone Command'}
            </button>
            <a
              href="https://github.com/javier20dev25/NOARTEX"
              target="_blank"
              rel="noopener noreferrer"
              className="border border-black px-6 py-3 text-xs font-bold uppercase tracking-widest hover:bg-black hover:text-white transition-all text-center"
            >
              View on GitHub
            </a>
          </div>
        </div>
      </header>

      {/* Benchmark Evidence Section */}
      <section className="py-16 px-6 sm:px-12 max-w-7xl mx-auto border-b border-gray-100">
        <div className="mb-10">
          <span className="text-[10px] font-bold text-red-600 uppercase tracking-widest block mb-2">Real Wall-Clock Evidence</span>
          <h2 className="text-2xl sm:text-4xl font-bold uppercase tracking-tight">Operation Ghostpipe Response Benchmarks</h2>
          <p className="text-sm text-gray-600 mt-2 max-w-3xl">
            Medición de latencia real de reloj registrada durante la prueba de integración de ciclo cerrado continuo frente a un agente hostil tipo ARTEX (intento de lectura de credenciales y exfiltración de red).
          </p>
        </div>

        {/* Big Metric Display */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-12">
          <div className="border border-black p-6 bg-gray-50">
            <div className="text-[10px] uppercase font-bold text-gray-500 mb-2">Total Closed-Loop Latency</div>
            <div className="text-4xl font-bold text-black tracking-tight mb-1">234.95 ms</div>
            <div className="text-xs text-green-700 font-semibold">Target: &lt; 500 ms (PASS)</div>
          </div>
          <div className="border border-gray-200 p-6">
            <div className="text-[10px] uppercase font-bold text-gray-500 mb-2">Bus Dispatch Latency</div>
            <div className="text-4xl font-bold text-black tracking-tight mb-1">1.88 ms</div>
            <div className="text-xs text-green-700 font-semibold">Target: &lt; 50 ms (PASS)</div>
          </div>
          <div className="border border-gray-200 p-6">
            <div className="text-[10px] uppercase font-bold text-gray-500 mb-2">Kernel Stream Detection</div>
            <div className="text-4xl font-bold text-black tracking-tight mb-1">17.09 ms</div>
            <div className="text-xs text-green-700 font-semibold">Target: &lt; 100 ms (PASS)</div>
          </div>
          <div className="border border-gray-200 p-6">
            <div className="text-[10px] uppercase font-bold text-gray-500 mb-2">Policy Auto-Evaluation</div>
            <div className="text-4xl font-bold text-black tracking-tight mb-1">0.20 ms</div>
            <div className="text-xs text-green-700 font-semibold">Target: &lt; 10 ms (PASS)</div>
          </div>
        </div>

        {/* Detailed Benchmark Table */}
        <div className="border border-gray-200 overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-gray-200 bg-gray-50">
                <th className="p-4 font-bold uppercase tracking-wider">Pipeline Stage</th>
                <th className="p-4 font-bold uppercase tracking-wider">Module Implementation</th>
                <th className="p-4 font-bold uppercase tracking-wider text-right">Measured Latency</th>
                <th className="p-4 font-bold uppercase tracking-wider text-right">Target Boundary</th>
                <th className="p-4 font-bold uppercase tracking-wider">Operational Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {BENCHMARKS.map((b, i) => (
                <tr key={i} className="hover:bg-gray-50/50">
                  <td className="p-4 font-bold text-black">{b.stage}</td>
                  <td className="p-4 text-gray-600 font-mono text-[11px]">{b.module}</td>
                  <td className="p-4 text-right font-bold text-black">{b.measured}</td>
                  <td className="p-4 text-right text-gray-500">{b.target}</td>
                  <td className="p-4 text-gray-600">{b.description}</td>
                </tr>
              ))}
              <tr className="bg-gray-50 border-t-2 border-black font-bold">
                <td className="p-4 text-black uppercase" colSpan={2}>Complete Autonomous Defense Cycle (Detection to Containment)</td>
                <td className="p-4 text-right text-red-600 text-sm">234.95 ms</td>
                <td className="p-4 text-right text-gray-500">&lt; 500 ms</td>
                <td className="p-4 text-black">Verified end-to-end under synthetic adversarial scenario</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* Threat Model & Architectural Principles */}
      <section className="py-16 px-6 sm:px-12 max-w-7xl mx-auto border-b border-gray-100">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-start">
          <div>
            <span className="text-[10px] font-bold text-red-600 uppercase tracking-widest block mb-2">Threat Model Reality</span>
            <h2 className="text-2xl sm:text-3xl font-bold uppercase tracking-tight mb-6">
              Why Traditional SOC Paradigms Fail Against ARTEX
            </h2>
            <div className="space-y-4 text-xs sm:text-sm text-gray-600 leading-relaxed">
              <p>
                Los ciberdelincuentes despliegan agentes autónomos ofensivos (como ARTEX y suites de agentes LLM) capaces de descubrir superficies de ataque, explotar vulnerabilidades, escalar privilegios, pivotar lateralmente y exfiltrar datos a velocidad de máquina.
              </p>
              <div className="border-l-2 border-black pl-4 py-1 space-y-2">
                <div className="font-bold text-black">1. Demoras Humanas Catastróficas:</div>
                <p>El triage manual de un SOC toma minutos u horas; un agente ofensivo ejecuta cadenas de ataque completas en milisegundos.</p>
              </div>
              <div className="border-l-2 border-black pl-4 py-1 space-y-2">
                <div className="font-bold text-black">2. Riesgo de Agentes Defensivos sin Control:</div>
                <p>Otorgar acceso de shell sin restricciones a un bot de IA defensivo provoca alucinaciones destructivas, denegación de servicio no deseada o secuestro vía prompt injection.</p>
              </div>
              <div className="border-l-2 border-black pl-4 py-1 space-y-2">
                <div className="font-bold text-black">3. Aislamiento de Herramientas:</div>
                <p>Las alertas de telemetría sin correlación multi-fuente ni trazabilidad criptográfica dejan a la organización sin una línea de tiempo reproducible.</p>
              </div>
            </div>
          </div>

          <div className="bg-gray-50 border border-black p-8">
            <span className="text-[10px] font-bold uppercase tracking-widest text-gray-500 block mb-2">Core Operating Invariant</span>
            <h3 className="text-xl font-bold uppercase tracking-tight mb-4">
              &quot;The Agent Thinks; NOARTEX Governs Execution.&quot;
            </h3>
            <p className="text-xs text-gray-600 leading-relaxed mb-6">
              NOARTEX transforma la intención del agente externo (Claude, Codex, Antigravity) en transacciones estructuradas y auditables. Ningún comando se ejecuta de manera directa en el shell sin pasar por la matriz de políticas.
            </p>

            <div className="bg-white border border-gray-200 p-4 font-mono text-[11px] text-gray-800 leading-relaxed">
              <div className="text-gray-400 mb-1">{'// Transactional Execution Pipeline'}</div>
              <div className="font-bold text-black">TaskRequest</div>
              <div className="text-gray-400 pl-4">↳ Session Validation (active &amp; scope check)</div>
              <div className="text-gray-400 pl-4">↳ Fail-Closed Policy Evaluation (R0 - R3)</div>
              <div className="text-gray-400 pl-4">↳ Kill-Switch &amp; Approval Token Verification</div>
              <div className="text-gray-400 pl-4">↳ Mediated Adapter Dispatch (shell=False)</div>
              <div className="text-gray-400 pl-4">↳ Append-Only Audit Log (SHA256 hashed)</div>
              <div className="font-bold text-red-600">TaskResult (with rollback token)</div>
            </div>
          </div>
        </div>
      </section>

      {/* Conceptual Maps (Structured Box Representation) */}
      <section className="py-16 px-6 sm:px-12 max-w-7xl mx-auto border-b border-gray-100">
        <div className="mb-12">
          <span className="text-[10px] font-bold text-red-600 uppercase tracking-widest block mb-2">System Topology</span>
          <h2 className="text-2xl sm:text-4xl font-bold uppercase tracking-tight">NOARTEX Architecture &amp; Governance Maps</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
          {/* Map 1 */}
          <div className="border border-gray-200 p-6">
            <div className="text-xs font-bold uppercase tracking-wider text-black mb-2">Map 01: Layered Control Plane Architecture</div>
            <p className="text-xs text-gray-500 mb-6">Desacoplamiento entre operadores, control de políticas, inteligencia y adaptadores.</p>

            <div className="space-y-3 font-mono text-xs">
              <div className="bg-gray-100 p-3 border border-gray-300">
                <div className="font-bold text-black">1. OPERATORS &amp; INTERFACES</div>
                <div className="text-gray-600 text-[11px]">Human Admin · External AI Agents (Claude, Codex) · NOARTEX CLI</div>
              </div>
              <div className="text-center text-gray-400">↓</div>
              <div className="bg-black text-white p-3 border border-black">
                <div className="font-bold text-white">2. GOVERNED CONTROL PLANE</div>
                <div className="text-gray-300 text-[11px]">Orchestrator · Policy Engine (R0-R3) · Kill Switch · Session Mgr · JSONL Audit</div>
              </div>
              <div className="text-center text-gray-400">↓</div>
              <div className="bg-gray-100 p-3 border border-gray-300">
                <div className="font-bold text-black">3. INTELLIGENCE &amp; MEMORY</div>
                <div className="text-gray-600 text-[11px]">Event Correlator · Deterministic Triage Engine · CaseManager · Evidence Vault</div>
              </div>
              <div className="text-center text-gray-400">↓</div>
              <div className="bg-gray-100 p-3 border border-gray-300">
                <div className="font-bold text-black">4. EXECUTION ADAPTERS</div>
                <div className="text-gray-600 text-[11px]">Tetragon eBPF Stream · Sentinel CLI · Host / Web / Agent Observers · Defense Lab</div>
              </div>
            </div>
          </div>

          {/* Map 2 */}
          <div className="border border-gray-200 p-6">
            <div className="text-xs font-bold uppercase tracking-wider text-black mb-2">Map 02: Closed-Loop Threat Containment</div>
            <p className="text-xs text-gray-500 mb-6">Secuencia determinista desde la detección en kernel hasta la memoria del incidente.</p>

            <div className="space-y-4 font-mono text-xs">
              <div className="border border-gray-200 p-3">
                <span className="font-bold text-red-600 mr-2">STAGE 1:</span>
                <span className="font-bold text-black">TELEMETRY &amp; STREAMING</span>
                <p className="text-gray-500 text-[11px] mt-1">TetragonStreamAdapter intercepta kprobe de apertura sensible o socket TCP no autorizado.</p>
              </div>
              <div className="border border-gray-200 p-3">
                <span className="font-bold text-red-600 mr-2">STAGE 2:</span>
                <span className="font-bold text-black">PRIORITY BUS &amp; CORRELATION</span>
                <p className="text-gray-500 text-[11px] mt-1">ReactiveEventBus despacha con prioridad CRITICAL al correlador de línea temporal.</p>
              </div>
              <div className="border border-gray-200 p-3">
                <span className="font-bold text-red-600 mr-2">STAGE 3:</span>
                <span className="font-bold text-black">TRIAGE &amp; POLICY EVALUATION</span>
                <p className="text-gray-500 text-[11px] mt-1">TriageEngine emite CONFIRMED; PolicyEngine autoriza contención en modo AUTOMATIC.</p>
              </div>
              <div className="border border-gray-200 p-3">
                <span className="font-bold text-red-600 mr-2">STAGE 4:</span>
                <span className="font-bold text-black">CONTAINMENT &amp; CASE MEMORY</span>
                <p className="text-gray-500 text-[11px] mt-1">Aisla el artefacto, computa el plan de reversión y fija la evidencia con hash SHA256.</p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Capability Domains & Adapters */}
      <section className="py-16 px-6 sm:px-12 max-w-7xl mx-auto border-b border-gray-100">
        <div className="mb-10">
          <span className="text-[10px] font-bold text-red-600 uppercase tracking-widest block mb-2">Platform Specification</span>
          <h2 className="text-2xl sm:text-4xl font-bold uppercase tracking-tight">51 Registered Capabilities &amp; 6 Execution Adapters</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 mb-12">
          {ARCHITECTURE_DOMAINS.map((d, i) => (
            <div key={i} className="border border-gray-200 p-5 hover:border-black transition-all">
              <div className="flex justify-between items-center mb-3">
                <span className="font-bold text-sm uppercase text-black">{d.domain}</span>
                <span className="bg-gray-100 text-[10px] font-bold px-2 py-0.5">{d.count} caps</span>
              </div>
              <div className="text-[10px] text-red-600 font-bold uppercase mb-2">Risk Tier: {d.risk}</div>
              <p className="text-xs text-gray-600 leading-relaxed">{d.desc}</p>
            </div>
          ))}
        </div>

        {/* Adapters Table */}
        <div className="border border-black">
          <div className="bg-black text-white p-3 text-xs font-bold uppercase tracking-widest">
            Active Execution Adapters
          </div>
          <div className="divide-y divide-gray-200 text-xs">
            {ADAPTERS.map((a, i) => (
              <div key={i} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="font-bold text-black font-mono">{a.id}</div>
                  <div className="text-gray-600 mt-0.5">{a.scope}</div>
                </div>
                <span className="bg-green-100 text-green-800 text-[10px] font-bold px-2.5 py-1 w-fit uppercase">
                  {a.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Skills Library */}
      <section className="py-16 px-6 sm:px-12 max-w-7xl mx-auto border-b border-gray-100">
        <div className="mb-10">
          <span className="text-[10px] font-bold text-red-600 uppercase tracking-widest block mb-2">General-Purpose Defensive Skills</span>
          <h2 className="text-2xl sm:text-4xl font-bold uppercase tracking-tight">Skills Library (12 Defensive Capabilities)</h2>
          <p className="text-sm text-gray-600 mt-2 max-w-3xl">
            Twelve vendor-neutral security analysis and autonomous response skills submitted as governed tasks.
            Organized into two pillars: static audit / supply-chain vetting and real-time autonomous defense.
            All skills operate under NOARTEX fail-closed policy enforcement (R0-R3) and are independently implemented
            under Apache-2.0.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b-2 border-black">
                <th className="text-left py-2 pr-6 font-bold uppercase tracking-widest">Skill</th>
                <th className="text-left py-2 pr-6 font-bold uppercase tracking-widest">Pillar</th>
                <th className="text-left py-2 pr-6 font-bold uppercase tracking-widest">Risk Tier</th>
                <th className="text-left py-2 pr-6 font-bold uppercase tracking-widest">Description</th>
              </tr>
            </thead>
            <tbody>
              {[
                { name: 'structured-audit', pillar: 'Static Audit', tier: 'R2', desc: 'Six-phase security audit: reconnaissance, coverage mapping, vulnerability hunting, independent validation, structured findings, evidence verification.' },
                { name: 'agent-config-audit', pillar: 'Static Audit', tier: 'R1', desc: 'Static audit of agent instruction files, MCP server registrations, hook definitions, and permission manifests for secrets and misconfigurations.' },
                { name: 'egress-audit', pillar: 'Static Audit', tier: 'R2', desc: 'Outbound network access analysis: exfiltration path enumeration, egress control infrastructure gap detection, minimum required egress specification.' },
                { name: 'skill-inspection', pillar: 'Static Audit', tier: 'R2', desc: 'Third-party skill vetting before registration: prompt injection detection, privilege escalation, exfiltration indicators, supply-chain risk. Produces APPROVE / CONDITIONAL / REJECT.' },
                { name: 'false-positive-review', pillar: 'Static Audit', tier: 'R1', desc: 'Structured workflow for validating or dismissing candidate findings with rationalization rejection rules and mandatory independent re-validation.' },
                { name: 'supply-chain-evaluation', pillar: 'Supply Chain', tier: 'R2', desc: 'Lockfile integrity, package provenance, maintainer trust indicators, known-vulnerability cross-reference, and runtime fetch risk assessment.' },
                { name: 'process-isolation-audit', pillar: 'Sandboxing', tier: 'R2', desc: 'OS-level sandbox gap analysis for agent-spawned processes: filesystem, network, capability bounding, resource limits, and enforcement mechanism verification.' },
                { name: 'threat-hunt', pillar: 'Real-Time Defense', tier: 'R2', desc: 'Hypothesis-driven threat hunting across endpoint telemetry, process lineages, socket activity, and memory artifacts. Separates sensor, adversary, and third-party evidence.' },
                { name: 'observable-enrichment', pillar: 'Threat Intel', tier: 'R1', desc: 'Deep observable investigation and multi-source enrichment for IP addresses, domains, file hashes, and URLs. Implements structured analyzer contracts; never assumes unlisted items are benign.' },
                { name: 'active-response', pillar: 'Containment', tier: 'R3', desc: 'Governed real-time active defense response execution: process suspension, socket severance, IP blocking, token revocation, quarantine with pre-computed rollback plans and auto-reversion.' },
                { name: 'investigation-ledger', pillar: 'Memory and Audit', tier: 'R1', desc: 'Cryptographically verifiable investigation ledger for active security incidents. Records tool invocations, evidentiary citations, analyst hypotheses, and groundedness metrics.' },
                { name: 'runtime-anomaly-detection', pillar: 'Runtime Defense', tier: 'R2', desc: 'Continuous runtime behavioral anomaly detection evaluating streaming syscalls (execve, openat2, connect) against declarative behavioral security invariants.' },
              ].map((skill) => (
                <tr key={skill.name} className="border-b border-gray-100 hover:bg-gray-50">
                  <td className="py-3 pr-6 font-bold text-black whitespace-nowrap">{skill.name}</td>
                  <td className="py-3 pr-6 text-gray-500 whitespace-nowrap">{skill.pillar}</td>
                  <td className="py-3 pr-6">
                    <span className="bg-black text-white text-[10px] font-bold px-2 py-0.5 uppercase tracking-widest">{skill.tier}</span>
                  </td>
                  <td className="py-3 text-gray-700 leading-relaxed">{skill.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-6 text-[10px] text-gray-500 font-mono border-t border-gray-100 pt-4">
          Reference sources: Vigil SOC (Apache-2.0), AiSOC (MIT), Wazuh (GPL-2.0), TheHive and Cortex Analyzers (AGPL-3.0),
          Falco and Tetragon (Apache-2.0), Cloudflare security-audit-skill (MIT), AgentShield (MIT), Pipelock (Apache-2.0),
          NVIDIA SkillSpector (Apache-2.0), Cisco AI Defense Skill Scanner (Apache-2.0), Anthropic Sandbox Runtime (Apache-2.0),
          Trail of Bits skills (CC BY-SA 4.0 -- concepts studied, re-implemented independently).
        </div>
      </section>

      {/* Footer */}
      <footer className="p-8 sm:p-12 border-t border-gray-200 max-w-7xl mx-auto text-xs text-gray-500 flex flex-col sm:flex-row justify-between items-center gap-6">
        <div>
          Engineered by <Link href="/nighttrace" className="font-bold text-black hover:line-through">NIGHTTRACE Security Intelligence</Link> · Directed by Javier Astaroth (<a href="https://github.com/javier20dev25" className="hover:line-through text-black">@javier20dev25</a>)
        </div>
        <div className="flex gap-6 uppercase text-[10px] font-bold tracking-widest">
          <Link href="/sentinel-cloud" className="hover:text-black">Sentinel Cloud</Link>
          <Link href="/cli" className="hover:text-black">CLI</Link>
          <Link href="/sentinel-audit" className="hover:text-black">Audit</Link>
          <Link href="/sentinel-oracle" className="hover:text-black">Oracle</Link>
          <a href="https://github.com/javier20dev25/NOARTEX" className="text-black hover:line-through">GitHub</a>
        </div>
      </footer>
    </div>
  );
}
