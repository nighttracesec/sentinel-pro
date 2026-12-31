'use client';

import React from 'react';
import Link from 'next/link';
import Image from 'next/image';

interface ProductItem {
  id: string;
  name: string;
  category: string;
  repoUrl: string;
  localUrl?: string;
  logoUrl?: string;
  summary: string;
  philosophy: string;
  keySpecs: string[];
}

const PRODUCTS: ProductItem[] = [
  {
    id: 'noartex',
    name: 'NOARTEX',
    category: 'Agent Defense & Capability Governance',
    repoUrl: 'https://github.com/javier20dev25/NOARTEX',
    localUrl: '/noartex',
    logoUrl: '/brand/noartex.jpg',
    summary: 'Plano de control y gobernanza de capacidades defensivas para agentes de IA operando contra amenazas autónomas a velocidad de máquina (clase ARTEX).',
    philosophy: 'El agente piensa; NOARTEX provee capacidades y gobierna la ejecución. Transacciones estructuradas en lugar de shells arbitrarias.',
    keySpecs: ['Matriz de políticas fail-closed R0 a R3', 'Bus de eventos reactivo con preemption (< 2ms)', 'Ingesta continua de streaming eBPF Tetragon', 'Ciclo cerrado autónomo verificado en 234.95 ms', 'Memoria de casos con hashes SHA256 inmutables'],
  },
  {
    id: 'sentinel-cloud',
    name: 'Sentinel Cloud',
    category: 'Hosted Pull Request Security',
    repoUrl: 'https://github.com/javier20dev25/sentinel-cloud',
    localUrl: '/sentinel-cloud',
    logoUrl: '/brand/logo.png',
    summary: 'Servicio web para análisis de pull requests, detección de patrones maliciosos en AST, evidencia de ejecución y colaboración en equipos de desarrollo.',
    philosophy: 'Supervisión en el punto de cambio de código. Auditoría rigurosa antes de que cualquier commit sea integrado a ramas protegidas.',
    keySpecs: ['Detección de patrones maliciosos en AST', 'Mapeo de superficie de ataque de dependencias', 'Integración nativa con GitHub Apps y webhooks', 'Firmas HMAC de certificación en reportes'],
  },
  {
    id: 'sentinel-cli',
    name: 'Sentinel CLI',
    category: 'Local & CI/CD Security Scanner',
    repoUrl: 'https://github.com/javier20dev25/sentinel-cli',
    localUrl: '/cli',
    logoUrl: '/brand/logo.png',
    summary: 'Herramienta de análisis estático local y en pipelines de integración continua para código fuente, manifiestos de paquetes y workflows de GitHub Actions.',
    philosophy: 'Operación completamente local sin requerir credenciales en la nube por defecto. Cero fricción para desarrolladores en terminal.',
    keySpecs: ['Escaneo SAST orientado a patrones maliciosos', 'Auditoría de cadenas de suministro (npm, pnpm, pip)', 'Hardening de GitHub Actions (inyección de scripts, checkout inseguro)', 'Salida determinista en terminal, JSON, CSV y SARIF'],
  },
  {
    id: 'sentinel-runtime',
    name: 'Sentinel Runtime',
    category: 'eBPF Behavioral Telemetry & Observability',
    repoUrl: 'https://github.com/javier20dev25/sentinel-runtime',
    logoUrl: '/brand/logo.png',
    summary: 'Demonio de observación de procesos y sockets a nivel kernel Linux mediante Tetragon eBPF, con cadena de custodia SQLite a prueba de manipulación.',
    philosophy: 'Verificación empírica de lo que realmente se ejecuta en el kernel. Un sensor degradado nunca debe reportar un sistema limpio.',
    keySpecs: ['Ingesta de eventos eBPF (kprobes openat, vfs_read, tcp_connect)', 'Validación estricta de Event Contract v2', 'Base de datos de eventos SQLite protegida por límites systemd', 'Publicación controlada a Sentinel Cloud o almacenamiento local'],
  },
  {
    id: 'sentinel-audit',
    name: 'Sentinel Audit',
    category: 'Audit Orchestration & Evidence Engine',
    repoUrl: 'https://github.com/javier20dev25/sentinel-audit',
    localUrl: '/sentinel-audit',
    logoUrl: '/brand/audit.svg',
    summary: 'Orquestador de auditorías de seguridad que fija el commit SHA auditado, coordina analizadores especializados y reserva la adjudicación a una persona.',
    philosophy: 'Cobertura explícita. Correlación determinista entre analizadores estáticos sin inventar causalidades ni depender de alucinaciones de IA.',
    keySpecs: ['Enrutamiento selectivo a CodeQL, Semgrep, Trivy, Zizmor', 'Registro estricto de áreas no cubiertas (coverage gaps)', 'Panel local Pulse con distribución de severidades', 'Trazabilidad criptográfica de hallazgos'],
  },
  {
    id: 'sentinel-oracle',
    name: 'Sentinel Oracle',
    category: 'Hardware-Enforced Merge Authorization',
    repoUrl: 'https://github.com/javier20dev25/sentinel-oracle',
    localUrl: '/sentinel-oracle',
    logoUrl: '/brand/oracle.png',
    summary: 'Servidor aislado que custodia las credenciales de merge y exige confirmación física WebAuthn/FIDO2 desde un dispositivo independiente.',
    philosophy: 'Separación estricta de autoridades. Ni un atacante con acceso al repositorio ni un bot de CI pueden fusionar código sin una clave física humana.',
    keySpecs: ['Soporte de credenciales WebAuthn / FIDO2 por hardware', 'Aislamiento de tokens de merge en servidor independiente', 'Inspección previa de reportes de seguridad antes de firmar', 'Protección contra toma de control de cuentas y pipelines'],
  },
  {
    id: 'sentinel-benchmark',
    name: 'Sentinel Benchmark & Decoys',
    category: 'Evaluation Suites & Honeypot Labs',
    repoUrl: 'https://github.com/javier20dev25/sentinel-benchmark',
    logoUrl: '/brand/logo.png',
    summary: 'Suite agnóstica de 50 vectores de evasión en 10 categorías y laboratorio de canarios sintéticos para medir empíricamente puntos ciegos en escáneres.',
    philosophy: 'Poner a prueba las herramientas antes de confiar en ellas. La seguridad no se asume, se mide con adversarios controlados.',
    keySpecs: ['50 vectores de prueba de evasión SAST', 'Canarios y secretos sintéticos para validar detección', 'Medición comparativa entre escáneres comerciales y abiertos', 'Totalmente reproducible en entornos aislados'],
  },
  {
    id: 'sigweld',
    name: 'Sigweld',
    category: 'Crypto-Agile Artifact Trust Infrastructure',
    repoUrl: 'https://github.com/javier20dev25/sigweld',
    localUrl: '/sigweld',
    logoUrl: '/brand/sigweld.jpg',
    summary: 'Infraestructura local-first y CLI para firmar, inspeccionar y bloquear artefactos con Ed25519 + ML-DSA-65/87 (FIPS 204), Gatekeeper de producción (Kubernetes / APIs), protección Anti-Replay y Bóveda de Agilidad Criptográfica.',
    philosophy: 'No depender de que un algoritmo sea perfecto para siempre. Separar validez matemática, confianza del firmante, política vigente y frescura anti-replay, con rotación centralizada sin tocar pipelines.',
    keySpecs: [
      'Firma híbrida Ed25519 + ML-DSA-65 / ML-DSA-87 (FIPS 204): ~3.40 ms verificación criptográfica híbrida pura (~3.58 ms con JCS + _weld)',
      'Production Gatekeeper (sigweld gatekeeper) para Kubernetes ValidatingAdmissionWebhook, API gateways y paquetes (fail-closed 403) con telemetría sigweld-audit/v1 hacia Sentinel Runtime',
      'Protección Anti-Replay (ReplayGuard): nonces de un solo uso con TTL acotado, expiración, secuencias monotónicas y aislamiento por audience/migración',
      'Bóveda de Agilidad Criptográfica (sigweld vault) para rotar perfiles PQC, llaves o revocar keyids en un comando/API sin modificar pipelines',
      'Validado con 12 suites de pruebas, 100 vectores Red Team adversariales y estrés de 2,000 operaciones concurrentes + fallos TCP',
    ],
  },
];

export default function NighttracePage() {
  return (
    <div className="min-h-screen bg-black text-gray-200 font-mono selection:bg-red-900 selection:text-white">
      {/* Top Banner */}
      <div className="border-b border-gray-900 bg-zinc-950 px-4 py-2 text-center text-[10px] uppercase tracking-widest text-gray-400">
        NIGHTTRACE Security Intelligence · Autonomous Threat Governance &amp; Defensive Engineering
      </div>

      {/* Navigation */}
      <nav className="sticky top-0 z-50 flex items-center justify-between border-b border-gray-900 bg-black/90 px-6 py-5 backdrop-blur-md sm:px-10">
        <div className="flex items-center gap-4">
          <Image
            src="/brand/nighttrace.jpg"
            alt="NIGHTTRACE Patch"
            width={40}
            height={40}
            className="rounded-full border border-red-900/60 object-cover"
          />
          <div>
            <div className="text-sm font-bold tracking-tight text-white uppercase">NIGHTTRACE</div>
            <div className="text-[9px] uppercase tracking-widest text-red-500">Security Intelligence</div>
          </div>
        </div>

        <div className="hidden items-center gap-6 text-[10px] font-bold uppercase tracking-widest md:flex">
          <Link href="/" className="text-gray-400 transition-colors hover:text-white">Sentinel Home</Link>
          <Link href="/noartex" className="text-red-500 transition-colors hover:text-red-400">NOARTEX</Link>
          <Link href="/sentinel-cloud" className="text-gray-400 transition-colors hover:text-white">Cloud</Link>
          <Link href="/cli" className="text-gray-400 transition-colors hover:text-white">CLI</Link>
          <Link href="/sentinel-audit" className="text-gray-400 transition-colors hover:text-white">Audit</Link>
          <Link href="/sentinel-oracle" className="text-gray-400 transition-colors hover:text-white">Oracle</Link>
          <a
            href="mailto:nighttracesec@gmail.com"
            className="border border-red-900/80 bg-red-950/40 px-3 py-1.5 text-red-300 transition-colors hover:bg-red-900 hover:text-white"
          >
            nighttracesec@gmail.com
          </a>
        </div>
      </nav>

      {/* Hero Header */}
      <header className="mx-auto max-w-6xl border-b border-gray-900 px-6 py-16 sm:px-10 lg:py-24">
        <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <div className="mb-4 inline-block border border-red-900/80 bg-red-950/30 px-3 py-1 text-[10px] font-bold tracking-widest text-red-400 uppercase">
              Security Research &amp; Defensive Systems
            </div>
            <h1 className="mb-6 text-3xl font-bold tracking-tight text-white uppercase sm:text-5xl lg:text-6xl">
              NIGHTTRACE Security Intelligence
            </h1>
            <p className="mb-8 max-w-2xl text-xs leading-relaxed text-gray-400 sm:text-sm">
              Iniciativa de investigación e ingeniería de seguridad orientada a gobernar planos de control, proteger pipelines de entrega y neutralizar amenazas autónomas a velocidad de máquina en entornos de producción y laboratorio.
            </p>

            <div className="grid grid-cols-1 gap-4 border border-gray-900 bg-zinc-950/70 p-5 sm:grid-cols-3">
              <div>
                <div className="text-[10px] uppercase text-gray-500">Motto Operativo</div>
                <div className="text-xs font-bold text-red-500 tracking-wider mt-1">MONITOR · ANALYZE · PROTECT</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-gray-500">Dirección y Liderazgo</div>
                <div className="text-xs font-bold text-white mt-1">Javier Astaroth (@javier20dev25)</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-gray-500">Contacto Directo</div>
                <a href="mailto:nighttracesec@gmail.com" className="text-xs font-bold text-gray-300 hover:text-white mt-1 block">
                  nighttracesec@gmail.com
                </a>
              </div>
            </div>
          </div>

          <div className="flex justify-center">
            <div className="relative p-2 border border-gray-900 bg-zinc-950">
              <Image
                src="/brand/nighttrace.jpg"
                alt="NIGHTTRACE Insignia"
                width={280}
                height={280}
                className="border border-red-900/40 object-cover shadow-2xl"
                priority
              />
              <div className="mt-2 text-center text-[10px] uppercase tracking-widest text-gray-500 font-bold">
                Insignia Oficial NIGHTTRACE
              </div>
            </div>
          </div>
        </div>
      </header>

      {/* Engineering Philosophy */}
      <section className="mx-auto max-w-6xl border-b border-gray-900 px-6 py-16 sm:px-10">
        <div className="mb-10">
          <span className="text-[10px] font-bold uppercase tracking-widest text-red-500 block mb-2">Core Doctrine</span>
          <h2 className="text-xl font-bold uppercase tracking-tight text-white sm:text-3xl">Principios de Ingeniería Defensiva</h2>
        </div>

        <div className="grid grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-4">
          <div className="border border-gray-900 bg-zinc-950 p-5">
            <div className="text-[10px] font-bold text-red-500 uppercase mb-2">01. Fail-Closed Absoluto</div>
            <div className="text-xs font-bold text-white mb-2 uppercase">Denegación por Defecto</div>
            <p className="text-[11px] leading-relaxed text-gray-400">
              Ante una falla en un sensor, falta de conexión o ausencia de regla, el sistema deniega la acción. Ninguna herramienta asume limpieza por falta de visibilidad.
            </p>
          </div>

          <div className="border border-gray-900 bg-zinc-950 p-5">
            <div className="text-[10px] font-bold text-red-500 uppercase mb-2">02. Evidencia Reproducible</div>
            <div className="text-xs font-bold text-white mb-2 uppercase">Sin Causalidad Inventada</div>
            <p className="text-[11px] leading-relaxed text-gray-400">
              Cada alerta y veredicto está respaldado por hashes SHA256 inmutables, telemetría eBPF observable o ASTs demostrables. Se prohíben las alucinaciones heurísticas.
            </p>
          </div>

          <div className="border border-gray-900 bg-zinc-950 p-5">
            <div className="text-[10px] font-bold text-red-500 uppercase mb-2">03. Gobernanza de Agentes</div>
            <div className="text-xs font-bold text-white mb-2 uppercase">Límites de Ejecución</div>
            <p className="text-[11px] leading-relaxed text-gray-400">
              Los agentes de IA defensivos razonan; la infraestructura de NIGHTTRACE gobierna la ejecución. Ningún agente puede auto-asignarse privilegios o ejecutar shells ad-hoc.
            </p>
          </div>

          <div className="border border-gray-900 bg-zinc-950 p-5">
            <div className="text-[10px] font-bold text-red-500 uppercase mb-2">04. Cero Marketing Fluff</div>
            <div className="text-xs font-bold text-white mb-2 uppercase">Ingeniería Rigurosa</div>
            <p className="text-[11px] leading-relaxed text-gray-400">
              No publicamos afirmaciones no demostradas. Cada capacidad declarada cuenta con suites de pruebas públicas y métricas verificables de latencia y cobertura.
            </p>
          </div>
        </div>
      </section>

      {/* Systems & Products Portfolio */}
      <section className="mx-auto max-w-6xl border-b border-gray-900 px-6 py-16 sm:px-10">
        <div className="mb-10">
          <span className="text-[10px] font-bold uppercase tracking-widest text-red-500 block mb-2">Technical Portfolio</span>
          <h2 className="text-xl font-bold uppercase tracking-tight text-white sm:text-3xl">Sistemas y Herramientas Desarrolladas</h2>
          <p className="mt-2 text-xs text-gray-400 max-w-2xl">
            Cada producto opera como una entidad independiente y autocontenida, o en conjunto formando un plano de defensa coordinado.
          </p>
        </div>

        <div className="space-y-6">
          {PRODUCTS.map((prod) => (
            <div key={prod.id} className="border border-gray-900 bg-zinc-950 p-6 transition-colors hover:border-gray-800">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
                <div>
                  <div className="flex items-center gap-3">
                    {prod.logoUrl && (
                      <img
                        src={prod.logoUrl}
                        alt={`${prod.name} logo`}
                        className="h-9 w-9 rounded border border-gray-800 bg-black object-cover shrink-0"
                      />
                    )}
                    <h3 className="text-lg font-bold text-white uppercase">{prod.name}</h3>
                    <span className="border border-red-900/60 bg-red-950/20 px-2 py-0.5 text-[9px] font-bold text-red-400 uppercase">
                      {prod.category}
                    </span>
                  </div>
                  <div className="text-xs text-gray-400 mt-1">{prod.summary}</div>
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  {prod.localUrl && (
                    <Link
                      href={prod.localUrl}
                      className="border border-gray-800 px-3 py-1.5 text-[10px] font-bold uppercase text-gray-300 hover:border-white hover:text-white"
                    >
                      Ver Página →
                    </Link>
                  )}
                  <a
                    href={prod.repoUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="border border-red-900 bg-red-950/40 px-3 py-1.5 text-[10px] font-bold uppercase text-red-300 hover:bg-red-900 hover:text-white"
                  >
                    GitHub
                  </a>
                </div>
              </div>

              <div className="border-t border-gray-900 pt-3 mt-3">
                <div className="text-[10px] uppercase font-bold text-gray-500 mb-1">Filosofía de Diseño:</div>
                <div className="text-xs text-gray-300 mb-3">{prod.philosophy}</div>

                <div className="flex flex-wrap gap-2">
                  {prod.keySpecs.map((spec, sidx) => (
                    <span key={sidx} className="bg-black border border-gray-900 text-[10px] text-gray-400 px-2.5 py-1">
                      {spec}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Contact & Inquiries */}
      <section className="mx-auto max-w-6xl px-6 py-16 sm:px-10">
        <div className="border border-gray-900 bg-zinc-950 p-8 sm:p-12">
          <span className="text-[10px] font-bold uppercase tracking-widest text-red-500 block mb-2">Technical Channel</span>
          <h2 className="text-xl font-bold uppercase tracking-tight text-white sm:text-2xl mb-4">Contacto Institucional</h2>
          
          <p className="text-xs text-gray-400 leading-relaxed max-w-3xl mb-6">
            NIGHTTRACE Security Intelligence no ofrece servicios comerciales de marketing ni paquetes de consultoría genéricos. Nuestro canal oficial está reservado para consultas técnicas sobre arquitectura, colaboración en investigación abierta de seguridad y divulgación coordinada de vulnerabilidades (CVD).
          </p>

          <div className="flex flex-col sm:flex-row sm:items-center gap-6">
            <div>
              <div className="text-[10px] uppercase text-gray-500 font-bold mb-1">Correo Electrónico Oficial:</div>
              <a
                href="mailto:nighttracesec@gmail.com"
                className="text-base sm:text-lg font-bold text-red-400 hover:text-red-300 underline font-mono"
              >
                nighttracesec@gmail.com
              </a>
            </div>

            <div className="sm:border-l sm:border-gray-800 sm:pl-6">
              <div className="text-[10px] uppercase text-gray-500 font-bold mb-1">Perfil del Director Técnico:</div>
              <a
                href="https://github.com/javier20dev25"
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm font-bold text-white hover:text-gray-300 underline"
              >
                github.com/javier20dev25
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-gray-900 bg-black px-6 py-10 sm:px-10 text-[11px] text-gray-500">
        <div className="mx-auto max-w-6xl flex flex-col sm:flex-row justify-between items-center gap-4">
          <div>
            &copy; {new Date().getFullYear()} NIGHTTRACE Security Intelligence · All rights reserved · Directed by Javier Astaroth
          </div>
          <div className="flex gap-6 uppercase text-[10px] font-bold tracking-widest text-gray-400">
            <Link href="/" className="hover:text-white">Sentinel Home</Link>
            <Link href="/noartex" className="hover:text-white">NOARTEX</Link>
            <Link href="/sentinel-cloud" className="hover:text-white">Cloud</Link>
            <Link href="/cli" className="hover:text-white">CLI</Link>
            <a href="https://github.com/javier20dev25" className="hover:text-white">GitHub</a>
          </div>
        </div>
      </footer>
    </div>
  );
}
