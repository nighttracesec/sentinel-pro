import type { Metadata } from 'next';
import Image from 'next/image';
import Link from 'next/link';

const pageUrl = 'https://sentinel-psi-nine.vercel.app/sentinel-audit';
const productSchema = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'Sentinel Audit',
  applicationCategory: 'DeveloperApplication',
  description: 'Orquestador de auditorías de seguridad que fija el commit, registra analizadores, cobertura y evidencia, y deja la adjudicación final a una persona.',
  url: pageUrl,
  codeRepository: 'https://github.com/javier20dev25/sentinel-audit',
  isPartOf: { '@type': 'SoftwareApplication', name: 'Sentinel Security Ecosystem', url: 'https://sentinel-psi-nine.vercel.app/' },
};

export const metadata: Metadata = {
  title: 'Sentinel Audit | Auditorías de seguridad con evidencia y cobertura',
  description: 'Fija el commit auditado, coordina Sentinel Cloud y analizadores especializados, registra cobertura y conserva evidencia para revisión humana. El panel local añade Pulse, distribución de severidad, enlaces a la evidencia y separación heurística entre comportamiento malicioso y defectos de seguridad.',
  keywords: ['Sentinel Audit', 'auditoría de seguridad de código', 'orquestación SAST', 'CodeQL', 'Semgrep', 'Zizmor', 'cobertura de analizadores', 'evidencia de seguridad', 'Pulse', 'panel de evidencias', 'clasificación de señales'],
  alternates: { canonical: '/sentinel-audit' },
  openGraph: {
    type: 'website',
    url: pageUrl,
    siteName: 'Sentinel Security Ecosystem',
    title: 'Sentinel Audit | Auditorías de seguridad con evidencia',
    description: 'Un flujo reproducible que registra qué se analizó, qué evidencia se obtuvo y qué quedó sin cobertura.',
  },
};

const PIPELINE_NODES = [
  { id: 'preflight', step: '01', title: 'Preflight & Pin', desc: 'Fija el commit SHA (40 chars) y verifica canal de divulgación y analizadores disponibles.' },
  { id: 'primary', step: '02', title: 'Sentinel Sensor', desc: 'Motor primario de señales de comportamiento (AST taint, sink semantics, regex packs).' },
  { id: 'specialists', step: '03', title: 'Especialistas', desc: 'Enrutamiento selectivo: CodeQL (dataflow), Semgrep (patrones), Trivy/OSV (SCA), Zizmor (CI/CD), Bandit, ShellCheck.' },
  { id: 'correlation', step: '04', title: 'Correlación', desc: 'Fusión determinista de lentes. Corroboración cruzada sin alucinaciones.' },
  { id: 'adjudication', step: '05', title: 'Adjudicación Humana', desc: 'Revisión final de cobertura, limitaciones y evidencia antes de cualquier reporte.' },
];

const ORCHESTRATED_TOOLS = [
  { name: 'Sentinel Cloud Worker Engine', role: 'Sensor Primario de Comportamiento', authority: 'Signal Only', desc: 'Extrae señales primarias AST, flujos de ejecución y vectores de supply chain. Cobertura explícita, nunca asume limpio.' },
  { name: 'CodeQL', role: 'Dataflow & Reachability Authority', authority: 'Corroborating', desc: 'Valida caminos completos fuente-a-sumidero (source-to-sink) en código fuente con análisis de grafos profundos.' },
  { name: 'Semgrep', role: 'Pattern & AST Semantics Authority', authority: 'Corroborating', desc: 'Corrobora construcciones sintácticas específicas y configuraciones peligrosas contra reglas locales versionadas.' },
  { name: 'Bandit', role: 'Python Sink Semantics', authority: 'Corroborating', desc: 'Especialista de bajo nivel para invocaciones inseguras en el ecosistema Python.' },
  { name: 'ShellCheck', role: 'Shell Script Linter', authority: 'Lint Only', desc: 'Identifica inyecciones y fallas de entrecomillado en scripts CI/CD; nunca promueve sin flujo de datos.' },
  { name: 'Trivy', role: 'SCA & Secrets Discovery', authority: 'Contextual', desc: 'Audita dependencias conocidas, manifiestos de paquetes y secretos expuestos.' },
  { name: 'OSV', role: 'Open Source Vulnerability Intel', authority: 'Contextual', desc: 'Enriquece candidatos con inteligencia de vulnerabilidades abiertas y CVEs existentes.' },
  { name: 'Zizmor', role: 'CI/CD Workflow Hardening', authority: 'Corroborating', desc: 'Audita workflows de GitHub Actions: permisos excesivos, checkout de PR no confiable, artefactos y expresiones inyectables.' },
];

const COMMANDS = [
  { cmd: 'sentinel-audit web', desc: 'Abre el panel local en loopback con repos, PRs, severidad, evidencia y activación de Pulse.' },
  { cmd: 'node audit-runner.js doctor', desc: 'Diagnostica salud de herramientas, conectividad y configuraciones locales.' },
  { cmd: 'node audit-runner.js preflight <repo> --commit <sha>', desc: 'Verifica árbol git limpio, SHA de 40 caracteres y superficie analizable.' },
  { cmd: 'node audit-runner.js run <repo> --commit <sha> --routing file', desc: 'Ejecuta pipeline completo con enrutamiento selectivo por archivo.' },
  { cmd: 'node audit-runner.js specialists <dir> --only codeql,semgrep', desc: 'Ejecuta analizadores corroborantes sobre las señales promovidas.' },
  { cmd: 'node audit-runner.js report <dir>', desc: 'Genera expediente con desglose exacto de qué se auditó y qué quedó sin cobertura.' },
  { cmd: 'node audit-runner.js adjudicate <dir> --candidate SAR-0001 --disposition CONFIRMED_SECURITY_ISSUE', desc: 'Adjudicación por analista humano con registro inmutable de racional.' },
];

export default function SentinelAuditPage() {
  return (
    <div className="min-h-screen bg-white text-black font-mono selection:bg-black selection:text-white">
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(productSchema) }} />

      {/* Header / Nav idéntico al estilo de LandingPage */}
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
            Audit
          </span>
        </div>

        <div className="hidden md:flex gap-8 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/sentinel-cloud" className="hover:line-through transition-all">Cloud</Link>
          <Link href="/cli" className="hover:line-through transition-all">CLI</Link>
          <Link href="/sentinel-audit" className="text-violet-600 font-black hover:line-through transition-all">Audit</Link>
          <Link href="/sentinel-oracle" className="hover:line-through transition-all">Oracle</Link>
          <Link href="/demo-comparison" className="text-red-600 font-bold hover:line-through transition-all">Demo PR #12</Link>
          <Link href="/policies" className="hover:line-through transition-all">Políticas</Link>
          <a 
            href="https://github.com/javier20dev25/sentinel-audit" 
            target="_blank" 
            rel="noopener noreferrer" 
            className="bg-black text-white px-6 py-2 hover:bg-gray-800 transition-all text-[10px] uppercase font-bold tracking-widest"
          >
            GitHub Repo →
          </a>
        </div>
      </nav>

      {/* Hero Section */}
      <header className="border-b border-gray-100 px-8 py-20 max-w-7xl mx-auto">
        <div className="flex flex-wrap items-center gap-3 mb-6">
          <span className="border-2 border-black text-black text-[10px] font-black px-3 py-1 uppercase tracking-[0.2em]">
            Sentinel Audit // Spec Técnica
          </span>
          <span className="border border-gray-300 text-gray-600 text-[10px] font-bold px-3 py-1 uppercase tracking-widest">
            v1.4.0 • BUSL-1.1
          </span>
          <span className="text-[10px] text-gray-400 font-mono">
            Terminal-First Audit Orchestrator
          </span>
        </div>

        <h1 className="text-5xl md:text-7xl font-bold uppercase tracking-tighter leading-[0.95] mb-8">
          Que un escaneo diga<br />
          <span className="text-violet-600">exactamente qué revisó.</span>
        </h1>

        <p className="text-sm md:text-base text-gray-600 max-w-3xl leading-relaxed mb-8">
          Sentinel Audit fija el commit auditado (SHA completo de 40 caracteres), coordina analizadores especializados 
          (CodeQL, Semgrep, Trivy, OSV, Zizmor, Bandit, ShellCheck) contra el motor primario, registra la cobertura real de cada herramienta 
          y conserva la evidencia reproducible. Su panel local añade Pulse para enviar el checkout fijado a Sentinel Cloud,
          distribución de severidad, enlaces directos a la evidencia en GitHub y una separación heurística entre indicadores
          de comportamiento malicioso y defectos de seguridad. Jamás declara un repositorio &quot;limpio&quot; cuando un analizador
          falló o fue omitido.
        </p>

        <div className="flex flex-wrap gap-4">
          <a
            href="https://github.com/javier20dev25/sentinel-audit"
            target="_blank"
            rel="noopener noreferrer"
            className="bg-black text-white px-8 py-3.5 font-bold uppercase text-xs tracking-widest hover:bg-gray-800 transition-all shadow-[6px_6px_0px_0px_rgba(0,0,0,0.15)]"
          >
            Ver Repositorio GitHub →
          </a>
          <a
            href="#pipeline"
            className="border-2 border-black text-black px-8 py-3.5 font-bold uppercase text-xs tracking-widest hover:bg-gray-100 transition-all"
          >
            Ver Gráfica del Pipeline ↓
          </a>
        </div>
      </header>

      {/* Gráfica Conductual del Pipeline (Arquitectura Visual) */}
      <section id="pipeline" className="border-b border-gray-100 px-8 py-20 bg-gray-50/50">
        <div className="max-w-7xl mx-auto">
          <div className="mb-12">
            <span className="text-[10px] font-black uppercase tracking-[0.25em] text-violet-600">01 // Flujo de Ejecución</span>
            <h2 className="text-3xl font-bold uppercase tracking-tight mt-2">Gráfica Conductual del Pipeline</h2>
            <p className="text-xs text-gray-500 mt-2 max-w-2xl">
              De preflight determinista hasta la adjudicación humana. Ninguna señal se promueve a candidato sin una autoridad corroborante real.
            </p>
          </div>

          {/* Diagrama de Flujo Paso a Paso */}
          <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
            {PIPELINE_NODES.map((node, i) => (
              <div key={node.id} className="relative border-2 border-black bg-white p-5 flex flex-col justify-between shadow-[4px_4px_0px_0px_rgba(0,0,0,0.08)]">
                <div>
                  <div className="flex justify-between items-center mb-3 border-b border-gray-100 pb-2">
                    <span className="text-lg font-black text-violet-600">{node.step}</span>
                    <span className="text-[9px] font-bold uppercase tracking-wider text-gray-400">FASE {i + 1}</span>
                  </div>
                  <h3 className="text-xs font-bold uppercase tracking-wider text-black mb-2">{node.title}</h3>
                  <p className="text-[11px] text-gray-600 leading-relaxed">{node.desc}</p>
                </div>
                <div className="mt-4 pt-3 border-t border-gray-100 text-[9px] font-mono text-gray-400">
                  {i === 0 && 'FAIL-CLOSED'}
                  {i === 1 && 'AST TAINT'}
                  {i === 2 && 'SPECIALISTS'}
                  {i === 3 && 'CROSS-MATCH'}
                  {i === 4 && 'HUMAN-GATE'}
                </div>
              </div>
            ))}
          </div>

          {/* Estados de Cobertura y Veredictos */}
          <div className="mt-8 border border-gray-200 bg-white p-6">
            <div className="text-xs font-bold uppercase tracking-wider text-black mb-4">Veredictos Inmutables de Cobertura</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4 text-xs font-mono">
              <div className="border border-emerald-300 bg-emerald-50/50 p-3">
                <div className="font-bold text-emerald-800">CLEAN_WITH_FULL_COVERAGE</div>
                <div className="text-[10px] text-emerald-700 mt-1">Todas las herramientas aplicables corrieron al 100% y no hay candidatos.</div>
              </div>
              <div className="border border-amber-300 bg-amber-50/50 p-3">
                <div className="font-bold text-amber-800">CLEAN_WITH_LIMITATIONS</div>
                <div className="text-[10px] text-amber-700 mt-1">Sin candidatos abiertos, pero una herramienta tuvo cobertura reducida o parcial.</div>
              </div>
              <div className="border border-red-300 bg-red-50/50 p-3">
                <div className="font-bold text-red-800">CANDIDATES_FOUND</div>
                <div className="text-[10px] text-red-700 mt-1">Existen hipótesis de seguridad corroboradas que requieren decisión humana.</div>
              </div>
              <div className="border border-gray-300 bg-gray-50 p-3">
                <div className="font-bold text-gray-800">PARTIAL_ANALYSIS</div>
                <div className="text-[10px] text-gray-600 mt-1">Al menos un analizador aplicable falló o no pudo terminar. Nunca se llama limpio.</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Panel local y evidencia accionable */}
      <section id="dashboard" className="border-b border-gray-100 px-8 py-20 max-w-7xl mx-auto">
        <div className="mb-12">
          <span className="text-[10px] font-black uppercase tracking-[0.25em] text-violet-600">02 // Panel Local</span>
          <h2 className="text-3xl font-bold uppercase tracking-tight mt-2">Evidencia que se puede abrir, no solo leer</h2>
          <p className="text-xs text-gray-500 mt-2 max-w-2xl">
            El dashboard se ejecuta en loopback, guarda los expedientes en SQLite y mantiene separados el motor elegido,
            la cobertura de cada especialista y la referencia Lite del diff.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {[
            { tag: 'PULSE', title: 'Activar con la clave existente', desc: 'Si ya hay una clave local, Activar Pulse abre la configuración con el endpoint público precargado, habilita la política local y encadena el escaneo del PR seleccionado. Un endpoint explícito o SENTINEL_CLOUD_URL sigue teniendo prioridad.' },
            { tag: 'INVENTARIO', title: 'Repos, PRs y severidad', desc: 'Cada repositorio muestra su conteo de PRs abiertos cuando GitHub lo permite. El inventario de PRs resume la composición de severidad en un donut con conteos y porcentajes, no solo un total.' },
            { tag: 'EVIDENCIA', title: 'Enlaces a GitHub y señales', desc: 'Cada hallazgo enlaza al archivo y la línea del commit fijado cuando la ruta es segura. Las observaciones que no llegaron a candidato conservan sus señales fuente y el JSON normalizado.' },
            { tag: 'CERO HALLAZGOS', title: 'Un cero explícito', desc: 'Un escaneo sin hallazgos muestra qué motores corrieron y qué cobertura quedó pendiente. No implica que el cambio esté libre de vulnerabilidades y no se presenta como tal.' },
            { tag: 'NATURALEZA', title: 'Malicioso vs. defecto', desc: 'Una heurística sobre el texto y la categoría separa indicadores de comportamiento malicioso de defectos de seguridad, con un cubo sin clasificar. No atribuye intención ni sustituye la revisión humana.' },
            { tag: 'COBERTURA', title: 'Nada se vuelve limpio por omisión', desc: 'Completado, parcial, fallido, no disponible y no ejecutado son estados distintos. Una herramienta omitida o caída degrada el veredicto en lugar de desaparecer del reporte.' },
          ].map((item) => (
            <article key={item.tag} className="border-2 border-black bg-white p-5 shadow-[4px_4px_0px_0px_rgba(0,0,0,0.08)]">
              <span className="inline-block bg-black text-white text-[9px] font-black px-2 py-1 uppercase tracking-[0.18em]">{item.tag}</span>
              <h3 className="text-xs font-bold uppercase tracking-wider text-black mt-4 mb-2">{item.title}</h3>
              <p className="text-[11px] text-gray-600 leading-relaxed">{item.desc}</p>
            </article>
          ))}
        </div>

        {/* Banner de comando de activación de interfaz web */}
        <div className="mt-12 bg-neutral-900 text-white p-6 border-2 border-black flex flex-col md:flex-row items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
              <span className="text-[10px] font-black uppercase tracking-widest text-emerald-400">Comando de Activación</span>
            </div>
            <h3 className="text-sm font-bold uppercase tracking-tight text-white mt-1">Inicia la consola visual de auditoría local</h3>
            <p className="text-[11px] text-neutral-400 mt-1 max-w-xl">
              Se enlaza exclusivamente a loopback (127.0.0.1:4317), sincroniza automáticamente la sesión activa de GitHub CLI y almacena los expedientes en SQLite local.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <code className="bg-black border border-neutral-700 px-4 py-2.5 text-xs text-emerald-400 font-mono font-bold select-all tracking-wide">
              sentinel-audit web
            </code>
          </div>
        </div>

        {/* Galería completa de 10 pantallas de la consola web */}
        <div className="mt-16">
          <div className="mb-8">
            <span className="text-[10px] font-black uppercase tracking-[0.25em] text-violet-600">02.1 // Tour Visual de la Interfaz</span>
            <h3 className="text-2xl font-bold uppercase tracking-tight mt-1">Inspección de las 10 Secciones Operativas</h3>
            <p className="text-xs text-gray-500 mt-1">
              Capturas de la consola en ejecución real sobre repositorios, Pull Requests y trazabilidad de evidencia inmutable.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            {[
              {
                id: '01',
                title: 'Escáner e Inventario de Repositorios',
                tag: 'REPOSITORIOS & PRs',
                img: '/sentinel-audit/01-sentinel-audit-web-repos-scanner.png',
                desc: 'Inventario automático de repositorios sincronizados mediante sesión activa de gh CLI (javier20dev25). Muestra estado de especialistas detectados (7/7), base de datos SQLite conectada y panel de escaneo directo de Pull Requests.'
              },
              {
                id: '02',
                title: 'Veredicto y Clasificación Heurística',
                tag: 'TRIAGE & SEVERIDAD',
                img: '/sentinel-audit/02-sentinel-audit-web-veredicto-senales.png',
                desc: 'Separación heurística transparente entre indicadores de comportamiento malicioso, defectos de seguridad convencionales y señales sin clasificar, con cálculo explícito de riesgo de entrada.'
              },
              {
                id: '03',
                title: 'Ruta de Evidencia y Hashes SHA-256',
                tag: 'INMUTABILIDAD',
                img: '/sentinel-audit/03-sentinel-audit-web-evidencia-sha256.png',
                desc: 'Referencias inmutables: SHA-256 del cuerpo normalizado (RESULT BODY SHA-256), SHA-256 del diff fijado y commit pinned de 40 caracteres con exportación en JSON y SARIF.'
              },
              {
                id: '04',
                title: 'Cadena de Custodia por Etapas',
                tag: 'PIPELINE AUDITABLE',
                img: '/sentinel-audit/04-sentinel-audit-web-cadena-custodia.png',
                desc: 'Traza secuencial auditable paso a paso: Preflight, Checkout fijado, Motor principal Lite, Enrutamiento selectivo por señales, Especialistas y Adjudicación final.'
              },
              {
                id: '05',
                title: 'Hallazgos Semgrep y Señales de Ciclo de Vida',
                tag: 'CORROBORACIÓN SINK',
                img: '/sentinel-audit/05-sentinel-audit-web-hallazgos-semgrep.png',
                desc: 'Desglose forense de hallazgos corroborados (CWE-78 Command Injection, Lifecycle execution) con vínculo directo al código en GitHub y visualización de carga útil.'
              },
              {
                id: '06',
                title: 'Búsqueda Forense Multi-Criterio',
                tag: 'HISTORIAL FORENSE',
                img: '/sentinel-audit/06-sentinel-audit-web-busqueda-forense.png',
                desc: 'Motor de búsqueda forense sobre expedientes históricos: filtros por texto de regla, prefijo de commit SHA, repositorio, PR, motor analítico y severidad.'
              },
              {
                id: '07',
                title: 'Almacén Local en Base de Datos SQLite',
                tag: 'SQLITE LOCAL',
                img: '/sentinel-audit/07-sentinel-audit-web-base-datos-sqlite.png',
                desc: 'Almacén persistente local en ~/.sentinel-audit/audit.sqlite con tabla de auditorías, estados de ejecución, puntajes de riesgo y firma de diff.'
              },
              {
                id: '08',
                title: 'Analítica de Cobertura y Métricas',
                tag: 'DISTRIBUCIÓN Y SEVERIDAD',
                img: '/sentinel-audit/08-sentinel-audit-web-analitica-metricas.png',
                desc: 'Dashboard gráfico con dona de severidad, ranking de hallazgos por motor (Sentinel Lite, Semgrep, Trivy, Zizmor), superficie más tocada y taxonomía de señales.'
              },
              {
                id: '09',
                title: 'Matriz de Analizadores Especialistas',
                tag: 'HERRAMIENTAS LOCALES',
                img: '/sentinel-audit/09-sentinel-audit-web-matriz-herramientas.png',
                desc: 'Estado operativo y rutas de ejecución de los 7 analizadores locales: CodeQL CLI, Semgrep, Trivy, OSV-Scanner, Zizmor CI/CD, Bandit y ShellCheck.'
              },
              {
                id: '10',
                title: 'Gestión de Claves Cloud y Modo Pulse',
                tag: 'SENTINEL CLOUD ACCESS',
                img: '/sentinel-audit/10-sentinel-audit-web-claves-cloud-pulse.png',
                desc: 'Gestión segura de claves API con enmascaramiento local, política de activación de Sentinel Cloud Pulse y configuración de endpoints oficiales.'
              }
            ].map((tour) => (
              <article key={tour.id} className="border-2 border-black bg-white shadow-[6px_6px_0px_0px_rgba(0,0,0,0.06)] overflow-hidden flex flex-col">
                <div className="p-4 border-b-2 border-black bg-gray-50 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-black bg-black text-white px-2 py-0.5">{tour.id}</span>
                    <h4 className="text-xs font-bold uppercase tracking-tight text-black">{tour.title}</h4>
                  </div>
                  <span className="text-[9px] font-black uppercase tracking-wider text-violet-700 bg-violet-50 border border-violet-200 px-2 py-0.5">
                    {tour.tag}
                  </span>
                </div>
                <div className="relative aspect-[16/9] w-full bg-neutral-900 border-b-2 border-black overflow-hidden group">
                  <Image 
                    src={tour.img} 
                    alt={tour.title} 
                    fill 
                    className="object-cover object-top hover:scale-105 transition-transform duration-300" 
                    sizes="(max-width: 1024px) 100vw, 50vw"
                  />
                </div>
                <div className="p-5 flex-1 flex flex-col justify-between">
                  <p className="text-[11px] text-gray-600 leading-relaxed font-sans">{tour.desc}</p>
                </div>
              </article>
            ))}
          </div>
        </div>

      </section>

      {/* Herramientas Orquestadas y Niveles de Autoridad */}
      <section id="tools" className="border-b border-gray-100 px-8 py-20 max-w-7xl mx-auto">
        <div className="mb-12">
          <span className="text-[10px] font-black uppercase tracking-[0.25em] text-violet-600">03 // Matriz de Analizadores</span>
          <h2 className="text-3xl font-bold uppercase tracking-tight mt-2">Herramientas que Componen Sentinel Audit</h2>
          <p className="text-xs text-gray-500 mt-2 max-w-2xl">
            La jerarquía de autoridad es un elemento estructural: una lente de volumen jamás puede promover a candidato por sí sola.
          </p>
        </div>

        <div className="border border-black overflow-x-auto">
          <table className="w-full text-xs font-mono border-collapse min-w-[700px]">
            <thead>
              <tr className="border-b-2 border-black bg-gray-50 text-left">
                <th className="p-4 font-black uppercase tracking-wider">Herramienta</th>
                <th className="p-4 font-black uppercase tracking-wider">Rol en la Auditoría</th>
                <th className="p-4 font-black uppercase tracking-wider text-center">Nivel de Autoridad</th>
                <th className="p-4 font-black uppercase tracking-wider">Comportamiento y Alcance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {ORCHESTRATED_TOOLS.map((t) => (
                <tr key={t.name} className="hover:bg-gray-50/80 transition-colors">
                  <td className="p-4 font-bold text-black">{t.name}</td>
                  <td className="p-4 text-gray-600">{t.role}</td>
                  <td className="p-4 text-center">
                    <span className={`inline-block px-2.5 py-1 text-[9px] font-black uppercase tracking-wider rounded ${
                      t.authority === 'Corroborating' ? 'bg-violet-100 text-violet-800 border border-violet-300' :
                      t.authority === 'Signal Only' ? 'bg-blue-100 text-blue-800 border border-blue-300' :
                      t.authority === 'Lint Only' ? 'bg-amber-100 text-amber-800 border border-amber-300' :
                      'bg-gray-100 text-gray-800 border border-gray-300'
                    }`}>
                      {t.authority}
                    </span>
                  </td>
                  <td className="p-4 text-gray-600 text-[11px] leading-relaxed">{t.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Comandos de Terminal */}
      <section id="commands" className="border-b border-gray-100 px-8 py-20 bg-gray-50/50">
        <div className="max-w-7xl mx-auto">
          <div className="mb-12">
            <span className="text-[10px] font-black uppercase tracking-[0.25em] text-violet-600">04 // Terminal y CLI</span>
            <h2 className="text-3xl font-bold uppercase tracking-tight mt-2">Comandos Principales del Runner</h2>
            <p className="text-xs text-gray-500 mt-2 max-w-2xl">
              Audit es una herramienta puramente de terminal, determinista y local. Estos son los comandos canónicos de ejecución.
            </p>
          </div>

          <div className="space-y-4">
            {COMMANDS.map((c) => (
              <div key={c.cmd} className="border border-gray-300 bg-white p-5 rounded-none flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="flex-1">
                  <div className="bg-black text-gray-100 px-4 py-2 text-xs font-mono select-all inline-block border border-gray-800">
                    {c.cmd}
                  </div>
                  <p className="text-xs text-gray-600 mt-2">{c.desc}</p>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-8 border-l-4 border-violet-600 bg-violet-50/60 p-4 text-xs text-violet-900 leading-relaxed">
            <strong>Menú guiado interactivo:</strong> Ejecuta <code className="bg-white px-1.5 py-0.5 border border-violet-300 font-bold">node audit-runner.js interactive</code> para acceder a la terminal interactiva sin flags, con preflight y confirmación explícita antes de cualquier corrida.
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="p-16 text-center border-t border-gray-200">
        <div className="text-[10px] font-bold uppercase tracking-[0.5em] text-gray-400">
          SENTINEL {' // '} AUDIT {' // '} 2026
        </div>
        <div className="mt-4 flex justify-center gap-8 text-[11px] font-mono text-gray-500">
          <Link href="/" className="hover:text-black">Ecosistema</Link>
          <Link href="/cli" className="hover:text-black">CLI</Link>
          <Link href="/sentinel-cloud" className="hover:text-black">Cloud</Link>
          <Link href="/sentinel-oracle" className="hover:text-black">Oracle</Link>
          <a href="https://github.com/javier20dev25/sentinel-audit" target="_blank" rel="noopener noreferrer" className="hover:text-black">GitHub Repo</a>
        </div>
      </footer>
    </div>
  );
}
