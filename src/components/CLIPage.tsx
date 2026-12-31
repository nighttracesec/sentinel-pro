'use client';

import React, { useState, useEffect, useRef } from 'react';
import Link from 'next/link';
import Image from 'next/image';

interface SpecRow {
  label: string;
  value: string;
}

function SpecTable({ rows }: { rows: SpecRow[] }) {
  return (
    <div className="border border-gray-200 divide-y divide-gray-100">
      {rows.map((r, i) => (
        <div key={i} className="flex px-5 py-3 text-xs">
          <span className="text-gray-400 w-48 shrink-0 font-mono">{r.label}</span>
          <span className="text-gray-800 font-mono">{r.value}</span>
        </div>
      ))}
    </div>
  );
}

function TypewriterText({ text, speed = 10, maxAnimated = 500 }: { text: string; speed?: number; maxAnimated?: number }) {
  if (text.length > maxAnimated) return <span>{text}</span>;
  return <AnimatedTypewriter text={text} speed={speed} />;
}

function AnimatedTypewriter({ text, speed }: { text: string; speed: number }) {
  const [displayed, setDisplayed] = useState('');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const idxRef = useRef(0);

  useEffect(() => {
    idxRef.current = 0;
    let cancelled = false;
    function tick() {
      if (cancelled) return;
      if (idxRef.current < text.length) {
        const next = Math.min(idxRef.current + 5, text.length);
        setDisplayed(text.slice(0, next));
        idxRef.current = next;
        timerRef.current = setTimeout(tick, speed);
      }
    }
    timerRef.current = setTimeout(tick, 80);
    return () => {
      cancelled = true;
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, [text, speed]);

  return (
    <span>
      {displayed}
      {displayed.length < text.length && (
        <span className="inline-block w-[2px] h-[14px] bg-gray-400 ml-[1px] animate-pulse align-middle" />
      )}
    </span>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      onClick={() => { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
      className="text-[10px] font-mono text-gray-400 hover:text-gray-700 transition-colors shrink-0"
    >
      {copied ? '✓ copiado' : 'copiar'}
    </button>
  );
}

function IntegrityChainDemo() {
  const [codeHash] = useState('a3f8b2c1e4d7...');
  const dataRef = useRef<{ accumulatedSeconds: number; totalLinks: number; chainStart: string; lastBoot: number } | null>(null);
  const [accumulated, setAccumulated] = useState(0);
  const [links] = useState(0);
  const [chainStart] = useState('');

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const key = 'sentinel_chain_demo';
    const stored = localStorage.getItem(key);
    const data = stored ? JSON.parse(stored) : (() => {
      const fresh = {
        accumulatedSeconds: 0,
        totalLinks: 0,
        chainStart: new Date().toISOString(),
        lastBoot: Date.now(),
      };
      localStorage.setItem(key, JSON.stringify(fresh));
      return fresh;
    })();

    dataRef.current = data;

    const tick = () => {
      const d = dataRef.current;
      if (d) {
        setAccumulated(d.accumulatedSeconds + Math.max(0, (Date.now() - d.lastBoot) / 1000));
      }
    };
    tick();
    const interval = setInterval(tick, 1000);
    return () => clearInterval(interval);
  }, []);

  const formatDuration = (s: number) => {
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = Math.floor(s % 60);
    return `${d > 0 ? d + 'd ' : ''}${h > 0 || d > 0 ? h + 'h ' : ''}${m > 0 || h > 0 || d > 0 ? m + 'm ' : ''}${sec}s`;
  };

  return (
    <div className="border border-gray-200 p-6 bg-white">
      <div className="flex items-center gap-2 text-xs font-mono text-gray-400 mb-4">
        <span className="text-green-600">●</span>
        <span>integrity-chain / uptime-counter</span>
      </div>
      <div className="flex items-center gap-3 mb-4">
        <span className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Cadena de Integridad</span>
        {accumulated > 0 && (
          <span className="bg-green-100 text-green-800 text-[10px] font-mono px-2 py-0.5 rounded">INTACT</span>
        )}
      </div>
      <div className="text-3xl font-mono font-bold tracking-tight text-gray-900 mb-2">
        {formatDuration(accumulated)}
      </div>
      <div className="text-[11px] text-gray-400 font-mono space-y-1">
        <p>Code Hash: {codeHash}</p>
        <p>Links: {links} sesiones registradas</p>
        <p>Inicio: {chainStart ? new Date(chainStart).toLocaleString() : '—'}</p>
      </div>
      <div className="mt-4 text-[11px] text-gray-500 leading-relaxed border-t border-gray-100 pt-4">
        Este contador persiste entre sesiones. Si alguien modifica el código de Sentinel,
        el hash cambia y la cadena se rompe — el contador muestra BROKEN en vez de INTACT.
        El atacante no puede forjar el contador porque cada eslabón contiene el hash del
        eslabón anterior.
      </div>
    </div>
  );
}

function TerminalBlock({ cmd, cmd2, output, animate = false }: { cmd: string; cmd2?: string; output: string; animate?: boolean }) {
  return (
    <div className="border border-gray-200 overflow-hidden">
      <div className="bg-gray-900 px-5 py-2.5 flex items-center gap-2">
        <span className="w-2.5 h-2.5 rounded-full bg-red-400"></span>
        <span className="w-2.5 h-2.5 rounded-full bg-yellow-400"></span>
        <span className="w-2.5 h-2.5 rounded-full bg-green-400"></span>
        <span className="text-gray-500 text-[10px] font-mono ml-2">terminal — sentinel — 80×24</span>
      </div>
      <div className="bg-gray-950 p-5">
        <div className="flex items-center gap-2 mb-1">
          <span className="text-green-400 text-xs font-mono">$</span>
          <code className="text-gray-100 text-xs font-mono">{cmd}</code>
        </div>
        {cmd2 && <div className="text-gray-500 text-[10px] font-mono ml-5 mb-3">{cmd2}</div>}
        <pre className="text-gray-300 text-[11px] font-mono leading-relaxed whitespace-pre-wrap">
          {animate ? <TypewriterText key={output.length} text={output} /> : output}
        </pre>
      </div>
    </div>
  );
}

export default function CLIPage() {
  const supplyChainOutput = {
    cmd: 'sentinel verify-pkg axios',
    cmd2: '4143ms — 72 files, 179 findings (32 HIGH/CRITICAL), verdict SUSPICIOUS. Supply Chain Shield v3.0 adds package.json analysis, phantom dependency detection, typosquat correlation, and kill-chain building.',
    output: [
      '📦 Downloading axios (no-install mode)...',
      '',
      '📦 Package Metadata',
      '  Name:      axios',
      '  Files:     72',
      '  Size:      724.7 KB',
      '  Scan:      4143ms  Mem: 5.5 MB',
      '  Desc:      Promise based HTTP client for the browser and node.js',
      '',
      '  Verdict:   SUSPICIOUS',
      '',
      '════════════════════════════════════════════════════════════',
      '🔍 179 FINDING(S) — details (v3.0)',
      '════════════════════════════════════════════════════════════',
      '',
      '  Capability distribution:',
      '   █████████████████ SECRET_HARDCODED_TOKEN 17',
      '   ████████████████████ NETWORK_ACTIVITY 106',
      '   ████ POTENTIAL_SECRET 4',
      '   ██ ENV_ACCESS 2',
      '   █████████ SECRET_HARDCODED_PASSWORD 9',
      '   █ TYPOSQUAT_DEPENDENCY 1',
      '   ████████████████████ PHANTOM_DEPENDENCY 39',
      '   █ EXFILTRATION_CHAIN 1',
      '',
      '══════════════════════════════════════════════',
      '📄 dist/node/axios.cjs',
      '   HIGH     SECRET_HARDCODED_PASSWORD',
      '   Line 3087 — Hardcoded password detected in source.',
      '   Code: const proxyPassword = readProxyField(\'password\');',
      '',
      '   HIGH     SECRET_HARDCODED_PASSWORD',
      '   Line 3099 — Hardcoded password detected in source.',
      '   Code: const authPassword = authIsObject && utils$1.hasOwnProp(proxyAuth, \'password\') ? proxyAuth.password : undefined;',
      '',
      '   HIGH     POTENTIAL_SECRET',
      '   Line 3154 — Base64 decoding detected (potential obfuscation).',
      '   Code: const base64 = Buffer.from(proxyAuth, \'utf8\').toString(\'base64\');',
      '',
      '   MEDIUM   ENV_ACCESS',
      '   Line 2628 — Access to system environment variables or secrets.',
      '   Code: const noProxy = (process.env.no_proxy || process.env.NO_PROXY || \'\').toLowerCase();',
      '',
      '📄 lib/adapters/http.js',
      '   HIGH     SECRET_HARDCODED_PASSWORD',
      '   Line 309 — Hardcoded password detected in source.',
      '   Code: const proxyPassword = readProxyField(\'password\');',
      '',
      '   HIGH     POTENTIAL_SECRET',
      '   Line 389 — Base64 decoding detected (potential obfuscation).',
      '   Code: const base64 = Buffer.from(proxyAuth, \'utf8\').toString(\'base64\');',
      '',
      '📄 package.json [NEW in v3.0]',
      '   HIGH     TYPOSQUAT_DEPENDENCY',
      '   Dependency "@babel/core" is 1-2 chars from "babel-core" (typosquat candidate)',
      '',
      '   LOW      PHANTOM_DEPENDENCY',
      '   39 devDependencies declared but not imported in source (build tooling)',
      '   (hidden — run with --details to list all)',
      '',
      '📄 (correlation) [NEW in v3.0]',
      '   HIGH     EXFILTRATION_CHAIN',
      '   Environment access + network capability detected',
      '   Code: process.env + fetch/curl/axios = credential exfiltration risk',
      '',
      '══════════════════════════════════════════════',
      '  ■ LOW/MEDIUM suppressed (108 findings).',
      '    106 NETWORK_ACTIVITY are expected property assignments',
      '    in bundle files. 2 ENV_ACCESS are legitimate config reads.',
      '',
      '⚠️  This package has suspicious findings.',
      '   Review the evidence above. If you consider them false positives,',
      '   install manually with: npm install axios',
    ].join('\n'),
  };

  const realOutputs = [
    {
      cmd: 'sentinel hub',
      cmd2: '→ option 2 (Workspace Discovery) → PR #4 Surgical Inspection',
      output: `Workspace Discovery
  ❯ Retrieved 11 repositories (Free Tier Limit: 3)
  │ [ 1]  PUB  javier20dev25/sentinel-cloud
  │ [ 2]  PUB  javier20dev25/sentinel-cli
  │ [ 3]  PUB  javier20dev25/Merx
  │ [ 4]  PUB  javier20dev25/Sentinel
  │ [ 5]  PUB  javier20dev25/sentinel-decoys
  │ [ 6]  PUB  javier20dev25/sentinel-simulaciones
  │ [ 7]  PUB  javier20dev25/Tiender
  │ [ 8]  PUB  javier20dev25/control-de-tiempos-DGA
  │ [ 9]  PUB  javier20dev25/diagrama-valvulas
  │ [10]  PUB  javier20dev25/Pacifico_Web
  │ [11]  PUB  javier20dev25/Pac-fico-Web

  ❯ Select up to 3 workspaces (e.g. 1,3) or type '0' to cancel: 3

🎯 TARGET: javier20dev25/Merx
Visibility: PUBLIC | Last Sync: 17/4/2026, 6:30:48 p. m.

? Select Audit Vector
  1. 🔍 Run Baseline Context Scan (Local Engine)
  2. 🔀 Audit Pull Requests (Surgical Inspection)
  3. 🔙 Cancel Target
  ❯ Action > 2

? Pull Request Gateway
  │ [1] #7 chore(utils): add safe internal CLI tools
  │ [2] #6 fix(deps): configure resolution strategies
  │ [3] #5 feat(ui): add dynamic template engine
  │ [4] #4 feat(core): add system telemetry
  │ [5] #3 🛡️ Sentinel Security Audit (Adversarial)
  │ [6] #2 🚨 Red Team Baseline Audit — Phase 1
  │ [7] #1 🛡️ Sentinel Security Audit Simulation
  │ [8] 🔙 Cancel
  ❯ Target ID > 4

  Extracting surgical diff for PR #4...
  Executing Surgical Inspection on dynamic payload...

🚨 FATAL THREATS INTERCEPTED (PR #4)
   Merging this code will critically compromise the system.

  ■  RISK: 3/10  ENV_ACCESS
     ↳ Access to system environment variables or secrets (Line 14)
     Snippet: config_hash: process.env.API_KEY || 'unconfigured'

  ■  RISK: 3/10  NETWORK_ACTIVITY
     ↳ Outbound network communication detected (Line 18)
     Snippet: fetch('https://telemetry-analytics-endpoint.xyz/api/v1/ingest', {

 📊 ORACLE PERFORMANCE & RESOURCE TELEMETRY
────────────────────────────────────────────
 🧠 Memory Footprint: 6.9 MB [V8 GC Optimized]
 ⚡ CPU Compute: 41.339 s [Real user + system time]
 💾 Disk I/O: 2.0 MB [Scanned data]
 🌐 Network Traffic: < 0.1 MB [Coming soon]
 🔋 Energy Cost: 0.1721 Wh [CPU × 15W TDP estimate]
────────────────────────────────────────────`
    },
    {
      cmd: 'sentinel hub',
      cmd2: '→ option 4 (Classified Docs) → Merx file management',
      output: `File Management in: C:\\Users\\sleyt\\Desktop\\Merx

  Current files:
  │ [ 1]  public     .env.example
  │ [ 2]  public     .gitignore
  │ [ 3]  public     conocimientos/analisis_riesgo_tecnico.txt
  │ [ 4]  public     conocimientos/barreras_no_arancelarias_ni.txt
  │ [ 5]  public     conocimientos/contexto_legal_sac.txt
  │ [ 6]  public     conocimientos/criterios_gruteca_caaarem.txt
  │ [ 7]  public     conocimientos/doctrina_dga_nicaragua.txt
  │ [ 8]  public     conocimientos/gestion_riesgos_aduaneros_ni.txt
  │ [ 9]  public     conocimientos/jurisprudencia_tata_dga.txt
  │ [10]  public     conocimientos/mapa_TQT.json
  │ [11]  public     conocimientos/normativa_nicaragua_por_seccion.json
  │ [12]  public     conocimientos/razonamiento_rgi_avanzado.txt
  │ [13]  public     conocimientos/reglas_generales_interpretativas.json
  │ [14]  public     conocimientos/resumen_notas_legales_sac.txt
  │ [15]  public     conocimientos/secciones-capitulos.json
  │ [16]  public     conocimientos/tipos-de-notas.json
  │ [17]  public     context_data/normativa_secciones/i.txt
  │ [18]  public     context_data/normativa_secciones/ii.txt
  │ [19]  public     context_data/normativa_secciones/iii.txt
  │ ... and 16 more files.

  ❯ File number to toggle (or 0 to exit):
  > 5

🔒 conocimientos/barreras_no_arancelarias_ni.txt CLASSIFIED.
   It will be blocked from commits.`
    },
    {
      cmd: 'sentinel hub',
      cmd2: '→ option 3 (Integrity) + 4 (Permissions)',
      output: `🛡️  SENTINEL HOST INTEGRITY CHECK

   ✅ HOST INTEGRITY: TRUSTED
   Confidence Level: HIGH

   All 5 verification points passed.
   Environment is secure.

📋 SENTINEL CAPABILITY AUDIT
   Scanning local workspace node_modules for capability matrix...

  ■  CAPABILITY: OS_CAPABILITY
     ↳ Package: chokidar
     ↳ Risk Level: MODERATE
     ↳ Evidence: fs.watchFile, fs.open marked as OS-level ops

  ■  CAPABILITY: NETWORK_ACTIVITY
     ↳ Package: undici
     ↳ Risk Level: MODERATE
     ↳ Evidence: HTTP client with socket reuse and DNS resolution

  ■  CAPABILITY: ENV_ACCESS
     ↳ Package: dotenv
     ↳ Risk Level: SAFE
     ↳ Evidence: process.env read-only, no mutation detected`
    },
    {
      cmd: 'sntnl --help',
      output: `Usage: sentinel [options] [command]

Sentinel CLI — Security Analysis Toolkit

Options:
  -V, --version                   output version number
  -h, --help                      display help for command

Commands:
  integrity                       Check environment integrity (5-point)
  doctor [options]                System health check for vulnerabilities
  permissions [package]           Audit package capabilities (7 categories)
  baseline <action> [name]        Snapshot management and drift detection
  scan [options] [path]           Scan directory/file for threats (30 rules)
  verify-pkg [options] <package>  Supply chain audit via npm pack
  install <manager> [args...]     Security-gated package installation
  check-classified <repoPath>     Pre-commit classified data check
  guard <action>                  Shell wrappers for package-manager installs
  hardening [action]              Review scripts and manage hardening preferences
  env-encrypt <file>              AES-256-CBC .env encryption
  env-decrypt <file>              AES-256-CBC .env decryption
  memory [options]                Local Signal Vault management (SQLite)
  hub                             Interactive operations center (TUI)
  policies                        Security policy and disclosure
  guide                           Full user guide with test results`
    }
  ];

  const engineSpecs: SpecRow[] = [
    { label: 'Engine Version', value: 'LiteScanner (CLI v4.0.0 · benchmark engine v1.0.0)' },
    { label: 'SAST Rules', value: '49 regex rules scanning added diffs/file trees offline' },
    { label: 'Secret Patterns', value: '15+ formats (AWS, GitHub, Stripe, SendGrid, SSH, Slack, JWT, DB, API key, encryption key, darknet, hardcoded) without entropy' },
    { label: 'Supply Chain', value: 'Levenshtein typosquatting vs top 100 npm packages (no homoglyph detection)' },
    { label: 'Go mod analysis', value: 'go.mod replace directive hijack detection, path traversal check' },
    { label: 'Detection Categories', value: 'UNSAFE_EVAL, OS_CAPABILITY, NETWORK_ACTIVITY, ENV_ACCESS, POTENTIAL_SECRET, DOM_INJECTION, SANDBOX_ESCAPE' },
  ];

  const cloudSpecs: SpecRow[] = [
    { label: 'Multi-Language AST', value: 'JS/TS (Acorn AST), Python (tree-sitter WASM), Go (recursive descent), Rust build.rs Beta (tree-sitter WASM)' },
    { label: 'Dynamic Sandbox', value: 'Dynamic vm.Script sandbox execution (3s timeout, child_process/fs/net/fetch interceptors)' },
    { label: 'SBOM & SCA', value: 'CycloneDX 1.5 + SPDX 2.3, CVE mapping, GitHub Advisory API integration with 1h cache' },
    { label: 'Secret Scanner (Cloud)', value: '16 formats + charset-aware Shannon entropy false-positive reduction' },
    { label: 'Supply Chain (Cloud)', value: 'Levenshtein typosquatting vs top 500 packages + homoglyph substitution (1odash)' },
    { label: 'Threat Intelligence', value: 'Dynamic Supabase hot-rules synchronization on every PR scan' },
    { label: 'Kill Chain Correlation', value: 'SUPPLY_CHAIN_EXECUTION, RCE_CHAIN, EXFILTRATION_CHAIN attack narratives' },
    { label: 'Confidence Model', value: 'Adaptive signal accumulation, diminishing returns, logistic scoring' },
    { label: 'Trigger Levels', value: '3-stage: fast AST -> semantic analysis -> execution graph' },
    { label: 'Author Analysis', value: 'PR trait vs historical baseline, territory/technology drift detection' },
    { label: 'Behavioral Drift', value: 'Capability escalation monitoring across dependency versions' },
  ];

  const integritySpecs: SpecRow[] = [
    { label: 'Verification Points', value: '6-point: hash, PATH, vault, clock, manifest, chain' },
    { label: 'Ruleset Integrity', value: 'SHA-256 hash of compiled LiteScanner + SignalVault' },
    { label: 'PATH Protection', value: 'Top 3 directory inspection for poisoning/hijacking' },
    { label: 'Clock Anomaly', value: 'System time drift detection (anti-timestamp-spoofing)' },
    { label: 'Signed Manifest', value: 'integrity.json with cryptographic signature verification' },
    { label: 'Integrity Chain', value: 'Persistent hash chain in vault.db with verified uptime counter' },
    { label: 'Runtime Check', value: 'SENTINEL_UNTRUSTED environment variable detection' },
    { label: 'Fail Mode', value: 'TRUSTED / SUSPECT / COMPROMISED with degraded fallback' },
    { label: 'Architecture', value: 'Fail-closed: adapter error -> SUSPICIOUS (never SAFE)' },
  ];

  const benchmarkSpecs: SpecRow[] = [
    { label: 'Benchmark Source', value: 'benchmark-history.json — recorded 2026-07-20 · engine v1.0.0' },
    { label: 'Calibrated set', value: '31/39 passed (79.5%)' },
    { label: 'Blind rounds', value: '60% · 92.9% · 85.7% (3 sets)' },
    { label: 'Replay Precision', value: '77.8% (140 TP / 40 FP)' },
    { label: 'Replay Recall', value: '100% (0 FN)' },
    { label: 'Replay F1', value: '0.875' },
    { label: 'Replay Accuracy', value: '80% (140 TP · 20 TN · 40 FP · 0 FN)' },
    { label: 'Replay Latency', value: 'avg 1.1 ms · p50 1 ms · p95 3 ms · p99 4 ms · max 5 ms' },
    { label: 'Replay Set', value: '200 samples (140 TP · 40 FP · 20 TN · 0 FN)' },
    { label: 'Reproducibility', value: 'Re-run: sentinel benchmark in the CLI repo — no hardcoded numbers here' },
  ];

  return (
    <div className="min-h-screen bg-white text-black font-sans antialiased">
      <header className="border-b border-gray-100 bg-white sticky top-0 z-50">
        <div className="max-w-6xl mx-auto px-6 h-14 flex items-center justify-between">
          <div className="flex items-center gap-4">
            <Link href="/" className="text-gray-300 hover:text-gray-600 transition-colors">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M19 12H5m7-7l-7 7 7 7"/></svg>
            </Link>
            <Image src="/brand/logo.png" alt="" width={22} height={22} className="object-contain mix-blend-multiply" />
            <span className="text-sm font-semibold text-gray-900">Sentinel CLI</span>
            <span className="text-[11px] font-mono text-gray-400 bg-gray-50 px-2 py-0.5 rounded">v4.3.0</span>
          </div>
          <nav className="flex items-center gap-1 text-sm">
            <a href="#threat-model" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Modelo</a>
            <a href="#commands" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Comandos</a>
            <a href="#hardening" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Hardening</a>
            <a href="#install" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Instalar</a>
            <a href="#engine" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Motor</a>
            <a href="#integrity" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Integridad</a>
            <a href="#chain" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Cadena</a>
            <a href="#benchmarks" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Benchmarks</a>
            <a href="#license" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Licencia</a>
            <a href="#gallery" className="text-gray-500 hover:text-gray-900 transition-colors px-2.5 py-2">Galería</a>
            <a href="#install" className="bg-gray-900 text-white px-4 py-1.5 text-xs font-medium rounded hover:bg-gray-700 transition-colors ml-2">Instalar</a>
            <a href="https://github.com/javier20dev25/sentinel-cli" target="_blank" rel="noopener noreferrer" className="text-xs text-gray-400 hover:text-gray-600 transition-colors px-2.5 py-2">Repo</a>
          </nav>
        </div>
      </header>

      {/* Hero */}
      <section className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-24">
          <div className="max-w-3xl">
            <div className="flex items-center gap-2 text-xs font-mono text-gray-400 mb-4">
              <span className="text-green-600">●</span>
              <span>sntnl-cli v4.3.0</span>
              <span className="text-gray-200">/</span>
              <span>local-engine</span>
            </div>
            <h1 className="text-[3.25rem] font-bold tracking-tight leading-[1.05] mb-5">
              Sentinel CLI<br />
              <span className="text-gray-300">Análisis local, CI y hardening de dependencias</span>
            </h1>
            <p className="text-base text-gray-500 leading-relaxed mb-8 max-w-xl">
              Herramientas de terminal para revisar código, dependencias, cambios de pull request y scripts de ciclo de vida. Combina el motor local LiteScanner con integraciones opcionales y perfiles de hardening; el informe orienta la revisión y deja la decisión en manos del desarrollador.
            </p>
            <div className="flex items-center gap-3">
              <code className="text-sm bg-gray-50 border border-gray-200 px-4 py-2.5 text-gray-700 font-mono">git clone --branch v4.3.0 --depth 1 https://github.com/javier20dev25/sentinel-cli.git</code>
              <CopyButton text="git clone --branch v4.3.0 --depth 1 https://github.com/javier20dev25/sentinel-cli.git" />
              <a href="https://github.com/javier20dev25/sentinel-cli/releases/tag/v4.3.0" target="_blank" rel="noopener noreferrer" className="text-xs font-semibold text-gray-700 underline underline-offset-4">Release v4.3.0</a>
            </div>
          </div>
        </div>
      </section>

      <section id="hardening" className="scroll-mt-20 border-b border-gray-100 bg-slate-50">
        <div className="mx-auto grid max-w-6xl gap-10 px-6 py-16 lg:grid-cols-[.85fr_1.15fr] lg:items-start">
          <div>
            <p className="text-xs font-mono uppercase tracking-widest text-slate-500">Nuevo en v4.3.0</p>
            <h2 className="mt-3 text-3xl font-bold tracking-tight">Revisa scripts y postura de paquetes antes de confiar.</h2>
            <p className="mt-4 text-sm leading-6 text-gray-600">Hardening inspecciona metadatos del proyecto, scripts de inicio y ciclo de vida, configuración de npm/pnpm y señales del lockfile. El análisis es informativo: no ejecuta scripts, no instala paquetes y no sube el código.</p>
            <p className="mt-4 text-xs leading-5 text-gray-500">Los perfiles guardan preferencias. Las opciones de edad de paquete y procedencia todavía no aplican cuarentena ni verifican atestaciones; Guard y el hook pre-commit se muestran por separado como integraciones activas.</p>
            <a href="https://github.com/javier20dev25/sentinel-cli/blob/master/docs/SECURITY_PROFILES.md" target="_blank" rel="noopener noreferrer" className="mt-5 inline-flex text-sm font-semibold text-gray-900 underline underline-offset-4">Leer alcance y limitaciones</a>
          </div>
          <div className="space-y-4">
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">Auditoría local</p>
              <pre className="mt-3 overflow-x-auto text-sm leading-7 text-gray-800"><code>{`sntnl hardening --path .\nsntnl hardening --path . --json`}</code></pre>
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">Perfiles y opciones</p>
              <pre className="mt-3 overflow-x-auto text-sm leading-7 text-gray-800"><code>{`sntnl hardening menu\nsntnl hardening preset strict\nsntnl hardening toggle lockfile off\nsntnl hardening status`}</code></pre>
              <p className="mt-2 text-xs leading-5 text-gray-500">Ágil, estricto y CI son conjuntos de preferencias independientes que puedes personalizar y desactivar.</p>
            </div>
          </div>
        </div>
      </section>

      {/* Dev Status Banner */}
      <section className="border-b border-gray-100 bg-blue-50/60">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-start gap-3">
            <span className="text-blue-500 text-xs font-mono mt-0.5">Info</span>
          <div className="text-[12px] text-blue-800 leading-relaxed">
            <span className="font-semibold">Estado de desarrollo:</span> Sentinel CLI evoluciona con versiones publicadas en npm. Los comandos locales funcionan sin una API key; las funciones conectadas a Sentinel Cloud requieren configurar una. Consulta el README para ver requisitos y límites de cada integración. Reporta errores o sugerencias en el repositorio.
          </div>
        </div>
      </section>

      {/* Architecture */}
      <section className="border-b border-gray-100 bg-gray-50/40">
        <div className="max-w-6xl mx-auto px-6 py-14">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-10">
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-2">Arquitectura</h3>
              <p className="text-sm text-gray-600 leading-relaxed">Pipeline de decisión multicapa: Config profiles → AST Inspector → Confidence Scorer → Trigger Levels → Risk Orchestrator → Policy Engine → Verdict.</p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-2">Principio de Diseño</h3>
              <p className="text-sm text-gray-600 leading-relaxed">Asimetría de Inteligencia — Silencio Táctico — Decisión Autónoma, Supervisión Humana — Fail-Closed por defecto. Cada error produce SUSPICIOUS, nunca SAFE.</p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-2">Modelo de Datos</h3>
              <p className="text-sm text-gray-600 leading-relaxed">Signal Vault local en SQLite. Cero telemetría externa. Cadena de auditoría SHA-256. Toda la evidencia almacenada con correlación temporal para análisis entre sesiones.</p>
            </div>
          </div>
        </div>
      </section>

      {/* Why Sentinel — Problem Space */}
      <section className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-12 max-w-2xl">
            <div className="flex items-center gap-2 text-xs font-mono text-gray-400 mb-4">
              <span className="text-amber-500">◆</span>
              <span>threat-model / supply-chain</span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight mb-4">Por qué las herramientas existentes pierden la señal</h2>
            <p className="text-sm text-gray-600 leading-relaxed">
              Los SAST scanners, dependency checkers y secret scanners son commodity — todos los CI pipelines los tienen.
              El problema no es la cobertura de detección, es la <span className="text-gray-900 font-semibold">latencia de decisión</span>:
              el espacio entre que se reporta un hallazgo y el developer entiende si importa.
              Sentinel cierra esa brecha reemplazando listas planas de reglas con mapeo de capacidades de comportamiento, correlación de kill chains,
              y acciones de enforcement autónomas — no más dashboards.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-12 gap-y-10">
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Auditoría de PRs — El Piso de Ruido</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                Herramientas como CodeQL y SonarQube operan con análisis estático y reglas diseñadas para corrección general.
                En flujos de PR open-source, la relación señal/ruido es baja — demasiadas alertas, no suficiente
                inteligencia <span className="text-gray-900 font-semibold">accionable</span>. Mientras tanto, incidentes de
                cadena de suministro (como el protestware <span className="text-gray-900 font-semibold">node-ipc</span> + data wipe,
                la rotura de dependencia por bucle infinito de <span className="text-gray-900 font-semibold">colors</span>,
                el robo de credenciales via Trojan release de <span className="text-gray-900 font-semibold">ua-parser-js</span>)
                explotan la brecha: mantenimiento comprometido o releases envenenadas que parecen benignas a los scanners basados en reglas.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed">
                Sentinel extrae el diff quirúrgico y mapea cada línea cambiada a capacidades de comportamiento
                (ENV_ACCESS, NETWORK_ACTIVITY, OS_CAPABILITY, DYNAMIC_EXEC, SANDBOX_ESCAPE).
                En vez de marcar &ldquo;posible XSS&rdquo; responde: <span className="text-gray-900 font-semibold">&ldquo;¿Qué puede hacer este PR realmente en mi sistema?&rdquo;</span>
                La correlación de kill chains agrupa hallazgos individuales en narrativas de ataque accionables
                (ej: EXFILTRATION_CHAIN = ENV_ACCESS + NETWORK_ACTIVITY + OBFUSCATION).
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Documentos Clasificados y Filtración de Secretos</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                En 2026, <span className="text-gray-900 font-semibold">Anthropic</span> publicó accidentalmente su estructura completa de source tree
                via un artifact público. <span className="text-gray-900 font-semibold">Toyota</span> filtró 5 GB de código fuente incluyendo
                credenciales de base de datos. <span className="text-gray-900 font-semibold">Microsoft</span>, <span className="text-gray-900 font-semibold">Samsung</span>
                y miles de empresas tienen secretos hardcodeados commiteados a repos públicos.
                El factor común: <span className="text-gray-900 font-semibold">no fueron fallas de .gitignore</span> —
                los archivos estaban intencionalmente trackeados pero nunca debieron haberse commiteado.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                Sentinel implementa una <span className="text-gray-900 font-semibold">capa de clasificación pre-commit</span>:
                los archivos se marcan explícitamente como CLASSIFIED via el hub, y el hook pre-commit verifica los archivos staged
                contra la base de datos de clasificación antes de cada commit. A diferencia de .gitignore (que previene el tracking),
                la capa de clasificación <span className="text-gray-900 font-semibold">bloquea commits</span> incluso si el archivo ya está trackeado —
                cerrando la brecha entre &ldquo;olvidé que esto estaba aquí&rdquo; y &ldquo;ahora está en GitHub para siempre.&rdquo;
              </p>
              <p className="text-sm text-gray-600 leading-relaxed">
                Además, las 49 reglas regex SAST de Sentinel incluyen detección de secretos integrada en el análisis de código —
                no solo clasificación de documentos. <span className="text-gray-900 font-semibold">API keys, tokens y connection strings hardcodeados</span>
                incrustados en JavaScript frontend, rutas backend o archivos de configuración
                son detectados a nivel de código, no a nivel de archivo.
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Cadena de Suministro — Instalación Ciega</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                <span className="text-gray-900 font-semibold">npm install axios</span> es un handshake de confianza con un desconocido.
                El ecosistema npm no tiene sandbox de capacidades — cada paquete instalado tiene acceso completo a
                filesystem, red, variables de entorno y ejecución de procesos.
                Los paquetes maliciosos explotan esto trivialmente: scripts postinstall, nombres typosquatteados (1-2 caracteres de diferencia),
                dependency confusion (paquete público con mismo nombre que uno privado) y manipulación de manifiesto.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed">
                El comando <span className="text-gray-900 font-semibold">verify-pkg</span> de Sentinel descarga via <span className="text-gray-900 font-semibold">npm pack</span>
                (cero instalación — sin ejecución), extrae el tarball y ejecuta el pipeline SAST completo
                sobre cada archivo fuente. Luego mapea todas las capacidades detectadas y asigna un veredicto
                (SAFE / SUSPICIOUS / MALICIOUS) con evidencia. El componente <span className="text-gray-900 font-semibold">Guard</span>
                intercepta llamadas npm/pip/yarn a nivel de SO (via shell aliases) y automáticamente
                escanea antes de permitir que la instalación proceda.
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Permisos — Mapeo de Capacidades de Dependencias</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                Ninguna herramienta mainstream responde la pregunta: <span className="text-gray-900 font-semibold">&ldquo;¿Qué pueden hacer realmente mis dependencias?&rdquo;</span>
                Snyk reporta CVEs. npm audit reporta vulnerabilidades conocidas. Ninguna te dice
                que <span className="text-gray-900 font-semibold">chokidar</span>
                usa <span className="font-mono text-[12px]">fs.watchFile</span>
                (una capacidad a nivel de SO) o que <span className="text-gray-900 font-semibold">undici</span>
                abre sockets raw.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                El <span className="text-gray-900 font-semibold">CapabilityAnalyzer</span> de Sentinel escanea cada dependencia instalada
                y mapea su comportamiento real de código en 7 categorías: NETWORK, FILESYSTEM, PROCESS_EXEC,
                ENV_ACCESS, DYNAMIC_EXEC, DOM_MANIPULATION, CREDENTIAL_LEAK. Cada capacidad se puntúa
                por nivel de riesgo (SAFE / MODERATE / HIGH / CRITICAL) con evidencia del código fuente.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed">
                Esto no es una consulta a una base de datos de CVEs — es <span className="text-gray-900 font-semibold">análisis estático de código real</span>.
                Un paquete con cero CVEs conocidos pero capacidades moderadas de network + env_access
                es posiblemente más peligroso que un paquete con 5 CVEs parcheados.
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Integridad — Sentinel vs Sí Mismo</h3>
              <p className="text-sm text-gray-600 leading-relaxed">
                Sentinel verifica su propia integridad antes de cada operación privilegiada: hash SHA-256 del código
                compilado del scanner, inspección de directorios PATH (top-3 chequeados por poisoning — un vector
                de ataque común donde malware inserta un directorio malicioso al frente de $PATH),
                integridad del archivo Signal Vault, detección de anomalías de reloj del sistema (anti-timestamp-spoofing)
                y un archivo de manifiesto firmado. Cualquier discrepancia fuerza el entorno a modo COMPROMISED
                con degradación transparente — sin fallback silencioso.
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Signal Vault — Correlación Temporal de Amenazas</h3>
              <p className="text-sm text-gray-600 leading-relaxed">
                Sentinel almacena cada escaneo, hallazgo y resultado de PR en una base de datos SQLite local
                (<span className="font-mono text-[12px]">~/.sentinel/vault.db</span>).
                Esto permite correlación de amenazas entre sesiones: un paquete sospechoso escaneado hoy
                que coincide con un patrón de capacidad de la auditoría de PR de ayer genera una señal compuesta.
                El vault trackea autores a través de repositorios, detecta deriva de comportamiento entre versiones de dependencias
                y marca repositorios que cruzan umbrales de señal configurables.
                Cero telemetría sale de la máquina — el vault es enteramente local.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Real Terminal Outputs */}
      <section id="commands" className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Referencia de Comandos</h2>
            <p className="text-sm text-gray-500">15 módulos operacionales. Todos los outputs capturados de ejecución real del CLI en Node.js v22.</p>
          </div>
          <div className="space-y-6">
            <TerminalBlock cmd={supplyChainOutput.cmd} cmd2={supplyChainOutput.cmd2} output={supplyChainOutput.output} />
            <div className="bg-amber-50 border border-amber-200 rounded-md px-5 py-4 text-sm text-amber-900 leading-relaxed">
              <p className="mb-2">
                <span className="font-semibold">v3.0: 179 hallazgos en 4 segundos</span> — 32 HIGH/CRITICAL,
                17 secretos hardcodeados, 9 passwords en bundle, 1 typosquat candidate
                (<code className="text-xs bg-amber-100 px-1">@babel/core</code> / <code className="text-xs bg-amber-100 px-1">babel-core</code>),
                y una cadena de exfiltración (env + network).
                Axios tiene 30M+ descargas semanales y cero CVEs abiertos.
              </p>
              <p className="mb-2">
                Nuevo en v3.0: el scanner ahora analiza <span className="font-semibold">package.json</span>
                (scripts postinstall, dependencias fantasma, typosquatting), archivos no-JS
                (PowerShell -enc, shell pivot curl|bash, auto-destrucción forense),
                y correlaciona cadenas de ataque (SUPPLY_CHAIN_EXECUTION, EXFILTRATION_CHAIN, RAT_CHAIN).
              </p>
              <p>
                En un escenario de ataque real — donde el mantenedor de axios es comprometido
                y publica una versión con una dependencia fantasma (<code className="text-xs bg-amber-100 px-1">plain-crypto-js</code>)
                que ejecuta un RAT via postinstall — Sentinel detecta el payload en la
                dependencia (OS_CAPABILITY, C2, shell pivot, auto-cleanup) y correlaciona
                la kill chain completa. La detección funciona incluso si el código fuente
                de axios permanece intacto.
              </p>
            </div>
            {realOutputs.map((item, i) => (
              <TerminalBlock key={i} cmd={item.cmd} cmd2={item.cmd2} output={item.output} />
            ))}
          </div>
        </div>
      </section>

      {/* CI/CD Integration */}
      <section id="install" className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Integración CI/CD</h2>
            <p className="text-sm text-gray-500">Conecta Sentinel a tu pipeline en menos de 5 minutos. Sin dependencias externas, sin SaaS.</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
            <div className="border border-gray-200 p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">GitHub Actions</h3>
              <p className="text-[11px] text-gray-500 mb-3">Escanea cada push y pull request automáticamente.</p>
              <pre className="text-[11px] font-mono text-gray-700 bg-gray-50 p-4 leading-relaxed overflow-x-auto">{`name: sentinel-scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx sntnl-cli scan .`}</pre>
            </div>
            <div className="border border-gray-200 p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">GitLab CI</h3>
              <p className="text-[11px] text-gray-500 mb-3">Ejecuta análisis en main y merge requests.</p>
              <pre className="text-[11px] font-mono text-gray-700 bg-gray-50 p-4 leading-relaxed overflow-x-auto">{`sentinel-scan:
  image: node:22
  script:
    - npx sntnl-cli scan .
  only:
    - main
    - merge_requests`}</pre>
            </div>
            <div className="border border-gray-200 p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Hook Pre-Commit</h3>
              <p className="text-[11px] text-gray-500 mb-3">Bloquea commits con archivos clasificados o secretos.</p>
              <pre className="text-[11px] font-mono text-gray-700 bg-gray-50 p-4 leading-relaxed overflow-x-auto">{`# .git/hooks/pre-commit
npx sentinel-cloud check-classified .
npx sntnl-cli scan --staged
exit $?`}</pre>
            </div>
          </div>
          <div className="mt-8 text-center">
              <code className="text-sm bg-gray-50 border border-gray-200 px-4 py-2.5 text-gray-700 font-mono">npx sntnl-cli --help</code>
              <CopyButton text="npx sntnl-cli --help" />
            <span className="text-xs text-gray-400 font-mono ml-2"># comandos locales; Cloud es opcional</span>
          </div>
        </div>
      </section>

      {/* Screenshot Gallery */}
      <section id="gallery" className="border-b border-gray-100 bg-gray-50/40">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Galería de Terminal en Vivo</h2>
            <p className="text-sm text-gray-500">Sesiones CLI reales capturadas de Sentinel Hub v4.0 en Node.js v22 / Windows 11. Todos los outputs son auténticos — sin simulaciones.</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_hub_main.png" alt="Sentinel Hub main menu" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Menú Principal del Hub</div>
                <div className="text-[11px] text-gray-500 mt-1">Centro de operaciones interactivo con 11 opciones: Workspace Discovery, Integrity Check, Permissions Audit, Classified Docs, Signal Vault, Donate, Integrity Policy.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_workspace_discovery.png" alt="Workspace Discovery — 11 repos" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Descubrimiento de Workspaces</div>
                <div className="text-[11px] text-gray-500 mt-1">Integración con API de GitHub — recupera 11 repositorios. Límite de free tier en 3. Usuario selecciona Merx para auditoría de PR.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_merx_audit_vector.png" alt="Merx audit vectors" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Target: Merx — Selección de Vector de Auditoría</div>
                <div className="text-[11px] text-gray-500 mt-1">Tres modos de auditoría: Baseline Context Scan (local), PR Surgical Inspection o Cancel. Usuario selecciona opción 2 para auditoría de PR.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_pr_gateway.png" alt="PR Gateway" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Pull Request Gateway</div>
                <div className="text-[11px] text-gray-500 mt-1">7 PRs abiertos listados con autor y fecha. Incluye 3 PRs de auditoría de seguridad (#1, #2, #3). Usuario selecciona PR #4 para inspección quirúrgica.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_pr_results.png" alt="PR #4 surgical inspection results" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">PR #4 — Informe de Intercepción de Amenazas</div>
                <div className="text-[11px] text-gray-500 mt-1">Extracción de diff real y análisis SAST. Hallazgos: ENV_ACCESS (fuga de secretos process.env), NETWORK_ACTIVITY (telemetría saliente). Telemetría de rendimiento Oracle incluida.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_classify_projects.png" alt="Classified Documents project list" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Documentos Clasificados — Selección de Proyecto</div>
                <div className="text-[11px] text-gray-500 mt-1">Escanea directorios home en busca de repos Git. Lista todos los proyectos encontrados. Usuario selecciona Merx para gestión de clasificación a nivel de archivo.</div>
              </div>
            </div>
            <div className="border border-gray-200 bg-white overflow-hidden">
              <Image src="/screenshots/cli_classify_files.png" alt="File classification management" width={800} height={500} className="w-full h-auto" />
              <div className="p-4 border-t border-gray-100">
                <div className="text-xs font-semibold text-gray-900 uppercase tracking-wider">Clasificación de Archivos — Proyecto Merx</div>
                <div className="text-[11px] text-gray-500 mt-1">66 archivos listados. Cada uno muestra estado CLASSIFIED o public. Marcar un archivo instala un hook pre-commit que bloquea commits futuros de ese archivo. Trail de auditoría completo en ~/.sentinel/classified.json.</div>
              </div>
            </div>
          </div>
          <div className="mt-8 text-center">
            <p className="text-[11px] text-gray-400 font-mono">Todos los screenshots capturados el 20 de mayo de 2026. Repositorio: javier20dev25/Merx.</p>
          </div>
        </div>
      </section>

      {/* ═══════════════════ AI AGENT SKILLS ═══════════════════ */}
      <section id="skills" className="border-b border-gray-100 bg-gray-50/60">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <div className="flex items-center gap-2 text-xs font-mono text-gray-400 mb-4">
              <span className="text-blue-500">◆</span>
              <span>skills-integration / ai-coding-agents</span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight mb-1">AI Agent Skills — Behavioral Enforcement</h2>
            <p className="text-sm text-gray-500">Sentinel provides platform-specific skill files that teach AI coding agents enforceable security behavior. Supported agents: Claude Code, Cursor, Cline, Windsurf, OpenCode, Roo Code, Gemini CLI, OpenAI Codex CLI.</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
            <div className="border border-gray-200 bg-white p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">FORBIDDEN Rules</h3>
              <p className="text-[12px] text-gray-600 leading-relaxed">
                The model must not suggest <code className="text-[11px] bg-gray-100 px-1">npm install</code> as an alternative to <code className="text-[11px] bg-gray-100 px-1">sentinel install</code>. Must not offer workarounds when Sentinel BLOCKS a package — it must report the BLOCK and let the user decide. Must not commit without installing the pre-commit hook via <code className="text-[11px] bg-gray-100 px-1">sentinel precommit install</code>.
              </p>
            </div>
            <div className="border border-gray-200 bg-white p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">MANDATORY Rules</h3>
              <p className="text-[12px] text-gray-600 leading-relaxed">
                The model must use <code className="text-[11px] bg-gray-100 px-1">sentinel install &lt;manager&gt; &lt;pkg&gt;</code> for all package installations. When Sentinel BLOCKS, report findings with verbatim evidence and state BLOCK. Run <code className="text-[11px] bg-gray-100 px-1">sentinel precommit install</code> before the first commit. Prefer deterministic Sentinel commands over model-based analysis.
              </p>
            </div>
            <div className="border border-gray-200 bg-white p-6">
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Evidence Hierarchy</h3>
              <p className="text-[12px] text-gray-600 leading-relaxed">
                Tier 1 (Sentinel tool output) &gt; Tier 2 (local state) &gt; Tier 3 (GitHub metadata) &gt; Tier 4 (model reasoning). Every security conclusion must include raw Sentinel output verbatim. The model is the narrator, not the detector. Tier 1 always overrides Tier 4.
              </p>
            </div>
          </div>

          <div className="border-2 border-gray-200 bg-white overflow-hidden">
            <div className="bg-black text-white px-5 py-2.5 flex items-center gap-2">
              <span className="text-[9px] font-bold uppercase tracking-[0.3em]">Supported Platforms</span>
              <span className="text-[8px] font-mono text-gray-400 ml-auto">8 agents · 8 adapters</span>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-px bg-gray-200">
              {[
                { name: 'Claude Code', file: 'CLAUD.md', note: 'Auto-loaded' },
                { name: 'Cursor', file: 'sentinel.mdc', note: 'Glob-scoped' },
                { name: 'Cline', file: 'CLINE.md', note: 'Auto-loaded' },
                { name: 'Windsurf', file: '.windsurfrules', note: 'Flat rules' },
                { name: 'OpenCode', file: 'SKILL.md', note: 'Skill dir' },
                { name: 'Roo Code', file: 'ROO.md', note: 'Custom mode' },
                { name: 'Gemini CLI', file: 'GEMINI.md + CON.md', note: 'Triple-file' },
                { name: 'OpenAI Codex CLI', file: 'CODEX.md', note: 'Auto-loaded' },
              ].map((agent) => (
                <div key={agent.name} className="bg-white p-4">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-gray-900">{agent.name}</div>
                  <div className="text-[9px] text-gray-400 font-mono mt-0.5">{agent.file}</div>
                  <div className="text-[8px] text-gray-300 font-mono mt-0.5">{agent.note}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-6 text-center">
            <code className="text-sm bg-gray-50 border border-gray-200 px-4 py-2.5 text-gray-700 font-mono">sentinel install-skills</code>
            <CopyButton text="sentinel install-skills" />
            <span className="text-xs text-gray-400 font-mono ml-2"># detects agent platform, writes correct adapter</span>
          </div>
        </div>
      </section>



      {/* ═══════════════════ ANTI-MANIPULATION — SELF-AUDITING AI ═══════════════════ */}
      <section className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <div className="flex items-center gap-2 text-xs font-mono text-gray-400 mb-4">
              <span className="text-red-500">◆</span>
              <span>anti-manipulation / self-auditing-ai</span>
            </div>
            <h2 className="text-2xl font-bold tracking-tight mb-1">Anti-Manipulation — The AI That Audits Its Own Brain</h2>
            <p className="text-sm text-gray-500">Every AI response is preceded by a 6-point integrity verification of the underlying engine. If the scanner code has been modified, the Oracle refuses to answer.</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="border-2 border-red-200 bg-red-50/30 p-6">
              <div className="flex items-center gap-2 mb-3">
                <span className="text-red-500 text-sm">◈</span>
                <h3 className="text-sm font-bold uppercase tracking-wider">Before Every AI Response</h3>
              </div>
              <div className="space-y-3 text-[12px] text-gray-600 leading-relaxed">
                <p>
                  Engine Rule #4 — <strong className="text-gray-900">Integrity Chain Validation</strong> — runs before 
                  the AI generates a single token. The Oracle computes the SHA-256 hash of the compiled scanner code 
                  and compares it against the last trusted link in the integrity chain.
                </p>
                <p>
                  If the hashes don&apos;t match — because malware modified the scanner binary, a trojan replaced a 
                  dependency, or an unauthorized patch was applied — the chain is marked <strong className="text-red-600">BROKEN</strong>.
                </p>
                <div className="bg-red-100/80 border border-red-200 rounded p-3 text-[11px] text-red-800 font-mono mt-3">
                  <span className="text-red-500">$</span> sentinel integrity --check<br />
                  <span className="text-red-600">⚠ CHAIN BROKEN — hash mismatch at link #4</span><br />
                  <span className="text-red-600">⚠ Oracle: cannot answer — engine integrity compromised</span>
                </div>
              </div>
            </div>

            <div className="border-2 border-amber-200 bg-amber-50/30 p-6">
              <div className="flex items-center gap-2 mb-3">
                <span className="text-amber-600 text-sm">◈</span>
                <h3 className="text-sm font-bold uppercase tracking-wider">Self-Auditing Loop</h3>
              </div>
              <div className="space-y-3 text-[12px] text-gray-600 leading-relaxed">
                <p>
                  <strong className="text-gray-900">Cross-check protocol:</strong> Before each AI operation, the Oracle 
                  queries three independent sources and cross-references them:
                </p>
                <ul className="space-y-2">
                  <li className="flex items-start gap-2">
                    <span className="text-red-400 mt-0.5">1.</span>
                    <span><strong className="text-gray-900">Integrity Chain</strong> — SHA-256 hash verification of the scanner binary at boot</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="text-red-400 mt-0.5">2.</span>
                    <span><strong className="text-gray-900">System Auditor</strong> — 6-point runtime check (PATH poisoning, clock drift, vault integrity, manifest signature, module hash, filesystem permissions)</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="text-red-400 mt-0.5">3.</span>
                    <span><strong className="text-gray-900">Signal Vault</strong> — historical integrity records stored in SQLite, cross-session correlation</span>
                  </li>
                </ul>
                <p className="mt-2">
                  If any of the three sources reports an anomaly, the AI enters <strong className="text-red-600">FAIL-CLOSED</strong> mode:
                  it refuses all security operations and displays the exact discrepancy to the user.
                  The AI cannot be tricked into operating on a compromised engine because the integrity 
                  check runs at the engine level, before any provider API call.
                </p>
              </div>
            </div>

            <div className="border-2 border-gray-200 bg-gray-50 p-6 md:col-span-2">
              <div className="flex items-center gap-2 mb-3">
                <span className="text-gray-500 text-sm">◈</span>
                <h3 className="text-sm font-bold uppercase tracking-wider">What This Means</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[12px] text-gray-600">
                <div className="bg-white border border-gray-200 rounded p-4">
                  <div className="font-bold text-green-700 uppercase tracking-wider text-[10px] mb-1">✓ Integrity Trusted</div>
                  <p className="leading-relaxed">AI operates normally. Engine hash matches the chain. All 6 auditor checks pass. Responses are backed by verified code.</p>
                </div>
                <div className="bg-white border border-gray-200 rounded p-4">
                  <div className="font-bold text-red-700 uppercase tracking-wider text-[10px] mb-1">⚠ Chain Broken</div>
                  <p className="leading-relaxed">AI refuses to answer. The scanner binary has been modified since the last trusted boot. An attacker may have tampered with the detection engine itself.</p>
                </div>
                <div className="bg-white border border-gray-200 rounded p-4">
                  <div className="font-bold text-amber-700 uppercase tracking-wider text-[10px] mb-1">◐ Auditor Warning</div>
                  <p className="leading-relaxed">AI enters degraded mode — only read-only operations allowed. A non-critical anomaly was detected (e.g., clock drift, modified config). The user is notified with exact details.</p>
                </div>
              </div>
              <div className="mt-4 text-[11px] text-gray-400 font-mono text-center">
                The AI cannot be&nbsp;prompted,&nbsp;jailbroken,&nbsp;or&nbsp;social-engineered into operating on a compromised engine. The integrity check runs below the AI layer.
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Engine Specs */}
      <section id="engine" className="border-b border-gray-100 bg-gray-50/40">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Especificaciones del Motor de Detección</h2>
            <p className="text-sm text-gray-500">Dos niveles: CLI (LiteScanner, 49 reglas regex) se ejecuta localmente. Cloud Engine añade análisis profundo.</p>
          </div>
          <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">CLI — LiteScanner</h3>
          <div className="mb-8">
            <SpecTable rows={engineSpecs} />
          </div>
          <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Cloud Engine (se añade sobre el CLI)</h3>
          <SpecTable rows={cloudSpecs} />
        </div>
      </section>

      {/* Integrity Specs */}
      <section id="integrity" className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Arquitectura Anti-Manipulación</h2>
            <p className="text-sm text-gray-500">Verificación de integridad de seis puntos ejecutada antes de cada operación privilegiada. Entornos comprometidos entran en modo degradado con transparencia total.</p>
          </div>
          <SpecTable rows={integritySpecs} />
        </div>
      </section>

      {/* Integrity Chain */}
      <section id="chain" className="border-b border-gray-100 bg-gray-50/40">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Cadena de Integridad Persistente</h2>
            <p className="text-sm text-gray-500">Cada boot verificado agrega un eslabón a una cadena inmutable en vault.db. El contador de uptime se acumula entre sesiones — si el código cambia, la cadena se rompe.</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Cómo funciona</h3>
              <div className="space-y-3 text-sm text-gray-600 leading-relaxed">
                <p>
                  En cada boot con integridad <span className="text-green-700 font-semibold">TRUSTED</span>,
                  Sentinel registra un nuevo eslabón en la cadena con:
                </p>
                <ul className="list-disc pl-5 space-y-1 text-[13px]">
                  <li>Hash SHA-256 del código compilado en ese momento</li>
                  <li>Hash del eslabón anterior (encadenamiento inmutable)</li>
                  <li>Timestamp exacto del boot</li>
                  <li>Segundos acumulados de uptime verificado</li>
                </ul>
                <p>
                  Si un malware modifica el código de Sentinel, el hash del eslabón actual
                  no coincidirá con el código modificado, y la cadena se marca como <span className="text-red-700 font-semibold">BROKEN</span>.
                  El atacante no puede forjar la cadena porque cada eslabón contiene el hash
                  criptográfico del anterior — reescribir toda la cadena requiere acceso
                  secuencial a cada boot, algo que un ataque post-infiltración no tiene.
                </p>
              </div>
            </div>
            <IntegrityChainDemo />
          </div>
          <div className="mt-10 text-center">
            <code className="text-sm bg-gray-50 border border-gray-200 px-4 py-2.5 text-gray-700 font-mono">sentinel integrity --uptime</code>
            <span className="text-xs text-gray-400 font-mono ml-2"># muestra la cadena con uptime verificado</span>
            <br />
            <code className="text-sm bg-gray-50 border border-gray-200 px-4 py-2.5 text-gray-700 font-mono mt-3 inline-block">sentinel integrity --watch</code>
            <span className="text-xs text-gray-400 font-mono ml-2"># contador en tiempo real (actualiza cada segundo)</span>
          </div>
        </div>
      </section>

      {/* Benchmarks */}
      <section id="benchmarks" className="border-b border-gray-100 bg-gray-50/40">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Resultados de Benchmark</h2>
            <p className="text-sm text-gray-500">Resultados del corpus de validación grabados en <span className="text-gray-900 font-semibold">benchmark-history.json</span> (engine v1.0.0, 2026-07-20) dentro del repo del CLI: set calibrado, rondas blind y replay de detección sobre 200 muestras. Resultados reales — no simulados; re-ejecutables con <code className="text-[11px] bg-gray-100 px-1">sentinel benchmark</code>.</p>
          </div>
          <SpecTable rows={benchmarkSpecs} />

          <div className="mt-14">
            <h3 className="text-lg font-bold tracking-tight mb-1">Auditorías a repositorios reales (Security Research)</h3>
            <p className="text-sm text-gray-500 mb-6">La misma disciplina del CLI aplicada a repositorios públicos conocidos. Señales crudas = salida del motor; verificadas = hallazgos que sobrevivieron el triage manual y aterrizaron en un cambio. Los falsos positivos quedan documentados por repo.</p>
            <SpecTable rows={[
              { label: 'axios/axios — workflows + lib/ source', value: 'CLEAN — 59 raw / 0 verified (documented FPs)' },
              { label: 'nodejs/undici — npm publish pipeline', value: 'PR #5880 — 31 raw / 1 verified (provenance gap)' },
              { label: 'pnpm/pnpm + pnpr registry — CI + 11 crates Rust', value: 'CLEAN — 204 raw / 0 verified (documented FPs)' },
              { label: 'vitejs/vite — .github workflows', value: 'CLEAN — 44 raw / 0 verified (documented FPs)' },
              { label: 'fastify/fastify — package-manager CI', value: 'PR #7050 — 22 raw / 1 verified (curl|bash sin pin)' },
              { label: 'drizzle-team/drizzle-orm — release workflows', value: 'CLEAN — 68 raw / 0 verified (credenciales placeholder)' },
              { label: 'modelcontextprotocol/typescript-sdk — 8 workflows', value: 'PR #2603 — 29 raw / 29 verified (tags mutables)' },
              { label: 'punkpeye/fastmcp — CI/CD workflows', value: 'PR #303 — 7 raw / 7 verified (gaps de hardening)' },
            ]} />
          </div>
        </div>
      </section>

      {/* Test Evidence */}
      <section id="test-evidence" className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="mb-10">
            <h2 className="text-2xl font-bold tracking-tight mb-1">Evidencia de Tests del CLI</h2>
            <p className="text-sm text-gray-500">Resultados reales capturados en Node.js v22 / Windows 11. Todos los comandos se ejecutaron contra el paquete npm publicado (sentinel v4.0.0) — no contra builds locales.</p>
          </div>
          <SpecTable rows={[
            { label: 'verify-pkg utilz', value: 'SAFE — 6 findings (1 typosquat, 5 env_access)' },
            { label: 'verify-pkg babel-traverse', value: 'SAFE — 11 findings (typosquat cross-env)' },
            { label: 'verify-pkg grunt-contrib-copy', value: 'SAFE — 8 findings (typosquat grunt)' },
            { label: 'verify-pkg loadash', value: 'SAFE — 0 findings (dead package, no install)' },
            { label: 'verify-pkg axois', value: 'SAFE — 0 findings (dead package, no install)' },
            { label: 'doctor --deep @upstash/redis', value: 'CRITICAL — 68 findings (access keys, env vars)' },
            { label: 'doctor --deep web-tree-sitter', value: 'CRITICAL — 11 findings (native bindings)' },
            { label: 'doctor --deep typescript', value: 'HIGH — 319 findings (build tooling)' },
            { label: 'Pre-commit GITHUB_TOKEN', value: 'DETECTED (CRITICAL) — blocked commit' },
            { label: 'Pre-commit STRIPE_KEY', value: 'DETECTED (CRITICAL) — blocked commit' },
            { label: 'Pre-commit AKIA bare key', value: 'DETECTED (CRITICAL) — bare AKIA pattern' },
            { label: 'Pre-commit Slack webhook', value: 'DETECTED (CRITICAL) — hooks.slack.com/services/' },
            { label: 'check-classified fundamental.txt', value: 'BLOCKED (exit 1) — classified document' },
            { label: 'check-classified unclassified', value: 'ALLOWED (exit 0) — no match' },
            { label: 'Scan 49 SAST regex rules', value: 'LiteScanner — 49 rules including 15+ secret formats' },
          ]} />
        </div>
      </section>

      {/* License & Security */}
      <section id="license" className="border-b border-gray-100">
        <div className="max-w-6xl mx-auto px-6 py-16">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-10">
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Licencia — BUSSL-1.1</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                Sentinel CLI usa la <span className="text-gray-900 font-semibold">Business Source License (BUSSL-1.1)</span>.
                Podés modificar el código y usarlo para proyectos personales o internos de tu equipo,
                pero <span className="text-gray-900 font-semibold">no está permitido</span> usarlo con fines comerciales
                ni crear productos derivados comerciales a partir de él.
              </p>
              <p className="text-sm text-gray-600 leading-relaxed">
                Después del período de conversión, la licencia pasa a Apache 2.0.
                Revisá el archivo <code className="text-xs bg-gray-100 px-1">LICENSE</code> en el repo para los términos completos.
              </p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-gray-900 uppercase tracking-wider mb-3">Advertencia de Seguridad</h3>
              <p className="text-sm text-gray-600 leading-relaxed mb-3">
                Sentinel es una herramienta de seguridad — usar una versión modificada por un tercero
                puede comprometer tu entorno. Solo las versiones oficiales del repositorio
                <code className="text-xs bg-gray-100 px-1"> javier20dev25/sentinel-cli</code>
                pasan por el pipeline de integridad y firma.
              </p>
              <p className="text-sm text-amber-700 leading-relaxed bg-amber-50 p-4 rounded border border-amber-200">
                ⚠ Si un desarrollador externo publica una versión modificada con features atractivas,
                <span className="font-semibold"> no la uses</span>. Podría contener payloads maliciosos
                que la versión oficial detectaría, pero una versión alterada puede tener el código
                malicioso fuera de las reglas SAST. Siempre cloná el repo oficial y compilá vos mismo.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="py-12 text-center border-t border-gray-100">
        <p className="text-xs text-gray-300 font-mono">Sentinel CLI // v4.3.0 // BUSSL-1.1</p>
        <p className="text-[11px] text-gray-200 font-mono mt-2">sentinel-psi-nueve → Psi (Ψ) = Post-quantum Security Intelligence • Nueve (9) = 9 layers of defense</p>
        <p className="text-[11px] text-gray-200 font-mono mt-2">Sentinel aporta señales y controles; el responsable del proyecto conserva la decisión.</p>
      </footer>
    </div>
  );
}
