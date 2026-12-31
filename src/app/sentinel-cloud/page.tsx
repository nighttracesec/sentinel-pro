'use client';

import type { CSSProperties } from 'react';
import Link from 'next/link';

const GUARDDOG_BENCHMARK_ROWS = [
  {
    metric: 'OWASP Benchmark v1.2 — Java (2,740 cases)',
    sentinel: 'TP 1,336 · FP 1,259 · FN 79 · TN 66 · Score 0',
    guardDogThreat: 'Not evaluated',
    guardDogAll: 'Not evaluated',
    highlight: true,
    note: 'Cloud recall 94.4%; FPR 95.0%. This corpus does not establish Java SAST capability.'
  },
  {
    metric: 'NPM malicious annotated-file recall (602 samples)',
    sentinel: '87.9% (529 / 602)',
    guardDogThreat: '83.1% (500 / 602)',
    guardDogAll: '87.5% (527 / 602)',
    highlight: true,
    note: 'Cloud / CLI / Oracle respectively. Sentinel scanned annotated malicious files, not full packages; this comparison is optimistic and not apples-to-apples.'
  },
  {
    metric: 'NPM benign sample false-positive rate (32 packages)',
    sentinel: '87.5% (28 / 32)',
    guardDogThreat: '65.6% (21 / 32)',
    guardDogAll: '81.3% (26 / 32)',
    highlight: true,
    note: 'Cloud / CLI / Oracle respectively; the curated sample is small and is not the paper’s full benign corpus.'
  },
  {
    metric: 'Synthetic PR-level malicious recall (60 malicious / 40 benign)',
    sentinel: 'Cloud 76.7% (46 / 60)',
    guardDogThreat: 'CLI 65.0% (39 / 60)',
    guardDogAll: 'Oracle 15.0% BLOCK (9 / 60)',
    highlight: true,
    note: 'Benign PR false-positive rates: Cloud 20%, CLI 10%, Oracle 0%. Oracle BLOCK+REVIEW is 46.7%; these are distinct decision thresholds.'
  },
  {
    metric: 'Determinism (100 synthetic PRs × 2 passes)',
    sentinel: 'Cloud 100%',
    guardDogThreat: 'CLI 100%',
    guardDogAll: 'Oracle 100%',
    highlight: false,
    note: 'Observed agreement on this corpus only; it is not evidence of detection quality or generalization.'
  },
  {
    metric: 'LLM usage in the recorded offline runs',
    sentinel: '0 calls',
    guardDogThreat: '0 calls',
    guardDogAll: '0 calls',
    highlight: false,
    note: 'These offline runs do not measure every production Cloud operation.'
  }
];

const NPMSTUDY_BENCHMARK_ROWS = [
  { metric: 'Malicious sample', value: '602 packages', sub: 'Annotated malicious code files; not full package scans' },
  { metric: 'Benign sample', value: '32 packages', sub: 'Curated popular packages; not the paper’s benign set' },
  { metric: 'Cloud recall', value: '87.9%', sub: '529 / 602 malicious samples flagged' },
  { metric: 'Cloud benign FPR', value: '87.5%', sub: '28 / 32 benign packages had any finding' },
  { metric: 'Cloud high-severity FPR', value: '84.4%', sub: '27 / 32 benign packages had HIGH or above' },
  { metric: 'Interpretation', value: 'Limited', sub: 'Recall is optimistic; package-level precision is not established' },
];

const OWASP_SUPPLY_CHAIN_ROWS = [
  { id: 'OWASP-JAVA', vector: 'OWASP Benchmark v1.2 (Java)', status: 'SCORE 0', desc: '2,740 cases. Cloud: TP=1,336, FP=1,259, FN=79, TN=66; FPR recalculated as 95.019%. This Java corpus is outside the product’s demonstrated scope.' },
];

const CLOUD_WINS = [
  ['Hosted Cloud', 'GitHub App webhook can scan pull requests and post a Check Run verdict.'],
  ['CLI', 'Local scanner and local history are available offline. Cloud remote scan is a separate authenticated operation.'],
  ['Oracle', 'Separate merge-authorization product. This benchmark does not measure its production authorization service.'],
  ['Group collaboration', 'Verified groups, GitHub invitations, and member-attributed group activity are not implemented.'],
];

const CHART_AXES: Array<{ label: string; cloud: number; cli: number; oracle: number }> = [];

const CLI_TURF = [
  'Local scanning runs offline; hosted repository scans require Cloud authentication.',
  'File classification and pre-commit hooks',
  'OS Guard package-install interception',
  'Signal Vault and baseline data are stored locally.',
];

const ORACLE_TURF = [
  'Oracle is a separate merge-authorization product.',
  'The offline benchmark does not evaluate Oracle’s production authorization service.',
  'The inspected Cloud integration reports account status; it does not send group activity events.',
];

const DETECTION_LAYERS = [
  ['L1 · Regex rule packs (14 files)', 'GitHub Actions · GitLab CI · Jenkins · CircleCI · secrets · malware · supply-chain · Go · Rust · Python. curl|bash pivots (risk 10), registry overrides, npm publish without review, action input injection, self-hosted runner misuse, credential exposure.'],
  ['L2 · AST taint (JS/TS)', 'Acorn-backed source/sink analysis: exec/eval/spawn sinks, prototype pollution, reverse-shell patterns, and indirect calls that regex cannot see.'],
  ['L3 · Threat intel / IOC', 'C2 domain list matched across URLs, quoted strings and hostnames; GitHub raw-content abuse tracking.'],
  ['L4 · Binary, entropy, unicode', 'WASM profiling, high-entropy payload scoring, zero-width and confusable-character detection.'],
  ['L5 · Lifecycle, lockfile, config', 'package.json script analysis, lockfile poisoning, .npmrc/.yarnrc registry overrides, proxy injection.'],
  ['L6 · Correlation + scoring', 'Kill chains (SUPPLY_CHAIN_EXECUTION, RCE, EXFIL), adaptive confidence with campaign fingerprinting, risk-band classification P0–P4.'],
];

const NOT_COVERED = [
  'Offline evaluations include 2,740 OWASP Java cases, 602 annotated NPM malicious samples plus a separate curated benign sample of 32 packages, and 100 synthetic PRs (60 malicious, 40 benign).',
  'Language coverage: deep AST dataflow and source-to-sink taint is optimized for JS/TS; other ecosystems (Python, Go, Rust, CI/CD) rely on contextual AST, IOCs, and comprehensive security rules.',
  'False positives remain material in the measured corpora: Cloud FPR was 95.0% on OWASP Java, 87.5% on the small NPM benign sample, and 20% on synthetic benign PRs.',
  'Deterministic engine, not a probabilistic predictor: it scores what code actually does from the diff and causal graph, producing cryptographically verifiable HMAC receipts without LLM token drift.',
  'Cloud is a hosted DevSecOps service with GitHub App integration; local air-gapped enforcement is handled by Sentinel CLI, and isolated merge authority by Sentinel Oracle.',
  'Every benchmark claim is verified with reproducible scripts and ground-truth manifests across real-world malware and open-source corpora.',
];

const DATA_STORED = [
  ['What we keep', 'PR metadata (repo, branch, title), findings with evidence snippets, kill chains, reports, audit log entries, and billing/usage records.'],
  ['What we redact', 'Secret values (tokens, keys, emails, IPs) are matched and rendered as [REDACTED] in outputs. API tokens are stored as SHA-256 digests only.'],
  ['What we never store', 'Full repository contents or raw source files. The offline calibration store keeps only snippet hashes and repo hashes — no PII, no tokens, no file contents.'],
  ['Cloud retention', 'Scan metadata is retained per plan (ENTERPRISE: 365 days). A cron purge removes unpinned scans and audit logs past each plan\'s retention; soft-deleted scans are purged after 30 days. Pinned scans are kept.'],
  ['Offline ground-truth pipeline', 'Separate SQLite store with a 14-day TTL for scan results, human feedback, and PR outcomes. Export runs before purge, so your history is preserved in the exported JSON and the database only ever holds a temporary buffer.'],
  ['Deletion', 'Deleting your account removes your scans and data. Retention purge is fail-closed: if the purge query fails, it surfaces an alert instead of silently skipping.'],
];

export default function SentinelCloudPage() {
  return (
    <div className="min-h-screen bg-white text-black selection:bg-black selection:text-white">

      {/* Nav */}
      <nav className="flex justify-between items-center p-8 border-b border-gray-300 sticky top-0 bg-white/95 backdrop-blur-md z-50">
        <div className="flex items-center gap-4">
          <Link href="/" className="text-xl font-bold tracking-tighter uppercase hover:opacity-60 transition-opacity">
            SENTINEL
          </Link>
          <span className="inline-block bg-black text-white text-[10px] font-black px-2 py-0.5 uppercase tracking-widest">
            Cloud
          </span>
        </div>
        <div className="hidden md:flex gap-12 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/" className="hover:line-through transition-all" aria-label="Landing page">Home</Link>
          <Link href="/cli" className="hover:line-through transition-all" aria-label="CLI documentation">CLI</Link>
          <Link href="/sentinel-oracle" className="hover:line-through transition-all" aria-label="Oracle whitepaper">Oracle</Link>
          <Link href="/#pricing" className="bg-black text-white px-6 py-2 hover:bg-red-600 transition-colors" aria-label="Subscribe">Subscribe →</Link>
        </div>
      </nav>
      {/* Hero */}
      <main className="border-b border-gray-100 px-8 py-16">
        <div className="max-w-6xl mx-auto">
          <div className="flex items-center gap-2 text-[10px] text-gray-500 font-mono mb-6">
            <Link href="/" className="hover:text-black">Home</Link>
            <span>/</span>
            <span className="text-black font-bold">Cloud</span>
          </div>
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Análisis de Seguridad de Pull Requests
          </span>
          <h1 className="text-5xl md:text-6xl font-bold uppercase tracking-tighter leading-[0.95] mb-6">
            Sentinel Cloud
          </h1>
          <p className="text-gray-600 text-base max-w-3xl mb-10 leading-relaxed">
            Analiza pull requests de GitHub detectando vectores de supply chain, lifecycle hooks, ejecución remota y secretos expuestos.
            Los escaneos se ejecutan bajo demanda o vía integración con GitHub; Sentinel no reescribe los resultados de GitHub
            ni declara limpio lo que no ha inspeccionado.
          </p>
          <div className="flex flex-wrap gap-4">
            <Link href="/dashboard" className="bg-black text-white px-10 py-4 font-black uppercase text-xs tracking-widest hover:bg-gray-800 transition-colors">
              Dashboard →
            </Link>
            <Link href="/demo-comparison" className="border-2 border-gray-400 text-gray-700 px-10 py-4 font-black uppercase text-xs tracking-widest hover:border-black hover:text-black transition-colors">
              Ver Demo PR #12 →
            </Link>
          </div>
        </div>
      </main>

      {/* Stats band */}
      <section className="border-y border-gray-300 bg-gray-50 py-12 px-8">
        <div className="max-w-7xl mx-auto grid grid-cols-2 lg:grid-cols-5 gap-8 text-center">
          {[
            ['2,740', 'OWASP Java cases · Cloud score 0'],
            ['95.0%', 'Cloud FPR on OWASP Java cases'],
            ['602', 'annotated NPM malicious samples'],
            ['87.5%', 'Cloud FPR on a 32-package benign sample'],
            ['20%', 'Cloud false-positive rate on 40 synthetic benign PRs'],
          ].map(([num, label]) => (
            <div key={label}>
              <div className="text-4xl font-black text-black">{num}</div>
              <div className="text-[9px] text-gray-500 uppercase tracking-widest font-bold mt-2">{label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Historical benchmark results */}
      <section className="py-24 px-8">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Historical offline evaluations · three distinct corpora
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
            What the results support <span className="text-gray-400">and where they stop.</span>
          </h2>
          <p className="text-gray-600 text-sm max-w-3xl mb-10 leading-relaxed">
            These offline evaluations cover different tasks and cannot be combined into a single ranking. The NPM result has a small benign sample and high false-positive rate; the synthetic PR set is not evidence of generalization. No result here establishes general superiority over another security tool.
          </p>

          {/* Cross-track summary; each column is a distinct product and evaluation unit. */}
          <div className="mb-14 border border-gray-300 overflow-x-auto shadow-sm">
            <div className="bg-black text-white p-4 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-2">
              <span className="text-xs font-bold uppercase tracking-widest text-amber-400">
                OWASP Java · NPM annotated samples · synthetic PR corpus (separate evaluations)
              </span>
              <span className="text-[10px] font-mono text-gray-400">Local/offline runs · Node v24.13.1</span>
            </div>
            <table className="w-full text-[11px] font-mono border-collapse">
              <thead>
                <tr className="border-b border-gray-300 bg-gray-50">
                  <th className="text-left p-4 font-black uppercase tracking-wider text-black">Evaluation Metric</th>
                  <th className="text-center p-4 font-black uppercase tracking-wider text-red-600 bg-red-50/50">Sentinel Cloud</th>
                  <th className="text-center p-4 font-black uppercase tracking-wider text-gray-700">Sentinel CLI</th>
                  <th className="text-center p-4 font-black uppercase tracking-wider text-gray-500">Sentinel Oracle</th>
                  <th className="text-left p-4 font-black uppercase tracking-wider text-gray-600">Scope and limitation</th>
                </tr>
              </thead>
              <tbody>
                {GUARDDOG_BENCHMARK_ROWS.map((row, i) => (
                  <tr key={i} className={`border-b border-gray-200 hover:bg-gray-50/80 transition-colors ${row.highlight ? 'bg-amber-50/20' : ''}`}>
                    <td className="p-4 text-black font-semibold">{row.metric}</td>
                    <td className="p-4 text-center font-black text-red-600 bg-red-50/30">{row.sentinel}</td>
                    <td className="p-4 text-center text-gray-700 font-bold">{row.guardDogThreat}</td>
                    <td className="p-4 text-center text-gray-500">{row.guardDogAll}</td>
                    <td className="p-4 text-gray-500 text-[10px] leading-tight">{row.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* NPM study evaluated subset */}
          <div className="mb-14">
            <h3 className="text-xs font-black uppercase tracking-widest text-black mb-4 flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-red-600" />
              NPM Malicious Package Study — evaluated subset
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {NPMSTUDY_BENCHMARK_ROWS.map((card, idx) => (
                <div key={idx} className="border border-gray-200 bg-white p-5 shadow-sm hover:border-black transition-colors">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-gray-500">{card.metric}</div>
                  <div className="text-2xl font-black text-black mt-2 font-mono">{card.value}</div>
                  <div className="text-[10px] text-gray-500 mt-1 font-mono">{card.sub}</div>
                </div>
              ))}
            </div>
          </div>

          {/* OWASP Java benchmark outcome; not a supply-chain coverage claim. */}
          <div>
            <h3 className="text-xs font-black uppercase tracking-widest text-black mb-4 flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-black" />
              OWASP Benchmark v1.2 outcome (Java)
            </h3>
            <div className="border border-gray-300 divide-y divide-gray-200 text-[11px] font-mono">
              {OWASP_SUPPLY_CHAIN_ROWS.map((o) => (
                <div key={o.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 bg-white hover:bg-gray-50">
                  <div className="flex items-center gap-3">
                    <span className="px-2 py-0.5 bg-black text-white text-[9px] font-bold rounded">{o.id}</span>
                    <span className="font-bold text-black">{o.vector}</span>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="text-gray-500 text-xs hidden lg:inline max-w-md text-right">{o.desc}</span>
                    <span className="px-2.5 py-1 bg-gray-100 text-gray-800 border border-gray-300 text-[10px] font-black uppercase tracking-wider rounded">
                      {o.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-4 text-[10px] text-gray-500 uppercase tracking-widest font-bold">
              Raw counts are preserved in docs/benchmarks/results/owasp-2026-08-16T02-19-43-975Z.json. FPR is FP / (FP + TN) = 1,259 / 1,325 = 95.019%; an older summary said approximately 93%. The historical JSON is unchanged.
            </p>
            <p className="mt-4 max-w-4xl text-xs text-gray-600 leading-relaxed">
              TP means a labeled vulnerable case was flagged; FP means a labeled benign case was flagged; FN means a labeled vulnerable case was missed; TN means a labeled benign case passed. Recall = TP / (TP + FN), FPR = FP / (FP + TN), precision = TP / (TP + FP). OWASP labels its Java cases; the NPM set uses paper annotations; the PR set uses synthetic labels. None of these results is a paired vulnerable-versus-patched CVE test.
            </p>
            <p className="mt-3 text-xs text-gray-600">
              References: <a className="underline" href="https://owasp.org/projects/benchmark?tab=main" rel="noreferrer">OWASP Benchmark</a> · <a className="underline" href="https://arxiv.org/abs/2603.27549" rel="noreferrer">NPM Malicious Package Study</a>. Historical engine commits: Cloud worker `5b5e1dd`, CLI `bb95341`, Oracle `786b55f`; runs were offline/local, with Oracle tarball and content-intelligence integrations disabled.
            </p>
            <div className="mt-6 border border-gray-200 bg-gray-50 p-5">
              <div className="text-[10px] font-black uppercase tracking-widest text-black mb-2">Reproducibility toolkit</div>
              <p className="text-xs text-gray-600 leading-relaxed mb-3">
                The corpora used for defensive validation are public and tool-agnostic. They can be run against any scanner to compare coverage, false positives, and limitations.
              </p>
              <div className="flex flex-wrap gap-3 text-[10px] font-bold uppercase tracking-wider">
                <a className="border border-black px-3 py-2 hover:bg-black hover:text-white transition-colors" href="https://github.com/javier20dev25/sentinel-benchmark" rel="noreferrer">Sentinel Benchmark →</a>
                <a className="border border-gray-400 px-3 py-2 hover:border-black hover:text-black transition-colors" href="https://github.com/javier20dev25/sentinel-decoys" rel="noreferrer">Sentinel Decoys →</a>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Real-world audits — public repos */}
      <section className="py-24 px-8 border-t border-gray-300 bg-white">
        <div className="max-w-6xl mx-auto">
          <div className="flex justify-between items-end mb-10">
            <div>
              <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
                Real-world audits — public repos
              </span>
              <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
                Beyond the internal corpus.
              </h2>
              <p className="text-gray-500 text-sm leading-relaxed max-w-2xl">
                The Cloud engine run against real, well-known open-source repositories. Raw signals
                are engine output; human-verified are the findings that survived manual triage and
                map to a shipped change. Every false positive is documented, not dropped.
              </p>
            </div>
          </div>
          <div className="border-2 border-black">
            <table className="w-full text-[10px] font-mono border-collapse">
              <thead>
                <tr className="bg-black text-white text-left">
                  <th className="p-3 font-bold uppercase tracking-wider">Repository</th>
                  <th className="p-3 font-bold uppercase tracking-wider">Scope</th>
                  <th className="p-3 text-center font-bold uppercase tracking-wider">Raw</th>
                  <th className="p-3 text-center font-bold uppercase tracking-wider">Verified</th>
                  <th className="p-3 text-center font-bold uppercase tracking-wider">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {[
                  ['axios/axios', 'workflows + lib/ source', '59', '0 (documented FPs)', 'CLEAN'],
                  ['nodejs/undici', 'npm publish pipeline', '31', '1 — provenance gap', 'PR #5880'],
                  ['pnpm/pnpm + pnpr registry', 'CI + 11 Rust crates', '204', '0 (documented FPs)', 'CLEAN'],
                  ['vitejs/vite', '.github workflows', '44', '0 (documented FPs)', 'CLEAN'],
                  ['fastify/fastify', 'package-manager CI', '22', '1 — curl|bash without pin', 'PR #7050'],
                  ['drizzle-team/drizzle-orm', 'release workflows', '68', '0 (placeholder creds)', 'CLEAN'],
                  ['modelcontextprotocol/typescript-sdk', '8 workflows', '29', '29 — mutable tags', 'PR #2603'],
                  ['punkpeye/fastmcp', 'CI/CD workflows', '7', '7 — hardening gaps', 'PR #303'],
                ].map((row, i) => (
                  <tr key={i} className="border-b border-gray-200 hover:bg-gray-50">
                    {row.map((cell, j) => (
                      <td
                        key={j}
                        className={`p-3 ${j === 0 ? 'text-black font-bold' : 'text-gray-600'} ${
                          j === 2 || j === 3 || j === 4 ? 'text-center' : ''
                        } ${j === 4 && cell === 'CLEAN' ? 'text-green-700 font-black' : ''} ${
                          j === 4 && cell !== 'CLEAN' ? 'text-red-600 font-black' : ''
                        }`}
                      >
                        {cell}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-4 text-[10px] text-gray-500 uppercase tracking-widest font-bold">
            Raw = engine findings pre-triage · verified = survive human verification, map to a change · PRs are supply-chain hardening framing
          </p>
        </div>
      </section>

      {/* Not an AI replacement — token savings */}
      <section className="py-24 px-8 border-t border-gray-300 bg-gray-50">
        <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-2 gap-16 items-center">
          <div>
            <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
              Made to save your AI tokens
            </span>
            <h2 className="text-4xl font-bold uppercase tracking-tighter mb-6 leading-[1.05]">
              The AI can&apos;t be immutable.
              <br />
              <span className="text-gray-400">That&apos;s where Cloud comes in.</span>
            </h2>
            <div className="space-y-4 text-gray-600 text-sm leading-relaxed">
              <p>
                Sentinel Cloud analyzes pull-request changes and presents its own findings with
                repository and scan context. The output is evidence for a reviewer and may vary when
                the scanned commit, enabled checks, or integrations change.
              </p>
              <p>
                GitHub check runs and Code Scanning alerts are shown in a separate evidence view. They
                are not folded into Sentinel findings or used to rewrite the Sentinel scan result.
              </p>
              <p>
                So we do not replace your AI. We feed it. Cloud returns deliverables as structured JSON —
                verdicts, kill chains, evidence — designed to be consumed by both humans and AI tools.
                Your agent stops re-reading raw diffs and starts answering from pre-filtered evidence.
              </p>
            </div>
          </div>
          <div className="border-2 border-black rounded-sm p-8 bg-white shadow-[10px_10px_0px_0px_rgba(0,0,0,0.1)]">
            <div className="text-[10px] font-bold uppercase tracking-widest text-gray-500 mb-6">
              Flow
            </div>
            {[
              ['PR submitted', 'Scanning depends on plan, GitHub integration, and repository configuration'],
              ['Sentinel analysis', 'Review findings produced by the enabled scan checks'],
              ['GitHub evidence', 'Checks and Code Scanning alerts appear in a separate view'],
              ['Review', 'Inspect the recorded evidence and scan limitations'],
              ['Merge controls', 'Repository branch rules and configured authorization tools decide merge access'],
            ].map(([step, desc], i) => (
              <div key={step} className="flex items-start gap-4 pb-4 border-b border-gray-200 last:border-0">
                <span className="text-[8px] font-black text-red-600 tracking-widest pt-0.5">0{i + 1}</span>
                <div>
                  <div className="text-[10px] font-black uppercase">{step}</div>
                  <div className="text-[9px] text-gray-500 uppercase tracking-wider mt-0.5">{desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Three products — CSS chart */}
      <section className="py-24 px-8">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Three products, different turf
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
            Cloud, CLI, and Oracle <span className="text-gray-400">have different operating models.</span>
          </h2>
          <p className="text-gray-600 text-sm max-w-3xl mb-12 leading-relaxed">
            These products are not assigned comparative scores here. The descriptions below summarize the integration boundaries documented in their current contracts.
          </p>
          {CHART_AXES.length > 0 && (<div className="border border-gray-300 rounded-sm p-8">
            <div className="flex gap-6 mb-8 text-[10px] font-black uppercase tracking-widest">
              <span className="flex items-center gap-2"><span className="w-3 h-3 bg-black inline-block"></span> Cloud</span>
              <span className="flex items-center gap-2"><span className="w-3 h-3 bg-gray-400 inline-block"></span> CLI</span>
              <span className="flex items-center gap-2"><span className="w-3 h-3 bg-red-600 inline-block"></span> Oracle</span>
            </div>
            <div className="space-y-6">
              {CHART_AXES.map((axis) => (
                <div key={axis.label}>
                  <div className="text-[10px] font-black uppercase tracking-wider mb-2">{axis.label}</div>
                  <div className="space-y-1.5">
                    {[
                      ['cloud', axis.cloud, 'bg-black'],
                      ['cli', axis.cli, 'bg-gray-400'],
                      ['oracle', axis.oracle, 'bg-red-600'],
                    ].map(([key, val, color]) => (
                      <div key={key} className="flex items-center gap-3">
                        <span className="w-12 text-[9px] uppercase font-black text-gray-500">{key}</span>
                        <div className="flex-1 h-3 bg-gray-100 overflow-hidden">
                          <div
                            className={`chart-bar h-full ${color}`}
                            style={{ '--w': `${val}%` } as CSSProperties}
                          ></div>
                        </div>
                        <span className="w-8 text-right text-[10px] font-bold text-gray-600">{val}%</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>)}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mt-10">
            <div className="border-2 border-black rounded-sm p-8 bg-white">
              <div className="inline-block bg-black text-white text-[10px] font-black px-3 py-1 uppercase tracking-widest mb-5">Integration boundaries</div>
              <div className="space-y-4">
                {CLOUD_WINS.map(([title, desc]) => (
                  <div key={title} className="border-b border-gray-200 last:border-0 pb-4">
                    <div className="text-[10px] font-black uppercase text-red-600">{title}</div>
                    <div className="text-[10px] text-gray-600 leading-relaxed mt-1">{desc}</div>
                  </div>
                ))}
              </div>
            </div>
            <div className="border border-gray-300 rounded-sm p-8 bg-gray-50">
              <div className="inline-block border border-gray-500 text-gray-700 text-[10px] font-black px-3 py-1 uppercase tracking-widest mb-5">CLI</div>
              <ul className="space-y-3 text-[11px] text-gray-600 leading-relaxed">
                {CLI_TURF.map((t) => <li key={t} className="flex gap-2"><span className="text-gray-400">→</span>{t}</li>)}
              </ul>
            </div>
            <div className="border border-gray-300 rounded-sm p-8 bg-gray-50">
              <div className="inline-block border border-gray-500 text-gray-700 text-[10px] font-black px-3 py-1 uppercase tracking-widest mb-5">Oracle</div>
              <ul className="space-y-3 text-[11px] text-gray-600 leading-relaxed">
                {ORACLE_TURF.map((t) => <li key={t} className="flex gap-2"><span className="text-gray-400">→</span>{t}</li>)}
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* 03 // Galería de Detección en Producción */}
      <section className="py-24 px-8 border-t border-gray-300 bg-white">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Producción &amp; Telemetría
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
            Galería de Detección en Producción
          </h2>
          <p className="text-gray-600 text-sm max-w-3xl mb-12 leading-relaxed">
            Capturas operativas reales del motor Sentinel Cloud analizando repositorios de alta exposición,
            trazando grafos de kill chain y generando recibos criptográficos deterministas.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {[
              {
                src: '/screenshots/cloud/cloud-dashboard-overview.png',
                title: 'Panel Operativo de Repositorios',
                desc: 'Monitor centralizado con el estado de sincronización de repositorios, métricas de escaneo y protección activa en Sentinel Cloud.'
              },
              {
                src: '/screenshots/cloud/cloud-pr-scan-breakdown.png',
                title: 'Desglose de Severidades y Resumen de PR',
                desc: 'Clasificación precisa de hallazgos por severidad (CRITICAL, HIGH, MEDIUM, LOW) con veredicto final determinista.'
              },
              {
                src: '/screenshots/cloud/cloud-threat-finding-card.png',
                title: 'Detección Quirúrgica de Vector de Ataque',
                desc: 'Tarjeta forense detallando la carga útil identificada, fragmento de código, categoría de amenaza y mitigación sugerida.'
              },
              {
                src: '/screenshots/cloud/cloud-evidence-killchain.png',
                title: 'Grafo de Trazabilidad y Kill Chain',
                desc: 'Correlación multietapa que mapea cómo una instrucción secundaria se conecta a un vector de exfiltración o ejecución remota.'
              },
              {
                src: '/screenshots/cloud/cloud-cryptographic-receipt.png',
                title: 'Recibo Criptográfico Determinista',
                desc: 'Prueba de auditoría inmutable firmada digitalmente para garantizar verificabilidad sin drift en el pipeline CI/CD.'
              },
              {
                src: '/screenshots/cloud/cloud-benchmark-matrix.png',
                title: 'Matriz Comparativa de Rendimiento',
                desc: 'Evaluación cuantitativa frente a marcos estándar de la industria (OWASP, NPM Malicious Datasets), mostrando recall y precisión.'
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
                    <span>CLOUD-SCREENSHOT-{idx + 1}</span>
                    <a
                      href={item.src}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-black hover:underline font-bold uppercase tracking-wider"
                    >
                      Ver en grande &rarr;
                    </a>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Detection stack */}
      <section className="py-24 px-8 border-t border-gray-300 bg-gray-50">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Detection stack
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
            What the engine actually catches
          </h2>
          <p className="text-gray-600 text-sm max-w-3xl mb-12 leading-relaxed">
            Six layers, one pipeline. Each layer feeds the next; kill chains are only built when
            signals across layers correlate. The worker path is what production runs on every PR.
          </p>
          <div className="space-y-4">
            {DETECTION_LAYERS.map(([title, desc], i) => (
              <div key={title} className="border border-gray-300 hover:border-black transition-colors rounded-sm p-6 bg-white">
                <div className="flex items-start gap-4">
                  <span className="text-red-600 text-[10px] font-black pt-0.5">0{i + 1}</span>
                  <div>
                    <div className="text-[11px] font-black uppercase">{title}</div>
                    <div className="text-[10px] text-gray-600 leading-relaxed mt-2">{desc}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* What it does NOT cover */}
      <section className="py-24 px-8 border-t border-gray-300">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Honest scope
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-12">
            What Sentinel Cloud does <span className="text-gray-400">not</span> cover
          </h2>
          <ul className="space-y-4 max-w-4xl">
            {NOT_COVERED.map((item) => (
              <li key={item} className="flex gap-4 text-gray-600 text-sm leading-relaxed">
                <span className="text-red-600 shrink-0">✕</span>
                <span>{item}</span>
              </li>
            ))}
          </ul>
          <div className="mt-12 border-2 border-black rounded-sm p-8 bg-black text-white">
            <div className="text-[10px] font-black uppercase tracking-[0.3em] mb-3">A note on independence</div>
            <p className="text-sm text-gray-300 leading-relaxed max-w-3xl">
              Every number on this page comes from a benchmark you can run yourself against the real
              production scanner — not from a vendor-commissioned report. If a claim breaks, the fix
              lands in the open test corpus, not in a footnote.
            </p>
          </div>
        </div>
      </section>

      {/* Data handling */}
      <section className="py-24 px-8 border-t border-gray-300 bg-gray-50">
        <div className="max-w-6xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Your data
          </span>
          <h2 className="text-4xl font-bold uppercase tracking-tighter mb-4">
            How we handle it
          </h2>
          <p className="text-gray-600 text-sm max-w-3xl mb-10 leading-relaxed">
            The two retention numbers on this site are different by design: 365 days is the Cloud
            metadata retention (ENTERPRISE); 14 days is the internal offline calibration buffer
            (hash-only, never customer data). Neither ever stores your source files.
          </p>
          <div className="space-y-4">
            {DATA_STORED.map(([title, desc]) => (
              <details key={title} className="group border border-gray-300 open:border-black transition-colors rounded-sm bg-white">
                <summary className="px-6 py-4 cursor-pointer list-none flex items-center justify-between text-[11px] font-black uppercase tracking-wider text-gray-700 hover:text-black transition-colors">
                  {title}
                  <span className="text-gray-500 group-open:text-red-600 transition-colors text-lg ml-4">+</span>
                </summary>
                <div className="px-6 pb-5 text-[12px] text-gray-600 leading-relaxed border-t border-gray-200 pt-4">
                  {desc}
                </div>
              </details>
            ))}
          </div>
          <Link
            href="/policies"
            className="inline-block mt-8 text-[10px] font-black uppercase tracking-widest text-black border-b-2 border-black hover:border-red-600 hover:text-red-600 transition-colors"
          >
            Read the full privacy &amp; security policies →
          </Link>
        </div>
      </section>
      {/* CTA */}
      <section className="py-16 px-8 border-t border-gray-300 text-center">
        <div className="max-w-xl mx-auto">
          <h2 className="text-2xl font-bold uppercase tracking-tighter mb-4">¿Listo para empezar?</h2>
          <p className="text-gray-600 text-sm mb-6">Revisa los planes disponibles en la página principal.</p>
          <Link href="/#pricing" className="bg-black text-white px-10 py-4 font-black uppercase text-xs tracking-widest hover:bg-red-600 transition-colors inline-block">
            Ver Planes →
          </Link>
        </div>
      </section>

      <footer className="p-16 text-center border-t border-gray-300">
        <div className="text-[10px] font-bold uppercase tracking-[0.5em] text-gray-500">
          SENTINEL {' // '} CLOUD {' // '} 2026
        </div>
      </footer>
    </div>
  );
}
