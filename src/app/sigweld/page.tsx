import type { Metadata } from 'next';
import Link from 'next/link';

const siteUrl = process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app';

export const metadata: Metadata = {
  title: 'Sigweld — Crypto-Agile Hybrid Post-Quantum Artifact Signing & Gatekeeper | javier20dev25',
  description:
    'Sigweld is an independent, MIT-licensed crypto-agile artifact trust infrastructure by Javier Astaroth (@javier20dev25): hybrid Ed25519 + NIST FIPS 204 ML-DSA-65/87 signing, lightweight production Gatekeeper for Kubernetes & APIs, Crypto-Agility Vault, and 4-axis lifecycle inspection.',
  keywords: [
    'Sigweld',
    'javier20dev25 sigweld',
    'post-quantum artifact signing',
    'ML-DSA-65',
    'FIPS 204',
    'Ed25519 hybrid signing',
    'crypto-agility',
    'cryptographic lifecycle',
    'trust policy engine',
    'RFC 8785 JCS',
    'agent pack signing',
    'MCP supply chain security',
    'SLH-DSA FIPS 205',
  ],
  alternates: {
    canonical: `${siteUrl}/sigweld`,
  },
  openGraph: {
    title: 'Sigweld — Crypto-Agile Artifact Trust Infrastructure',
    description:
      'Hybrid Ed25519 + ML-DSA-65 (FIPS 204) artifact signing, signed trust policies, anti-rollback state, and 4-axis lifecycle inspection for autonomous agent packs and CI/CD.',
    url: `${siteUrl}/sigweld`,
    type: 'website',
    images: [{ url: `${siteUrl}/brand/sigweld.jpg`, width: 1024, height: 1024, alt: 'Sigweld Logo' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Sigweld — Hybrid Post-Quantum Artifact Trust | javier20dev25',
    description:
      'Independent MIT library & CLI for Ed25519 + ML-DSA-65 signing, signed trust policies, and offline cryptographic lifecycle inspection.',
    images: [`${siteUrl}/brand/sigweld.jpg`],
  },
};

export default function SigweldPage() {
  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareSourceCode',
    name: 'Sigweld',
    description:
      'Crypto-agile artifact trust infrastructure combining Ed25519 and NIST FIPS 204 ML-DSA-65 hybrid signatures with signed trust policies and offline lifecycle inspection.',
    codeRepository: 'https://github.com/javier20dev25/sigweld',
    programmingLanguage: 'JavaScript',
    runtimePlatform: 'Node.js >= 20',
    license: 'https://github.com/javier20dev25/sigweld/blob/main/LICENSE',
    url: `${siteUrl}/sigweld`,
    author: {
      '@type': 'Person',
      name: 'Javier Astaroth',
      alternateName: 'javier20dev25',
      url: 'https://github.com/javier20dev25',
    },
  };

  return (
    <div className="min-h-screen bg-black text-gray-200 font-mono">
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
      />

      <nav className="border-b border-gray-900 bg-black px-6 py-4 flex items-center justify-between max-w-5xl mx-auto">
        <div className="flex items-center gap-3">
          <img
            src="/brand/sigweld.jpg"
            alt="Sigweld"
            className="h-9 w-9 rounded border border-gray-800 object-cover"
          />
          <span className="font-bold text-white tracking-wider uppercase text-sm">SIGWELD</span>
        </div>
        <div className="flex items-center gap-5 text-xs uppercase tracking-wider">
          <Link href="/nighttrace" className="text-gray-400 hover:text-white">NIGHTTRACE</Link>
          <Link href="/" className="text-gray-400 hover:text-white">Sentinel</Link>
          <a
            href="https://github.com/javier20dev25/sigweld"
            target="_blank"
            rel="noopener noreferrer"
            className="border border-cyan-800 bg-cyan-950/30 px-3 py-1.5 text-cyan-300 hover:bg-cyan-900 hover:text-white"
          >
            GitHub Repo
          </a>
        </div>
      </nav>

      <main className="max-w-5xl mx-auto px-6 py-14 space-y-12">
        <header className="space-y-4 border-b border-gray-900 pb-10">
          <div className="text-[11px] uppercase tracking-widest text-cyan-400 font-bold">
            MIT Open Source · Node.js &gt;= 20 · Local-First
          </div>
          <h1 className="text-3xl sm:text-5xl font-bold text-white tracking-tight">
            Sigweld — Crypto-Agile Artifact Trust Infrastructure
          </h1>
          <p className="text-sm text-gray-400 max-w-3xl leading-relaxed">
            Independent library and CLI by Javier Astaroth (@javier20dev25) for signing, inspecting,
            and enforcing hybrid Ed25519 + NIST FIPS 204 ML-DSA-65/87 provenance across CI/CD pipelines,
            Kubernetes admission webhooks, API gateways, and local-first environments.
          </p>
        </header>

        <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="border border-gray-900 bg-zinc-950 p-6 space-y-2">
            <h2 className="text-sm font-bold text-white uppercase">Production PQC Gatekeeper &amp; Anti-Replay</h2>
            <p className="text-xs text-gray-400 leading-relaxed">
              Zero-dependency HTTP gatekeeper (`sigweld gatekeeper`) exposing `/v1/verify` and
              Kubernetes `ValidatingAdmissionWebhook` (`/v1/k8s/admit`). Enforces `ReplayGuard`
              (single-use nonces, TTL expiry, monotonic sequences, audience binding) and emits
              `sigweld-audit/v1` events to Sentinel Runtime.
            </p>
          </div>
          <div className="border border-gray-900 bg-zinc-950 p-6 space-y-2">
            <h2 className="text-sm font-bold text-white uppercase">Crypto-Agility Vault</h2>
            <p className="text-xs text-gray-400 leading-relaxed">
              Centralized control plane (`sigweld vault`) to rotate PQC profiles
              (`hybrid-ed25519-mldsa65-v1` to `hybrid-ed25519-mldsa87-v1`), rotate signer keys,
              or revoke compromised `keyid`s via CLI or API without modifying pipeline code.
            </p>
          </div>
          <div className="border border-gray-900 bg-zinc-950 p-6 space-y-2">
            <h2 className="text-sm font-bold text-white uppercase">Benchmarks &amp; 100-Probe Red Team</h2>
            <p className="text-xs text-gray-400 leading-relaxed">
              Layer-separated verification: ~3.40 ms pure hybrid crypto (`Ed25519 + ML-DSA-65`),
              ~3.58 ms with RFC 8785 JCS + `_weld` envelope, tested across 2,000 concurrent ops,
              incomplete TCP fault injection, and 100 Red Team adversarial probes.
            </p>
          </div>
          <div className="border border-gray-900 bg-zinc-950 p-6 space-y-2">
            <h2 className="text-sm font-bold text-white uppercase">Trust Policy Engine &amp; 4-Axis Inspection</h2>
            <p className="text-xs text-gray-400 leading-relaxed">
              Signed policies (`sigweld-policy/v1`) enforce pinned trust roots (`--trust-sha256`),
              per-lineage monotonic `policyVersion`, `POLICY_STALE`, `TIME_UNTRUSTED`, and
              diagnostic 4-axis lifecycle inspection (`sigweld inspect`).
            </p>
          </div>
        </section>

        <section className="border border-gray-900 bg-zinc-950 p-6 space-y-3">
          <h2 className="text-sm font-bold text-white uppercase">Quick Start</h2>
          <pre className="text-xs text-cyan-300 overflow-x-auto leading-relaxed">
{`git clone https://github.com/javier20dev25/sigweld.git
cd sigweld && npm install && npm test
npx sigweld init
npx sigweld gatekeeper --port 8787`}
          </pre>
        </section>
      </main>
    </div>
  );
}
