import type { Metadata } from 'next';
import NoartexPage from '@/components/NoartexPage';

export const metadata: Metadata = {
  title: 'NOARTEX: Defensive Control Plane & Capability Governance for AI Agents | GitHub',
  description:
    'Official architecture and documentation for NOARTEX (github.com/javier20dev25/NOARTEX). Defensive coordination, fail-closed policy engine (R0-R3), Tetragon eBPF kernel streaming, sub-250ms autonomous threat containment, and 12 agentic security skills.',
  keywords: [
    'NOARTEX',
    'NOARTEX GitHub',
    'javier20dev25 NOARTEX',
    'ARTEX defense',
    'AI agent security',
    'agent capability governance',
    'defensive control plane',
    'runtime security eBPF',
    'Tetragon streaming',
    'autonomous threat containment',
    'fail-closed policy engine',
    'NIGHTTRACE Security Intelligence',
    'cybersecurity AI agents',
  ],
  alternates: { canonical: 'https://sentinel-psi-nine.vercel.app/noartex' },
  openGraph: {
    title: 'NOARTEX: Defensive Control Plane & Capability Governance for AI Agents',
    description:
      'Open-source defensive control plane and runtime capability governance for AI agents countering autonomous threats (ARTEX). Repository available on GitHub.',
    url: 'https://sentinel-psi-nine.vercel.app/noartex',
    siteName: 'NIGHTTRACE Security Intelligence',
    images: [
      {
        url: 'https://sentinel-psi-nine.vercel.app/brand/noartex.jpg',
        width: 512,
        height: 512,
        alt: 'NOARTEX Defensive Control Plane Logo',
      },
    ],
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'NOARTEX: Defensive Control Plane & Capability Governance for AI Agents',
    description:
      'Defensive capability governance and runtime containment against autonomous threats. Open-source on GitHub (javier20dev25/NOARTEX).',
    images: ['https://sentinel-psi-nine.vercel.app/brand/noartex.jpg'],
  },
};

export default function Page() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify({
            '@context': 'https://schema.org',
            '@type': 'SoftwareApplication',
            name: 'NOARTEX',
            alternateName: [
              'NOARTEX Defensive Control Plane',
              'NOARTEX AI Agent Security',
              'NOARTEX GitHub',
              'javier20dev25/NOARTEX',
            ],
            operatingSystem: 'Linux, macOS, Windows',
            applicationCategory: 'SecurityApplication',
            softwareVersion: 'v0.9.2',
            license: 'https://github.com/javier20dev25/NOARTEX/blob/master/LICENSE',
            codeRepository: 'https://github.com/javier20dev25/NOARTEX',
            downloadUrl: 'https://github.com/javier20dev25/NOARTEX/releases/tag/v0.9.2',
            url: 'https://sentinel-psi-nine.vercel.app/noartex',
            author: {
              '@type': 'Person',
              name: 'Javier Astaroth',
              alternateName: 'javier20dev25',
              url: 'https://github.com/javier20dev25',
            },
            publisher: {
              '@type': 'Organization',
              name: 'NIGHTTRACE Security Intelligence',
              url: 'https://sentinel-psi-nine.vercel.app/nighttrace',
              logo: 'https://sentinel-psi-nine.vercel.app/brand/nighttrace.jpg',
            },
            description:
              'Defensive coordination and capability governance infrastructure for AI agents operating against autonomous adversarial threats (such as ARTEX). Includes 12 general-purpose defensive skills, Tetragon eBPF telemetry streaming, and fail-closed policy enforcement.',
            featureList: [
              'Fail-closed policy engine across risk tiers R0 through R3',
              'Continuous Tetragon eBPF kernel event streaming',
              'Sub-250ms autonomous reactive defense containment and rollback',
              '12 general-purpose defensive skills for AI agents',
              'Append-only cryptographic evidence ledger with SHA256 hashes',
            ],
          }),
        }}
      />
      <NoartexPage />
    </>
  );
}
