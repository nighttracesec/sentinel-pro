import type { Metadata } from 'next';
import NighttracePage from '@/components/NighttracePage';

export const metadata: Metadata = {
  title: 'NIGHTTRACE Security Intelligence | Systems Security & Agent Defense Lab',
  description:
    'Laboratorio de ingeniería en ciberseguridad defensiva fundado por Javier Astaroth (@javier20dev25). Creadores del ecosistema Sentinel y NOARTEX: análisis estático determinista, observabilidad de runtime eBPF y control de capacidades para agentes de IA.',
  keywords: [
    'NIGHTTRACE',
    'NIGHTTRACE Security Intelligence',
    'Javier Astaroth',
    'javier20dev25',
    'NOARTEX',
    'Sentinel Cloud',
    'Sentinel CLI',
    'Sentinel Runtime',
    'Sentinel Oracle',
    'Defensive Security Engineering',
    'Supply Chain Security',
    'eBPF Runtime Defense',
    'AI Agent Governance',
  ],
  alternates: { canonical: '/nighttrace' },
  openGraph: {
    title: 'NIGHTTRACE Security Intelligence | Systems Security & Agent Defense Lab',
    description:
      'Ingeniería de seguridad en sistemas, auditoría de código, análisis de runtime y gobernanza de agentes de IA. Fundado y dirigido por Javier Astaroth.',
    url: 'https://sentinel-psi-nine.vercel.app/nighttrace',
    siteName: 'NIGHTTRACE Security Intelligence',
    type: 'website',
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
            '@type': 'Organization',
            name: 'NIGHTTRACE Security Intelligence',
            url: 'https://sentinel-psi-nine.vercel.app/nighttrace',
            logo: 'https://sentinel-psi-nine.vercel.app/brand/nighttrace.jpg',
            founder: {
              '@type': 'Person',
              name: 'Javier Astaroth',
              alternateName: 'javier20dev25',
              url: 'https://github.com/javier20dev25',
            },
            email: 'nighttracesec@gmail.com',
            slogan: 'MONITOR • ANALYZE • PROTECT',
            description:
              'Laboratorio de investigación e ingeniería en seguridad de sistemas, desarrollo de herramientas deterministas de análisis estático, supervisión de runtime con eBPF y planos de control para agentes defensivos.',
            knowsAbout: [
              'Cybersecurity Engineering',
              'Static Application Security Testing (SAST)',
              'eBPF Runtime Security',
              'Supply Chain Defense',
              'AI Agent Capability Governance',
              'Coordinated Vulnerability Disclosure',
            ],
          }),
        }}
      />
      <NighttracePage />
    </>
  );
}
