import CLIPage from '@/components/CLIPage';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Sentinel CLI v4.3 | SAST local, supply chain y hardening npm/pnpm',
  description:
    'Sentinel CLI analiza código, dependencias y cambios de PR en local o CI. Incluye revisión informativa de scripts npm/pnpm, perfiles de hardening y skills para agentes.',
  keywords: ['Sentinel CLI', 'SAST local', 'seguridad de dependencias npm', 'hardening pnpm', 'supply chain security CLI', 'auditoría de scripts'],
  alternates: { canonical: '/cli' },
  openGraph: {
    title: 'Sentinel CLI v4.3: análisis local y hardening de dependencias',
    description:
      'Análisis local y CI para código y dependencias, revisión de scripts de inicio y ciclo de vida, perfiles de hardening y herramientas para agentes.',
    url: 'https://sentinel-psi-nine.vercel.app/cli',
  },
};

export default function CLI() {
  return <CLIPage />;
}
