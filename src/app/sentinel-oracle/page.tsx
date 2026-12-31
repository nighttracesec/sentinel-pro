import OraclePage from '@/components/OraclePage';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Sentinel Oracle | Autorización de merge y seguridad de PR',
  description:
    'Servidor autohospedado que mantiene las credenciales de merge en Oracle, requiere aprobación WebAuthn y presenta análisis de seguridad para pull requests.',
  keywords: ['Sentinel Oracle', 'autorización de merge GitHub', 'aprobación WebAuthn', 'seguridad de pull requests', 'MCP para agentes'],
  alternates: { canonical: '/sentinel-oracle' },
  openGraph: {
    title: 'Sentinel Oracle | Autorización de merge y seguridad de PR',
    description:
      'Aprobación WebAuthn desde un dispositivo separado, credenciales de merge aisladas y análisis de pull requests.',
    url: 'https://sentinel-psi-nine.vercel.app/sentinel-oracle',
  },
};

export default function Page() {
  return <OraclePage />;
}
