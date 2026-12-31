import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Policies',
  description:
    'Sentinel Cloud privacy, security and terms of service: how data is collected, retained and protected, and the conditions of using the platform.',
};

const PRIVACY = [
  ['What we collect', 'Account identity via GitHub OAuth, PR metadata (repo, branch, title), scan findings with evidence snippets, kill chains, reports, audit log entries, and billing/usage records.'],
  ['What we never store', 'Full repository contents, raw source files, or secret values. Secrets are matched and rendered as [REDACTED] in outputs; API tokens are stored as SHA-256 digests only.'],
  ['Cloud retention', 'Scan metadata is retained per plan (ENTERPRISE: 365 days). A cron purge removes unpinned scans and audit logs past each plan\'s retention; soft-deleted scans are purged after 30 days. Pinned scans are kept.'],
  ['Offline ground-truth pipeline', 'A separate SQLite store keeps a 14-day temporary buffer of scan results, human feedback, and PR outcomes for calibration. It stores only snippet hashes and repo hashes — no PII, no tokens, no file contents. Export runs before every purge, so history is preserved in the exported JSON.'],
  ['Deletion', 'Deleting your account removes your scans and data. Retention purge is fail-closed: if the purge query fails, it surfaces an alert instead of silently skipping.'],
  ['Third parties', 'GitHub (OAuth and pull-request webhooks), PayPal (subscriptions), Vercel and Railway (hosting), Supabase (Postgres + auth). We do not sell or share personal data for advertising.'],
];

const SECURITY = [
  ['Report integrity', 'Reports are signed with HMAC-SHA256; every audit entry chains into a SHA-256 tamper-evident log.'],
  ['Evidence encryption', 'Evidence snippets are encrypted with AES-256-GCM before persistence.'],
  ['Access model', 'Cloud is a hosted multi-tenant service. Tenant isolation is enforced at the API boundary; admin access requires a read-only Postgres role plus signed tokens.'],
  ['Secrets handling', 'Secret values are never persisted in plaintext; they are matched in-memory, redacted, and stored as digests only.'],
  ['Fail-closed operations', 'Retention purge and downgrade enforcement fail closed: an error surfaces an alert rather than silently skipping the action.'],
  ['Responsible disclosure', 'If you believe you found a vulnerability, contact the maintainer directly. Do not open a public issue for exploit details.'],
  ['Limits', 'No product can claim absolute security. The detection engine is deterministic, scores what code can do from a diff, and does not predict post-compromise behavior.'],
];

const TERMS = [
  ['Service', 'Sentinel Cloud is a hosted security-analysis platform. You access it through your GitHub account via OAuth and, when enabled, the Sentinel Cloud GitHub App may receive pull-request events for repositories you install it on.'],
  ['Acceptable use', 'You may use the platform to scan repositories you own or are authorized to scan. You may not attempt to break tenant isolation, exfiltrate another tenant\'s data, probe the API for tokens or secrets, or use results to attack third parties.'],
  ['Accounts', 'You are responsible for the GitHub account you use and for what is deployed under it. Access tokens are your responsibility; revoke them from the settings page if they leak. Free and paid plans are described on the pricing page and enforced by the billing system.'],
  ['Payments & billing', 'Paid plans are billed through PayPal. Subscriptions are recurring until cancelled from the billing page. Downgrades and cancellations take effect as described in the product; failed payments trigger automatic plan enforcement rather than silent gaps.'],
  ['Your data', 'You retain ownership of the code you scan. The platform stores only scan metadata and evidence snippets (see the privacy policy), never full repository contents. It does not relicense or redistribute your repositories.'],
  ['AI agents & automation', 'The detection engine is deterministic software, not an AI agent; your code is evaluated against static rules and correlation algorithms. You are responsible for what your own agents, code and automation do with the results.'],
  ['Availability', 'The service is provided as-is, with best-effort availability (hosted on Vercel and Railway). There is no uptime SLA on the free tier; paid tiers receive the availability described in their plan.'],
  ['Limitation of liability', 'To the maximum extent permitted by law, the maintainer is not liable for indirect or consequential damages, including lost data, profits or security incidents resulting from your use or misuse of the platform.'],
  ['Changes', 'These terms may be updated to reflect new features or legal requirements. Material changes are announced through the product; continued use after a change constitutes acceptance.'],
  ['Termination', 'You may delete your account and data at any time. The maintainer may suspend accounts that violate these terms or abuse the platform.'],
];


const ACCESS_CONTROL_AND_TOKENS = [
  ['API Key Scopes', 'API keys provide scoped access across five distinct capabilities: "consumer" (full scanning and CLI/Oracle execution), "scan" (remote manifest analysis), "lookup" (threat intelligence queries), "contribute" (reputation telemetry), and "oracle" (WebAuthn merge gating authority).'],
  ['Cryptographic Storage & Zero Plaintext', 'Raw API keys are generated as high-entropy cryptographically random strings displayed exactly once upon creation. Only their SHA-256 hash digests are persisted in the PostgreSQL vault. Stolen database dumps cannot recover functional credentials.'],
  ['Expiration, Rotation & Revocation', 'All tokens enforce mandatory TTL options (30, 90, 180, or 365 days). Maintainers can perform immediate one-click revocations via the Settings panel, invalidating tokens across all active CLI and CI/CD pipelines instantaneously.'],
  ['Group Roles & Granular Permissions (RBAC)', 'Organization groups implement strict Role-Based Access Control: OWNER (full administrative and billing governance), MAINTAINER (credential generation and repository binding), MEMBER (read/scan execution), and AUDITOR (read-only compliance reporting).'],
  ['Tenant Isolation via Row-Level Security (RLS)', 'Every repository, scan report, finding, and activity event is isolated at the database engine level using Supabase PostgreSQL RLS policies tied to authenticated user and group IDs. No tenant can view or mutate another tenant\'s data.'],
  ['Administrative View Safeguards', 'Administrative capabilities (e.g., plan adjustments, audit log inspections) are cryptographically restricted to server-side environment identities using constant-time timing-safe string comparison. No client-side manipulation can elevate privileges.'],
];

const RUNTIME_FLEET_SECURITY_AND_RESPONSIBILITY = [
  ['Shared Responsibility Boundary', 'Host operators are responsible for local Linux kernel configuration (>= 5.4), Tetragon sensor deployment (v1.8.0), systemd service management, and local SQLite evidence file permissions. Sentinel Cloud is responsible for host enrollment token generation (snt_rt_), tenant-isolated ingestion via Row-Level Security, and cryptographic validation of incident envelopes.'],
  ['Telemetry Minimization & Zero Code Storage', 'Sentinel Runtime never reads, buffers, or transmits application source code, proprietary scripts, or file system contents. By default, process arguments and environment variables are excluded from envelopes; only event hashes and deterministic rule IDs are transmitted.'],
  ['Hard Envelope Boundaries & Anti-Infection', 'All incoming runtime envelopes are capped at 32 KB at the API layer and Postgres constraint level. Sentinel Cloud never evaluates, compiles, or executes incoming payload structures. Host identity is derived exclusively from the SHA-256 token digest on the server, eliminating tenant spoofing.'],
  ['Offline Resilience & Pre-Commit Invariant', 'Runtime hosts are fully autonomous. In the event of cloud disconnection, local observation, SQLite hash chaining, and local containment continue without degradation. Destructive containment actions require an ACTION_PLANNED record to be committed to local disk before execution.'],
];

export default function PoliciesPage() {
  return (
    <div className="min-h-screen bg-white text-black font-mono selection:bg-red-500 selection:text-white">
      <nav className="flex justify-between items-center p-8 border-b border-gray-300 sticky top-0 bg-white/95 backdrop-blur-md z-50">
        <div className="flex items-center gap-4">
          <Link href="/" className="text-xl font-bold tracking-tighter uppercase hover:opacity-60 transition-opacity">
            SENTINEL
          </Link>
          <span className="inline-block bg-black text-white text-[10px] font-black px-2 py-0.5 uppercase tracking-widest">
            Policies
          </span>
        </div>
        <div className="hidden md:flex gap-12 text-[10px] font-bold uppercase tracking-widest items-center">
          <Link href="/" className="hover:line-through transition-all" aria-label="Landing page">Home</Link>
          <Link href="/sentinel-cloud" className="hover:line-through transition-all" aria-label="Cloud product page">Cloud</Link>
          <Link href="/cli" className="hover:line-through transition-all" aria-label="CLI documentation">CLI</Link>
        </div>
      </nav>

      <main className="pt-20 pb-24 px-8">
        <div className="max-w-4xl mx-auto">
          <span className="inline-block border-2 border-black text-black text-[10px] font-black px-3 py-1 mb-6 uppercase tracking-[0.2em]">
            Sentinel Cloud
          </span>
          <h1 className="text-5xl font-black uppercase tracking-tighter leading-[0.95] mb-6">
            Privacy, Security &amp; Terms
          </h1>
          <p className="text-gray-600 text-sm max-w-2xl mb-16 leading-relaxed">
            Last updated September 24, 2026. These policies describe how the hosted Sentinel Cloud service
            handles your data, how the platform protects itself, and the conditions under which it is
            provided. They mirror what the product actually does — the retention, redaction, and signing
            behavior below is enforced in code, not on a promise page.
          </p>

          <h2 className="text-2xl font-black uppercase tracking-tighter mb-8">Privacy policy</h2>
          <div className="space-y-4 mb-20">
            {PRIVACY.map(([title, desc]) => (
              <details key={title} className="group border border-gray-300 open:border-black transition-colors rounded-sm">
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

          <h2 className="text-2xl font-black uppercase tracking-tighter mb-8">Security policy</h2>
          <div className="space-y-4">
            {SECURITY.map(([title, desc]) => (
              <div key={title} className="border border-gray-300 rounded-sm p-6 bg-gray-50">
                <div className="text-[11px] font-black uppercase text-red-600 mb-2">{title}</div>
                <div className="text-[12px] text-gray-600 leading-relaxed">{desc}</div>
              </div>
            ))}
          </div>

                    <h2 className="text-2xl font-black uppercase tracking-tighter mb-8">API keys, groups & RBAC access control</h2>
          <div className="grid md:grid-cols-2 gap-4 mb-20">
            {ACCESS_CONTROL_AND_TOKENS.map(([title, desc]) => (
              <div key={title} className="p-6 border border-gray-300 bg-white">
                <div className="text-[11px] font-black uppercase text-black mb-2 flex items-center justify-between">
                  <span>{title}</span>
                  <span className="text-[8px] font-mono text-gray-400 bg-gray-100 px-2 py-0.5">RBAC</span>
                </div>
                <div className="text-[12px] text-gray-600 leading-relaxed">{desc}</div>
              </div>
            ))}
          </div>

                    <h2 className="text-2xl font-black uppercase tracking-tighter mb-8">Sentinel Runtime fleet security &amp; shared responsibility</h2>
          <div className="grid md:grid-cols-2 gap-4 mb-20">
            {RUNTIME_FLEET_SECURITY_AND_RESPONSIBILITY.map(([title, desc]) => (
              <div key={title} className="p-6 border border-gray-300 bg-white">
                <div className="text-[11px] font-black uppercase text-black mb-2 flex items-center justify-between">
                  <span>{title}</span>
                  <span className="text-[8px] font-mono text-gray-400 bg-gray-100 px-2 py-0.5">RUNTIME</span>
                </div>
                <div className="text-[12px] text-gray-600 leading-relaxed">{desc}</div>
              </div>
            ))}
          </div>

          <h2 className="text-2xl font-black uppercase tracking-tighter mb-8">Terms of service</h2>
          <div className="space-y-4 mb-20">
            {TERMS.map(([title, desc]) => (
              <details key={title} className="group border border-gray-300 open:border-black transition-colors rounded-sm">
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

          <div className="mt-20 border-t border-gray-300 pt-8 flex flex-wrap gap-6 justify-between items-center">
            <p className="text-[10px] text-gray-500 uppercase tracking-widest font-bold">
              Questions about data handling: contact the maintainer before signing up.
            </p>
            <Link href="/sentinel-cloud" className="text-[10px] font-black uppercase tracking-widest border-b-2 border-black hover:border-red-600 hover:text-red-600 transition-colors">
              ← Back to Cloud
            </Link>
          </div>
        </div>
      </main>

      <footer className="p-16 text-center border-t border-gray-300">
        <div className="text-[10px] font-bold uppercase tracking-[0.5em] text-gray-500">
          SENTINEL {' // '} POLICIES {' // '} 2026
        </div>
      </footer>
    </div>
  );
}
