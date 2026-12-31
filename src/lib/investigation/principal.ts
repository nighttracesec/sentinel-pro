/**
 * Sentinel: Investigation gateway — principal resolution (INV-18)
 *
 * A caller is a typed LOCAL_INVESTIGATOR resolved through the SAME api_tokens
 * authority the CLI/Oracle use. Resolution is READ-ONLY: it validates a token
 * digest against the local `api_tokens` store and NEVER fabricates or updates a
 * profile. An unresolvable token fails closed to `null`.
 *
 * This is intentionally thin: the single token authority lives in
 * `@/lib/auth/api-tokens`; the gateway does not re-implement it.
 */
import { validateApiToken } from '@/lib/auth/api-tokens';

export interface LocalInvestigatorPrincipal {
  type: 'LOCAL_INVESTIGATOR';
  owner: {
    subjectId: string;
    email?: string;
    /** Persistent api_tokens row id — the session-budget key (INV-19). */
    tokenId?: string;
  };
}

export type InvestigationPrincipal = LocalInvestigatorPrincipal;

export async function resolveInvestigationPrincipal(token: string): Promise<InvestigationPrincipal | null> {
  if (!token || typeof token !== 'string' || token.length === 0) return null;
  const validated = await validateApiToken(token);
  if (!validated) return null;
  return {
    type: 'LOCAL_INVESTIGATOR',
    owner: { subjectId: validated.subjectId, tokenId: validated.id },
  };
}
