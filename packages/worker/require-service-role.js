/**
 * Boot guard: the worker's Supabase key must be a key that bypasses RLS.
 *
 * Every queue this worker owns depends on it. `repository_scans` has no
 * anon/authenticated policy, and the claim/heartbeat/complete/cancel/recover
 * RPCs are revoked from PUBLIC, so a worker holding anything other than the
 * service role cannot see queued rows and cannot execute those functions.
 *
 * That failure mode is silent. The process boots, Realtime connects, the boot
 * drain reports "no pending jobs found", and every scan handed to the worker is
 * then dropped — leaving rows in PENDING with no worker-side error, because an
 * RLS-filtered count and an empty queue are the same observation.
 *
 * A missing key fails loudly; a wrong one does not. So check it locally, before
 * any client exists, and refuse to start.
 */

/**
 * Decode a JWT payload without verifying it.
 *
 * Signature verification is not the point and is not possible here: the worker
 * is not the verifier, PostgREST is. This only reads the `role` claim to
 * distinguish a service-role key from a key that cannot see the queues.
 */
function decodeJwtRole(key) {
  const segments = key.split('.');
  if (segments.length !== 3) return null;
  try {
    const payload = segments[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(payload, 'base64').toString('utf8');
    const parsed = JSON.parse(json);
    return parsed && typeof parsed.role === 'string' ? parsed.role : null;
  } catch {
    return null;
  }
}

/**
 * Throw unless `key` can plausibly act as the service role.
 *
 * Accepted:
 *   - a JWT whose `role` claim is `service_role`;
 *   - a new-style Supabase secret key (`sb_secret_...`), which is not a JWT and
 *     so cannot be inspected locally — its role is implied by the prefix, and an
 *     invalid one is rejected loudly by PostgREST on first use;
 *   - anything unrecognisable, which likewise fails loudly at the API.
 *
 * Rejected: a JWT whose `role` claim is anything else, and any `sb_publishable_`
 * key. That is the exact misconfiguration that made this worker a silent no-op,
 * and it is detectable offline, so there is no reason to accept it and find out
 * later: a publishable key is an anonymous client, it cannot see RLS-protected
 * queue rows, and every claim/heartbeat/complete/recover call is revoked for it.
 */
export function assertServiceRoleKey(key) {
  if (typeof key !== 'string' || key.length === 0) {
    throw new Error('Supabase key is empty.');
  }

  if (key.startsWith('sb_secret_')) {
    return { kind: 'supabase-secret-key', role: 'service_role' };
  }

  if (key.startsWith('sb_publishable_')) {
    throw new Error(
      'SUPABASE_SERVICE_ROLE_KEY is a publishable (anon) key, not a secret key. ' +
        'A publishable key cannot bypass RLS and cannot execute the ' +
        'repository-scan RPCs, so every scan would be silently dropped and left ' +
        'in PENDING. Set this variable to the service_role / sb_secret_ key for ' +
        'this project.',
    );
  }

  const role = decodeJwtRole(key);
  if (role === null) {
    return { kind: 'unrecognised', role: null };
  }
  if (role !== 'service_role') {
    throw new Error(
      `SUPABASE_SERVICE_ROLE_KEY has role "${role}", not "service_role". ` +
        'This worker cannot see RLS-protected queue rows and cannot execute the ' +
        'repository-scan RPCs, so every scan would be silently dropped and left ' +
        'in PENDING. Set this variable to the service_role key for this project.',
    );
  }
  return { kind: 'jwt', role };
}

export default assertServiceRoleKey;