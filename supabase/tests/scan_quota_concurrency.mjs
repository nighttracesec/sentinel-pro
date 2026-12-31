// Integration test for a disposable LOCAL Supabase database only.
// Set LOCAL_SUPABASE_DB_URL to its loopback postgres URL, then run with Node.
import pg from 'pg';
import { randomUUID } from 'node:crypto';

const connectionString = process.env.LOCAL_SUPABASE_DB_URL;
if (!connectionString) throw new Error('Set LOCAL_SUPABASE_DB_URL to a disposable local Supabase database.');
const dbUrl = new URL(connectionString);
if (!['localhost', '127.0.0.1', '::1'].includes(dbUrl.hostname)) {
  throw new Error('Refusing to run: database host must be loopback.');
}

const pool = new pg.Pool({ connectionString, max: 20, connectionTimeoutMillis: 5000 });
const ownerId = randomUUID();
const actors = Array.from({ length: 20 }, () => randomUUID());
const month = `2098-${String((Date.now() % 12) + 1).padStart(2, '0')}`;

async function reserve(actor, key, limit) {
  const client = await pool.connect();
  try {
    await client.query('SET ROLE service_role');
    const { rows } = await client.query(
      'SELECT public.reserve_scan_run($1,$2,$3,$4,$5,$6) AS result',
      [ownerId, actor, 'PRO', month, limit, key],
    );
    return rows[0].result;
  } finally {
    await client.query('RESET ROLE').catch(() => {});
    client.release();
  }
}

try {
  await pool.query(
    `INSERT INTO auth.users (id,email) VALUES ($1,$2), ($3,$4)`,
    [ownerId, `quota-owner-${ownerId}@example.invalid`, actors[0], `quota-actor-${actors[0]}@example.invalid`],
  );
  for (const actorId of actors.slice(1)) {
    await pool.query('INSERT INTO auth.users (id,email) VALUES ($1,$2)', [actorId, `quota-actor-${actorId}@example.invalid`]);
  }
  await pool.query(
    `INSERT INTO public.profiles (id,email,tier,subscription_end)
     VALUES ($1,$2,'PRO',now() + interval '30 days')
     ON CONFLICT (id) DO UPDATE SET tier = EXCLUDED.tier, subscription_end = EXCLUDED.subscription_end`,
    [ownerId, `quota-owner-${ownerId}@example.invalid`],
  );

  const sameKey = `same-key-${randomUUID()}`;
  const idemResults = await Promise.all(Array.from({ length: 10 }, () => reserve(actors[0], sameKey, 10)));
  const reservationIds = new Set(idemResults.map((row) => row.reservation_id));
  if (idemResults.some((row) => row.allowed !== true) || idemResults.filter((row) => row.reused !== true).length !== 1 || reservationIds.size !== 1) {
    throw new Error('Concurrent retry of one idempotency key did not return the same reservation.');
  }

  const admissionResults = await Promise.all(
    actors.map((actor, index) => reserve(actor, `parallel-${index}-${randomUUID()}`, 10)),
  );
  const admitted = admissionResults.filter((row) => row.allowed === true);
  if (admitted.length !== 9 || admissionResults.filter((row) => row.reason === 'SCAN_QUOTA_EXHAUSTED').length !== 11) {
    throw new Error(`Expected 9 remaining admissions and 11 denials; got ${admitted.length} admits.`);
  }
  process.stdout.write('PASS: 20 concurrent actors share one 10-run owner allowance; retries reserve once.\n');
} finally {
  await pool.query('DELETE FROM public.scan_quota_reservations WHERE billing_owner_id = $1', [ownerId]).catch(() => {});
  await pool.query('DELETE FROM public.usage_logs WHERE user_id = $1 AND month = $2', [ownerId, month]).catch(() => {});
  await pool.query('DELETE FROM auth.users WHERE id = ANY($1::uuid[])', [[ownerId, ...actors]]).catch(() => {});
  await pool.end();
}
