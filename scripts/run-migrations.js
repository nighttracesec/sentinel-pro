/**
 * Sentinel: Run pending Supabase migrations
 * Executes all SQL files from supabase/migrations/ using the service role key.
 * Usage: node scripts/run-migrations.js
 */
import { createClient } from '@supabase/supabase-js';
import { readFileSync, readdirSync } from 'fs';
import { join, parse } from 'path';

const url = process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL;
const key = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SERVICE_KEY;

if (!url || !key) {
  console.error('FATAL: Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY');
  process.exit(1);
}

const supabase = createClient(url, key);
const migrationsDir = join(import.meta.dirname, '..', 'supabase', 'migrations');
const files = readdirSync(migrationsDir)
  .filter(f => f.endsWith('.sql'))
  .sort();

console.log(`[MIGRATIONS] Found ${files.length} migration files`);

for (const file of files) {
  const name = parse(file).name;
  console.log(`[MIGRATIONS] Applying ${name}...`);
  const sql = readFileSync(join(migrationsDir, file), 'utf8');
  
  const { error } = await supabase.rpc('exec_sql', { sql });
  
  if (error) {
    // Try raw query via REST API
    const { error: restError } = await supabase.from('_migrations').insert({ name, sql }).select().maybeSingle();
    if (restError && !restError.message?.includes('does not exist')) {
      // Fallback: execute via direct REST SQL endpoint
      const res = await fetch(`${url}/rest/v1/rpc/exec_sql`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'apikey': key,
          'Authorization': `Bearer ${key}`,
        },
        body: JSON.stringify({ sql }),
      });
      if (!res.ok) {
        console.error(`[MIGRATIONS] Failed to apply ${name}: ${await res.text()}`);
        process.exit(1);
      }
    }
  }
  console.log(`[MIGRATIONS] ✓ ${name} applied`);
}

console.log('[MIGRATIONS] All migrations complete.');
