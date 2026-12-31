#!/usr/bin/env node
// adm_sentinel.mjs — Métricas de administración (solo LECTURA).
// Uso: node scripts/admin/adm_sentinel.mjs [all|users|repos|scans|findings|tokens|billing]
//
// Seguridad:
//  - Usa ÚNICAMENTE SUPABASE_READONLY_KEY (rol sentinel_readonly, SELECT-only).
//    Si no está disponible ABORTA. Nunca degrada a service_role.
//  - Sólo emite consultas SELECT vía PostgREST. No muta nada.
//  - No imprime credenciales.
import fs from 'fs';
import path from 'path';
import os from 'os';

const MODE = process.argv[2] || 'all';

function loadEnv() {
  const vars = { ...process.env };
  try {
    const p = path.resolve('.env.local');
    if (fs.existsSync(p)) {
      for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
        if (m && !(m[1] in vars)) vars[m[1]] = m[2].replace(/^["']|["']$/g, '');
      }
    }
  } catch { /* no .env.local */ }
  return vars;
}

const env = loadEnv();
const URL = env.SUPABASE_URL;
const KEY = env.SUPABASE_READONLY_KEY;

if (!URL || !KEY) {
  console.error('[ADM] ABORT: falta SUPABASE_URL o SUPABASE_READONLY_KEY.');
  console.error('[ADM] Si el token expiró (24h), acúñalo:');
  console.error('  $env:SUPABASE_URL=...; $env:SUPABASE_JWT_SECRET=...; npx tsx scripts/admin/mint_readonly_token.ts');
  console.error('  y publica la salida como SUPABASE_READONLY_KEY en .env.local');
  process.exit(2);
}
if (KEY.startsWith('eyJ') === false && !/^sb_secret_/.test(KEY)) {
  console.error('[ADM] ABORT: SUPABASE_READONLY_KEY no parece un JWT/PostgREST key valido.');
  process.exit(2);
}

const h = { apikey: KEY, Authorization: `Bearer ${KEY}` };

async function count(urlPath) {
  const r = await fetch(`${URL}/rest/v1/${urlPath}`, {
    headers: { ...h, Prefer: 'count=exact', Range: '0-0' },
  });
  if (!r.ok) throw new Error(`${r.status} ${await r.text().catch(() => '')}`);
  const cr = r.headers.get('content-range') || '';
  const n = Number((cr.match(/0-0\/(\d+)/) || [])[1]);
  return Number.isFinite(n) ? n : 0;
}

async function rows(urlPath, max = 2000) {
  const r = await fetch(`${URL}/rest/v1/${urlPath}`, {
    headers: { ...h, Range: `0-${max - 1}` },
  });
  if (!r.ok) throw new Error(`${r.status} ${await r.text().catch(() => '')}`);
  return r.json();
}

function bucket(list, keyFn) {
  const out = {};
  for (const r of list) {
    const k = keyFn(r) ?? '(null)';
    out[k] = (out[k] || 0) + 1;
  }
  return Object.entries(out).sort((a, b) => b[1] - a[1]);
}

const run = {};

async function users() {
  run.users = await count('profiles?select=id');
  const tiers = await rows('profiles?select=tier');
  run.users_by_tier = bucket(tiers, r => r.tier ?? 'FREE');
}

async function repos() {
  run.repos = await count('repositories?select=id');
  run.repos_scanned = await count("scan_jobs?select=id&status=in.(COMPLETED,FAILED)");
}

async function scans() {
  run.scan_jobs = await count('scan_jobs?select=id');
  const jobs = await rows('scan_jobs?select=status,scan_type');
  run.jobs_by_status = bucket(jobs, r => r.status);
  run.jobs_by_type = bucket(jobs, r => r.scan_type);
  const prs = await rows('scan_jobs?select=repo_full_name,pr_number');
  run.prs_distinct = new Set(prs.map(r => `${r.repo_full_name}#${r.pr_number}`)).size;
}

async function findings() {
  const dbPath = path.join(os.homedir(), '.sentinel', 'web.db');
  run.findings_source = dbPath;
  if (!fs.existsSync(dbPath)) { run.findings = 'n/a (no hay ~/.sentinel/web.db local)'; return; }
  // better-sqlite3 viene del repo (workspace root).
  const { createRequire } = await import('module');
  const require = createRequire(import.meta.url);
  const Database = require('better-sqlite3');
  const db = new Database(dbPath, { readonly: true });
  try {
    const g = (sql, ...a) => db.prepare(sql).all(...a);
    run.findings_by_severity = g('select severity,count(*) c from scan_findings group by severity order by c desc');
    run.recurring = g(`select detector_id, count(distinct scan_run_id) runs, count(*) total
       from scan_findings group by detector_id having count(distinct scan_run_id) > 1
       order by runs desc limit 10`);
    const rowsR = g('select count(*) c from scan_runs');
    run.scan_runs_local = rowsR[0]?.c ?? 0;
  } finally { db.close(); }
}

async function tokens() {
  run.api_tokens = await count('api_tokens?select=id');
  run.shared_access = await count("shared_access_tokens?select=id&status=eq.active");
}

async function billing() {
  run.billing_events = await count('billing_events?select=id');
  const evs = await rows('billing_events?select=event_type');
  run.events_by_type = bucket(evs, r => r.event_type);
}

const steps = { users, repos, scans, findings, tokens, billing };

async function main() {
  const names = MODE === 'all' ? Object.keys(steps) : [MODE];
  for (const n of names) {
    if (!steps[n]) { console.error(`[ADM] modo desconocido: ${n}`); process.exit(1); }
    try { await steps[n](); } catch (e) { run[n] = `ERR: ${e.message}`; }
  }
  console.log('\n=== SENTINEL ADMIN (read-only) ===');
  console.log(JSON.stringify(run, null, 2));
}

main();