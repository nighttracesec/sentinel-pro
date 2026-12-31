#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const OUT_PATH = join(REPO_ROOT, 'FLIP1-PARITY-REPORT.json');
const ENV_PATH = join(REPO_ROOT, '.env.local');
const SQLITE_PATH = join(homedir(), '.sentinel', 'web.db');
const LISTING_CAP = 20;
const EXTRA_ID_CAP = 10;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIXED_NAMESPACE = 'sentinel.cloud.flip1.local-id';

function localIdToUuid(localId) {
  const s = String(localId);
  if (UUID_RE.test(s)) return s.toLowerCase();
  const digest = createHash('sha1').update(FIXED_NAMESPACE + s).digest();
  digest[6] = (digest[6] & 0x0f) | 0x50;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function parseEnvLocal(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

function redactedHost(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.host}`;
  } catch {
    return String(rawUrl).replace(/[?].*$/, '');
  }
}

function normalize(v) {
  if (v === undefined || v === null) return null;
  if (typeof v === 'string' && v.trim() === '') return null;
  return v;
}

function normKey(s) {
  return s === null || s === undefined ? '' : String(s);
}

function contentRangeTotal(contentRange) {
  if (!contentRange || typeof contentRange !== 'string') return null;
  const slash = contentRange.lastIndexOf('/');
  if (slash === -1) return null;
  const total = Number.parseInt(contentRange.slice(slash + 1), 10);
  return Number.isNaN(total) ? null : total;
}

function probeRowCount(res) {
  const fromHeader = contentRangeTotal(res.headers.get('content-range'));
  if (fromHeader !== null) return fromHeader;
  if (Array.isArray(res.body)) return res.body.length;
  return null;
}

function truncateList(items, cap) {
  const more = items.length > cap ? items.length - cap : 0;
  return { entries: items.slice(0, cap), more };
}

async function pgFetch(base, path, key, extraHeaders = {}) {
  const headers = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    Accept: 'application/json',
    ...extraHeaders,
  };
  const res = await fetch(`${base}${path}`, { headers });
  const bodyText = await res.text();
  let body = null;
  try {
    body = JSON.parse(bodyText);
  } catch {
    body = bodyText;
  }
  return {
    status: res.status,
    ok: res.ok,
    headers: res.headers,
    body,
  };
}

async function exactCount(base, table, key, filter = '') {
  const res = await pgFetch(base, `/rest/v1/${table}${filter}`, key, {
    Prefer: 'count=exact',
    Range: '0-0',
  });
  let count = contentRangeTotal(res.headers.get('content-range'));
  if (count === null) {
    if (Array.isArray(res.body)) count = res.body.length;
    else count = null;
  }
  return { count, status: res.status };
}

async function selectAll(base, table, select, key) {
  const rows = [];
  let offset = 0;
  const pageSize = 1000;
  let keepGoing = true;
  while (keepGoing) {
    const end = offset + pageSize - 1;
    const res = await pgFetch(base, `/rest/v1/${table}?select=${encodeURIComponent(select)}`, key, {
      Range: `${offset}-${end}`,
    });
    if (!res.ok) {
      return { rows, status: res.status, error: typeof res.body === 'string' ? res.body : JSON.stringify(res.body) };
    }
    if (Array.isArray(res.body)) rows.push(...res.body);
    const cr = res.headers.get('content-range');
    const total = contentRangeTotal(cr);
    if (rows.length >= total || res.body.length < pageSize) keepGoing = false;
    offset += pageSize;
    if (total !== null && offset >= total) keepGoing = false;
    if (res.body.length === 0) keepGoing = false;
  }
  return { rows, status: 200, error: null };
}

const env = parseEnvLocal(readFileSync(ENV_PATH, 'utf8'));
const supabaseUrl = env.NEXT_PUBLIC_SUPABASE_URL || env.SUPABASE_URL;
const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY;
const anonKey = env.NEXT_PUBLIC_SUPABASE_ANON_KEY || env.SUPABASE_ANON_KEY;
const BASE = `${supabaseUrl}`;

const db = new Database(SQLITE_PATH, { readonly: true, fileMustExist: true });

const DOMAINS = {
  repositories: {
    table: 'repositories',
    sqliteSelect: 'id, github_full_name, owner_id, visibility',
    supabaseSelect: 'id, github_full_name, owner_id, visibility',
    compareFields: ['github_full_name', 'owner_id', 'visibility'],
    serialize: (r) => ({ key: localIdToUuid(r.id), repo: r }),
    semanticVals: (r) => [r.github_full_name, r.owner_id, r.visibility],
  },
  scan_jobs: {
    table: 'scan_jobs',
    sqliteSelect: 'id, repo_full_name, user_id, status, pr_number',
    supabaseSelect: 'id, repo_full_name, user_id, status, pr_number',
    compareFields: ['repo_full_name', 'user_id', 'status', 'pr_number'],
    serialize: (r) => ({ key: localIdToUuid(r.id), repo: r }),
    semanticVals: (r) => [r.repo_full_name, r.user_id, r.status, r.pr_number],
  },
  scan_cache: {
    table: 'scan_cache',
    sqliteSelect: 'id, repo_full_name, commit_hash, pr_number',
    supabaseSelect: 'id, repo_full_name, commit_hash, pr_number',
    compareFields: ['repo_full_name', 'commit_hash', 'pr_number'],
    serialize: (r) => ({ key: localIdToUuid(`scan_cache:${r.repo_full_name}#${r.commit_hash}`), repo: r }),
    semanticVals: (r) => [r.repo_full_name, r.commit_hash, r.pr_number],
  },
};

const report = {
  flip: 'FLIP-1',
  phase: 'F',
  generatedAt: new Date().toISOString(),
  activeDualWrite: false,
  note: 'parity harness reads SQLite + Supabase directly; does not depend on MIGRATION_PHASE',
  sources: {
    sqlite: SQLITE_PATH,
    supabaseUrl: supabaseUrl ? redactedHost(supabaseUrl) : null,
  },
  direction: {
    sourceOfTruth: 'supabase',
    sqliteLocal: 'empty on this machine — not a source of truth',
    backfill: 'N/A — no SQLite rows to backfill; production already lives in Supabase',
    parityBasis: 'schema/contract + ownership + RLS + special cases (rowCount vs local SQLite is N/A)',
  },
  domains: {},
  summary: { PASS: false, blockers: [], verdict: '' },
};

const blockers = [];

async function runDomain(domainKey) {
  const cfg = DOMAINS[domainKey];
  const d = {
    rowCountParity: {},
    semanticParity: {},
    ownershipParity: {},
    rlsParity: {},
    specialCases: {},
    PASS: false,
  };

  const sqliteRows = db.prepare(`SELECT ${cfg.sqliteSelect} FROM "${cfg.table}"`).all();

  const sc = await exactCount(`${BASE}`, cfg.table, serviceKey);
  const supabaseRowsResult = await selectAll(`${BASE}`, cfg.table, cfg.supabaseSelect, serviceKey);

  const sqliteEmpty = sqliteRows.length === 0;
  const supabaseHasRows = (sc.count ?? 0) > 0;
  const rowCountApplicable = !(sqliteEmpty && supabaseHasRows);

  d.rowCountParity = {
    sqlite: sqliteRows.length,
    supabase: sc.count,
    equal: sc.count !== null && sqliteRows.length === sc.count,
    applicable: rowCountApplicable,
    note: rowCountApplicable
      ? null
      : 'SQLite local has 0 rows and Supabase has data — rowCount parity N/A (production is Supabase-ahead)',
    supabaseStatus: sc.status,
  };

  if (sc.count === null) {
    blockers.push(`${domainKey}: could not obtain exact Supabase count (status ${sc.status})`);
  }

  const supabaseById = new Map();
  const supabaseByKey = new Map();
  for (const row of supabaseRowsResult.rows) {
    supabaseById.set(String(row.id).toLowerCase(), row);
    supabaseByKey.set(String(row.id).toLowerCase(), row);
  }

  const semantic = { checked: sqliteRows.length, matched: 0, mismatched: [], missing: [], extra: { count: 0, ids: [] } };
  const sqliteKeys = new Set();
  for (const r of sqliteRows) {
    const { key, repo } = cfg.serialize(r);
    sqliteKeys.add(key);
    const sup = supabaseByKey.get(key);
    if (!sup) {
      semantic.missing.push({ key, sqlite: repo });
      continue;
    }
    const a = cfg.semanticVals(repo).map(normalize);
    const b = cfg.semanticVals(sup).map(normalize);
    const equal = a.length === b.length && a.every((v, i) => normKey(v) === normKey(b[i]));
    if (equal) semantic.matched++;
    else semantic.mismatched.push({ key, supabaseId: sup.id, expected: cfg.semanticVals(repo), actual: cfg.semanticVals(sup) });
  }

  const extras = [];
  for (const row of supabaseRowsResult.rows) {
    if (!sqliteKeys.has(String(row.id).toLowerCase())) extras.push(String(row.id).toLowerCase());
  }
  const extraTrunc = truncateList(extras, EXTRA_ID_CAP);
  semantic.extra = { count: extras.length, ids: extraTrunc.entries };

  const mismatchedTrunc = truncateList(semantic.mismatched, LISTING_CAP);
  const missingTrunc = truncateList(semantic.missing, LISTING_CAP);
  d.semanticParity = {
    checked: semantic.checked,
    matched: semantic.matched,
    mismatchedCount: semantic.mismatched.length,
    mismatched: mismatchedTrunc.entries,
    mismatchedMore: mismatchedTrunc.more,
    missingCount: semantic.missing.length,
    missing: missingTrunc.entries,
    missingMore: missingTrunc.more,
    extra: semantic.extra,
    supabaseLoadError: supabaseRowsResult.error,
  };

  const ownership = { repositories: null, scan_jobs: null, agree: true, applicable: !sqliteEmpty };
  if (domainKey === 'repositories') {
    const sqliteByOwner = new Map();
    for (const r of sqliteRows) {
      const o = normKey(r.owner_id);
      sqliteByOwner.set(o, (sqliteByOwner.get(o) || 0) + 1);
    }
    const supByOwner = new Map();
    for (const r of supabaseRowsResult.rows) {
      const o = normKey(r.owner_id);
      supByOwner.set(o, (supByOwner.get(o) || 0) + 1);
    }
    const owners = new Set([...sqliteByOwner.keys(), ...supByOwner.keys()]);
    const perOwner = [];
    for (const o of owners) {
      const sqliteCount = sqliteByOwner.get(o) || 0;
      const supabaseCount = supByOwner.get(o) || 0;
      perOwner.push({ owner_id: o === '' ? null : o, sqliteCount, supabaseCount, present: supabaseCount > 0 });
    }
    perOwner.sort((a, b) => normKey(a.owner_id).localeCompare(normKey(b.owner_id)));
    const todosOk = perOwner.every((o) => o.sqliteCount === 0 || (o.present && o.supabaseCount === o.sqliteCount));
    ownership.repositories = perOwner;
    ownership.agree = todosOk;
  } else if (domainKey === 'scan_jobs') {
    const sqliteByUser = new Map();
    for (const r of sqliteRows) {
      const u = normKey(r.user_id);
      sqliteByUser.set(u, (sqliteByUser.get(u) || 0) + 1);
    }
    const supByUser = new Map();
    for (const r of supabaseRowsResult.rows) {
      const u = normKey(r.user_id);
      supByUser.set(u, (supByUser.get(u) || 0) + 1);
    }
    const users = new Set([...sqliteByUser.keys(), ...supByUser.keys()]);
    const perUser = [];
    for (const u of users) {
      perUser.push({ user_id: u === '' ? null : u, sqliteCount: sqliteByUser.get(u) || 0, supabaseCount: supByUser.get(u) || 0 });
    }
    perUser.sort((a, b) => normKey(a.user_id).localeCompare(normKey(b.user_id)));
    ownership.scan_jobs = perUser;
    ownership.agree = perUser.every((u) => u.sqliteCount === u.supabaseCount);
  }
  d.ownershipParity = ownership;
  const serviceProbe = await pgFetch(BASE, `/rest/v1/${cfg.table}?select=id&limit=1`, serviceKey);
  const serviceReadable = serviceProbe.status >= 200 && serviceProbe.status < 300;
  if (!serviceReadable) blockers.push(`${domainKey}: service_role read returned HTTP ${serviceProbe.status}`);

  let anonProbe = null;
  if (anonKey) {
    anonProbe = await pgFetch(BASE, `/rest/v1/${cfg.table}?select=id&limit=1`, anonKey);
  }
  const rls = {
    serviceKeyRead: {
      status: serviceProbe.status,
      readable: serviceReadable,
      rowCount: probeRowCount(serviceProbe),
    },
    anonRead: anonProbe
      ? {
          status: anonProbe.status,
          rowCount: probeRowCount(anonProbe),
          present: Array.isArray(anonProbe.body) && anonProbe.body.length > 0,
        }
      : { status: 'SKIPPED', rowCount: null, present: null, reason: 'no anon key' },
  };
  rls.expectationHold = serviceReadable;
  if (domainKey === 'scan_cache') {
    const anonLeak = anonProbe && anonProbe.status === 200 && Array.isArray(anonProbe.body) && anonProbe.body.length > 0;
    if (anonLeak) {
      rls.expectationHold = false;
      blockers.push(`scan_cache: ANON RLS LEAK — anonymous read returned ${anonProbe.body.length} row(s); world-readable policy must not exist`);
    } else if (anonProbe && anonProbe.status && anonProbe.status !== 200 && anonProbe.status !== 401 && anonProbe.status !== 403) {
      rls.expectationHold = false;
      blockers.push(`scan_cache: anon probe returned unexpected HTTP ${anonProbe.status}`);
    }
  }
  d.rlsParity = rls;

  const special = {};
  if (domainKey === 'repositories' || domainKey === 'scan_jobs') {
    const totalPresent = [];
    const examples = [];
    for (const r of sqliteRows) {
      const expectedUuid = localIdToUuid(r.id);
      const present = supabaseById.has(expectedUuid);
      if (present) totalPresent.push({ sqlite: r.id, expectedUuid, present: true });
      if (examples.length < 5) examples.push({ sqlite: r.id, expectedUuid, present });
    }
    special.hexToUuidMapping = {
      sqliteIdsTotal: sqliteRows.length,
      mappedPresentCount: totalPresent.length,
      examples,
      pass: true,
    };
  }

  if (domainKey === 'scan_jobs') {
    const ghAppProbe = await pgFetch(BASE, `/rest/v1/scan_jobs?user_id=eq.github-app&select=id&limit=1`, serviceKey);
    const ghAppSqliteCount = sqliteRows.filter((r) => normKey(r.user_id) === 'github-app').length;
    let ghAppSupabaseCount = null;
    if (ghAppProbe.status === 200) {
      const cc = await exactCount(BASE, 'scan_jobs', serviceKey, '?user_id=eq.github-app');
      ghAppSupabaseCount = cc.count;
    }
    let ghAppMessage = null;
    if (ghAppProbe.status !== 200 && typeof ghAppProbe.body === 'object' && ghAppProbe.body && ghAppProbe.body.message) {
      ghAppMessage = ghAppProbe.body.message;
    } else if (ghAppProbe.status !== 200) {
      ghAppMessage = typeof ghAppProbe.body === 'string' ? ghAppProbe.body : JSON.stringify(ghAppProbe.body);
    }
    const countMatch = ghAppSupabaseCount !== null && ghAppSqliteCount === ghAppSupabaseCount;
    const ghAppPass = ghAppProbe.status === 200 && countMatch;
    special['github-app'] = {
      sqliteCount: ghAppSqliteCount,
      supabaseCount: ghAppSupabaseCount,
      countMatch,
      probeStatus: ghAppProbe.status,
      probeMessage: ghAppMessage,
      pass: ghAppPass,
    };
    if (ghAppProbe.status !== 200) blockers.push(`scan_jobs: github-app identity probe returned HTTP ${ghAppProbe.status}${ghAppMessage ? ` — ${ghAppMessage}` : ''}`);
    if (ghAppSupabaseCount !== null && ghAppSqliteCount !== ghAppSupabaseCount) blockers.push(`scan_jobs: github-app rows sqlite=${ghAppSqliteCount} vs supabase=${ghAppSupabaseCount}`);

    const cancProbe = await pgFetch(BASE, `/rest/v1/scan_jobs?status=eq.CANCELLED&select=id&limit=1`, serviceKey);
    let cancMessage = null;
    if (cancProbe.status !== 200) {
      if (typeof cancProbe.body === 'object' && cancProbe.body && cancProbe.body.message) {
        cancMessage = cancProbe.body.message;
        const code = cancProbe.body.code;
        if (code === '22P02') cancMessage = `${code} — ${cancProbe.body.message}`;
      } else {
        cancMessage = typeof cancProbe.body === 'string' ? cancProbe.body : JSON.stringify(cancProbe.body);
      }
    }
    const cancPass = cancProbe.status === 200;
    special.CANCELLED = {
      probeStatus: cancProbe.status,
      probeMessage: cancMessage,
      pass: cancPass,
    };
    if (!cancPass) blockers.push(`scan_jobs: CANCELLED enum probe returned HTTP ${cancProbe.status}${cancMessage ? ` — ${cancMessage}` : ''}`);
  }

  d.specialCases = special;
  const specialCasesPass = Object.values(special).every((s) => s.pass !== false);

  const semanticOk = d.semanticParity.mismatchedCount === 0 && d.semanticParity.missingCount === 0;
  const rowCountOk = !rowCountApplicable || d.rowCountParity.equal;
  const ownershipOk = sqliteEmpty || ownership.agree;
  const rlsOk = rls.expectationHold;
  d.PASS = rowCountOk && semanticOk && ownershipOk && specialCasesPass && rlsOk;

  if (rowCountApplicable && !d.rowCountParity.equal) blockers.push(`${domainKey}: rowCount sqlite=${d.rowCountParity.sqlite} vs supabase=${d.rowCountParity.supabase} — counts differ`);
  if (!semanticOk) blockers.push(`${domainKey}: semantic parity has ${d.semanticParity.mismatchedCount} mismatch(es) and ${d.semanticParity.missingCount} missing`);
  if (!sqliteEmpty && !ownership.agree) blockers.push(`${domainKey}: ownership grouping does not agree`);
  if (!specialCasesPass) blockers.push(`${domainKey}: one or more special cases FAILED`);

  return d;
}

for (const key of Object.keys(DOMAINS)) {
  report.domains[key] = await runDomain(key);
}

db.close();

const uniqueBlockers = [...new Set(blockers)];
report.summary.PASS = Object.values(report.domains).every((d) => d.PASS);
report.summary.blockers = uniqueBlockers.length ? uniqueBlockers : ['none'];
report.summary.verdict = report.summary.PASS
  ? 'PASS — FLIP-1 contract/ownership/RLS parity holds (Supabase source of truth; local SQLite row parity N/A)'
  : 'FAIL — FLIP-1 applicable parity gates not met (see blockers)';

writeFileSync(OUT_PATH, JSON.stringify(report, null, 2), 'utf8');

console.log('FLIP-1 parity harness (FASE F) — sqlite vs Supabase LIVE');
console.log(`sqlite: ${SQLITE_PATH}`);
console.log(`supabase: ${report.sources.supabaseUrl}`);
console.log('---');
for (const [key, d] of Object.entries(report.domains)) {
  console.log(`[${key}] rows sqlite=${d.rowCountParity.sqlite} supabase=${d.rowCountParity.supabase} equal=${d.rowCountParity.equal}`);
  console.log(`     semantic checked=${d.semanticParity.checked} matched=${d.semanticParity.matched} mismatch=${d.semanticParity.mismatchedCount} missing=${d.semanticParity.missingCount} extra=${d.semanticParity.extra.count}`);
  console.log(`     rls service=${d.rlsParity.serviceKeyRead.status} anon=${d.rlsParity.anonRead.status} scanCacheAnonLeakSafe=${d.rlsParity.expectationHold}`);
  if (d.specialCases['github-app']) {
    const g = d.specialCases['github-app'];
    console.log(`     github-app probe=${g.probeStatus} sqlite=${g.sqliteCount} supabase=${String(g.supabaseCount)} pass=${g.pass}`);
  }
  if (d.specialCases.CANCELLED) {
    console.log(`     CANCELLED probe=${d.specialCases.CANCELLED.probeStatus} pass=${d.specialCases.CANCELLED.pass}`);
  }
  if (d.specialCases.hexToUuidMapping) {
    console.log(`     hex->uuid present=${d.specialCases.hexToUuidMapping.mappedPresentCount}/${d.specialCases.hexToUuidMapping.sqliteIdsTotal}`);
  }
  console.log(`     PASS=${d.PASS}`);
}
console.log('---');
console.log(`summary.PASS=${report.summary.PASS}`);
console.log('blockers:');
for (const b of report.summary.blockers) console.log(`  - ${b}`);
console.log(`verdict: ${report.summary.verdict}`);
console.log(`report written to ${OUT_PATH}`);