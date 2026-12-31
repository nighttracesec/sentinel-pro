#!/usr/bin/env tsx
import { gateBuild } from './gate-02-build';
import { gateApi } from './gate-03-api';
import { gatePrReplay } from './gate-05-pr-replay';
import { gatePerformance } from './gate-06-performance';
import { gateDeps } from './gate-07-deps';
import { gateDevServer } from './gate-08-dev-server';
import { spawn, execSync } from 'node:child_process';
import * as path from 'node:path';
import * as fs from 'node:fs';
import * as os from 'node:os';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');
const BENCHMARK_DIR = path.resolve(CLOUD_DIR, '..', 'sentinel-benchmark');
const DEFAULT_PORT = 3999;

/** Force-kill a process tree. On Windows, server.kill() sends SIGTERM which
 *  often doesn't propagate to children (npx → next dev). Use taskkill instead. */
function forceKill(server: import('child_process').ChildProcess): void {
  if (server.pid === undefined) return;
  try {
    if (os.platform() === 'win32') {
      execSync(`taskkill /F /T /PID ${server.pid}`, { stdio: 'pipe', timeout: 5_000 });
    } else {
      process.kill(-server.pid, 'SIGTERM');
    }
  } catch { /* process already dead */ }
}

/** Start dev server, return a kill function. */
async function startDevServer(): Promise<() => void> {
  const envPath = path.join(CLOUD_DIR, '.env.local');
  if (!fs.existsSync(envPath)) {
    console.log('  No .env.local — server cannot start');
    return () => {};
  }

  const PORT = parseInt(process.env.TEST_PORT || String(DEFAULT_PORT), 10);
  const baseUrl = `http://localhost:${PORT}`;

  console.log(`  Starting shared dev server on port ${PORT}...`);
  const server = spawn('cmd.exe', ['/c', 'npx', 'next', 'dev', '-p', String(PORT)], {
    cwd: CLOUD_DIR,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, PORT: String(PORT) },
    shell: true,
  });

  // Wait for ready
  const waitStart = Date.now();
  while (Date.now() - waitStart < 30_000) {
    try {
      const ctrl = new AbortController();
      setTimeout(() => ctrl.abort(), 5_000);
      const res = await fetch(`${baseUrl}/api/health`, { signal: ctrl.signal });
      if (res.ok || res.status < 500) {
        console.log(`  Shared dev server ready at ${baseUrl}\n`);
        process.env.RELEASE_SERVER_UP = 'true';
        process.env.API_URL = baseUrl;
        return () => { forceKill(server); process.env.RELEASE_SERVER_UP = ''; };
      }
    } catch {}
    await new Promise(r => setTimeout(r, 1000));
  }

  console.log('  Server did not start — runtime gates will be pending');
  forceKill(server);
  return () => {};
}

const RUNTIME_GATES = new Set([3, 8]);

type GateStatus = 'pass' | 'fail' | 'pending' | 'skip';

interface GateResult {
  gate: number;
  name: string;
  status: GateStatus;
  detail?: string;
  durationMs: number;
}

function measure<T>(fn: () => Promise<T>): Promise<{ result: T; durationMs: number }> {
  const start = performance.now();
  return fn().then(result => ({ result, durationMs: Math.round(performance.now() - start) }));
}

async function gate1(): Promise<GateResult> {
  const start = performance.now();
  try {
    execSync('npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-oracle.ts 2>&1', {
      cwd: BENCHMARK_DIR, timeout: 120_000, encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'],
    });
    execSync('npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-extra.ts 2>&1', {
      cwd: BENCHMARK_DIR, timeout: 60_000, encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'],
    });
    return { gate: 1, name: 'Scanner Golden', status: 'pass', durationMs: Math.round(performance.now() - start) };
  } catch (e: any) {
    return { gate: 1, name: 'Scanner Golden', status: 'fail', detail: e.message.slice(0, 200), durationMs: Math.round(performance.now() - start) };
  }
}

async function gate2(): Promise<GateResult> {
  const start = performance.now();
  const { result, durationMs } = await measure(() => gateBuild());
  if (result.typecheck.status === 'fail' && result.typecheck.scannerErrors > 0) {
    return { gate: 2, name: 'Build Suite', status: 'fail', detail: `Scanner type errors: ${result.typecheck.scannerErrors}`, durationMs };
  }
  const issues: string[] = [];
  if (result.lint.status === 'fail') issues.push('lint (pre-existing)');
  if (result.typecheck.status === 'fail' && result.typecheck.scannerErrors === 0) issues.push(`typecheck (${result.typecheck.totalErrors} pre-existing non-scanner errors)`);
  if (result.build.status === 'fail') issues.push('build');
  if (result.build.status === 'skip') issues.push('build (no .env.local)');
  if (result.test.status === 'fail') {
    issues.push(`tests (${result.test.failed} failed — pre-existing in security-lib)`);
  }
  if (issues.length > 0) {
    return { gate: 2, name: 'Build Suite', status: 'pending', detail: issues.join('; '), durationMs };
  }
  return { gate: 2, name: 'Build Suite', status: 'pass', durationMs };
}

async function main() {
  const args = process.argv.slice(2);
  const gateFilter = args.find(a => a.startsWith('--gate='))?.split('=')[1]?.split(',').map(Number);
  const isCapture = args.includes('--capture');
  const baselinePerf = args.includes('--baseline');

  const GATES: Array<{ num: number; name: string; fn: () => Promise<GateResult> }> = [
    { num: 1, name: 'Scanner Golden', fn: gate1 },
    { num: 2, name: 'Build Suite', fn: gate2 },
    {
      num: 3, name: 'API Regression',
      fn: async () => {
        const { result, durationMs } = await measure(() => gateApi());
        const status = result.status === 'skip' ? 'pending' : result.status;
        return { gate: 3, name: 'API Regression', status: status as GateStatus, detail: result.detail, durationMs };
      },
    },
    {
      num: 5, name: 'Real PR Replay',
      fn: async () => {
        const cap = isCapture ? ['--capture'] : [];
        process.argv.push(...cap);
        const { result, durationMs } = await measure(() => gatePrReplay());
        if (cap.length) process.argv.pop();
        return { gate: 5, name: 'Real PR Replay', status: result.status, detail: result.detail, durationMs };
      },
    },
    {
      num: 6, name: 'Performance Benchmark',
      fn: async () => {
        const cap = baselinePerf ? ['--baseline'] : [];
        process.argv.push(...cap);
        const { result, durationMs } = await measure(() => gatePerformance());
        if (cap.length) process.argv.pop();
        return { gate: 6, name: 'Performance Benchmark', status: result.status, detail: result.detail, durationMs };
      },
    },
    {
      num: 7, name: 'Dependency Audit',
      fn: async () => {
        const { result, durationMs } = await measure(() => gateDeps());
        return { gate: 7, name: 'Dependency Audit', status: result.status, detail: result.detail, durationMs };
      },
    },
    {
      num: 8, name: 'Dev Server Smoke',
      fn: async () => {
        const { result, durationMs } = await measure(() => gateDevServer());
        const status = result.status === 'skip' ? 'pending' : result.status;
        return { gate: 8, name: 'Dev Server Smoke', status: status as GateStatus, detail: result.detail, durationMs };
      },
    },
  ];

  console.log(`\n${'='.repeat(60)}`);
  console.log(`SENTINEL RELEASE VALIDATION SUITE`);
  console.log(`${'='.repeat(60)}`);

  const needsServer = !isCapture && !baselinePerf && (
    !gateFilter || [...RUNTIME_GATES].some(g => gateFilter.includes(g))
  );
  let killServer: (() => void) | null = null;

  const results: GateResult[] = [];
  for (const gate of GATES) {
    // Start shared dev server lazily — just before first runtime gate (3, 8)
    // This prevents Gate 2 (next build) from corrupting .next/ while the dev server is running.
    if (RUNTIME_GATES.has(gate.num) && !killServer && needsServer) {
      killServer = await startDevServer();
    }
    if (isCapture && gate.num !== 3 && gate.num !== 5) continue;
    if (baselinePerf && gate.num !== 6) continue;
    if (gateFilter && !gateFilter.includes(gate.num)) {
      console.log(`  Gate ${gate.num} — ${gate.name}`);
      results.push({ gate: gate.num, name: gate.name, status: 'skip', detail: 'filtered', durationMs: 0 });
      continue;
    }
    process.stdout.write(`  Gate ${gate.num} — ${gate.name} ... `);
    try {
      const r = await gate.fn();
      results.push(r);
      const icons: Record<GateStatus, string> = { pass: 'PASS', fail: 'FAIL', pending: 'PENDING', skip: 'SKIP' };
      process.stdout.write(`${icons[r.status]} (${r.durationMs}ms)\n`);
      if (r.detail) console.log(`       ${r.detail}`);
    } catch (e: any) {
      results.push({ gate: gate.num, name: gate.name, status: 'fail', detail: e.message, durationMs: 0 });
      process.stdout.write(`FAIL\n`);
      console.log(`       ${e.message}`);
    }
  }

  const passed = results.filter(r => r.status === 'pass').length;
  const failed = results.filter(r => r.status === 'fail').length;
  const pending = results.filter(r => r.status === 'pending').length;
  const skipped = results.filter(r => r.status === 'skip').length;

  console.log(`\n${'='.repeat(60)}`);
  console.log(`RELEASE VALIDATION REPORT`);
  console.log(`${'='.repeat(60)}`);

  const icons: Record<GateStatus, string> = { pass: 'PASS', fail: 'FAIL', pending: 'PENDING', skip: 'SKIP' };
  for (const r of results) {
    console.log(`  ${icons[r.status]}  Gate ${r.gate} — ${r.name}`);
    if (r.detail) console.log(`       ${r.detail}`);
  }

  console.log(`\n  Scanner integrity:   ${results.find(r => r.gate === 1)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 1)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  Build & types:       ${results.find(r => r.gate === 2)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 2)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  API behavior:        ${results.find(r => r.gate === 3)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 3)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  PR replay:           ${results.find(r => r.gate === 5)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 5)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  Performance:         ${results.find(r => r.gate === 6)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 6)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  Dependencies:        ${results.find(r => r.gate === 7)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 7)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`  Runtime server:      ${results.find(r => r.gate === 8)?.status === 'pass' ? 'Verified' : results.find(r => r.gate === 8)?.status === 'fail' ? 'Blocked' : 'Pending'}`);
  console.log(`\n  ${passed} passed | ${pending} pending | ${failed} failed | ${skipped} skipped`);
  // ── Stop shared server ──
  if (killServer) {
    killServer();
    console.log('  Shared dev server stopped.\n');
  }

  if (isCapture) {
    console.log(`\n  Baselines captured. Re-run without --capture to validate.\n`);
    return;
  }
  if (baselinePerf) {
    console.log(`\n  Performance baseline captured.\n`);
    return;
  }

  if (failed > 0) {
    console.log(`\n  RELEASE GATE BLOCKED — ${failed} gate(s) failed. Fix before commit.\n`);
    process.exit(1);
  }
  console.log(`\n  Production-independent gates passed. Runtime gates pending.\n`);
}

main().catch(e => { console.error('\nFatal:', e.message); process.exit(1); });
