import { spawn, execSync } from 'node:child_process';
import * as path from 'node:path';
import * as fs from 'node:fs';
import * as os from 'node:os';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');
const DEFAULT_PORT = 3999;

interface EndpointCheck {
  method: 'GET' | 'POST';
  path: string;
  body?: string;
}

const ENDPOINTS: EndpointCheck[] = [
  { method: 'GET', path: '/api/health' },
  { method: 'GET', path: '/' },
  { method: 'GET', path: '/auth/login' },
  { method: 'POST', path: '/api/scan', body: JSON.stringify({ code: 'const x = 1;', filename: 'test.js' }) },
];

/** Force-kill a process tree. On Windows, server.kill() sends only SIGTERM
 *  which often doesn't propagate to children (npx → next dev). */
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

async function fetchWithTimeout(url: string, opts: RequestInit, timeoutMs = 10_000): Promise<Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchStatus(url: string, ep: EndpointCheck, retries = 1): Promise<number> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const opts: RequestInit = {};
      if (ep.method === 'POST') {
        opts.method = 'POST';
        opts.headers = { 'Content-Type': 'application/json' };
        opts.body = ep.body;
      }
      const res = await fetchWithTimeout(url, opts);
      return res.status;
    } catch {
      if (attempt < retries) await new Promise(r => setTimeout(r, 2000));
    }
  }
  return 0;
}

export async function gateDevServer(): Promise<{ status: 'pass' | 'fail' | 'skip'; detail?: string }> {
  const envPath = path.join(CLOUD_DIR, '.env.local');
  if (!fs.existsSync(envPath)) {
    return { status: 'skip', detail: 'No .env.local — cannot start server' };
  }

  const PORT = parseInt(process.env.TEST_PORT || String(DEFAULT_PORT), 10);
  const baseUrl = process.env.API_URL || `http://localhost:${PORT}`;
  let server: import('child_process').ChildProcess | null = null;
  let weStartedServer = false;

  // If orchestrator already started the server, skip launch
  if (!process.env.RELEASE_SERVER_UP) {
    console.log(`\n     Starting dev server on port ${PORT}...`);
    server = spawn('cmd.exe', ['/c', 'npx', 'next', 'dev', '-p', String(PORT)], {
      cwd: CLOUD_DIR,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PORT: String(PORT) },
      shell: true,
    });
    weStartedServer = true;

    const serverLog: string[] = [];
    server.stdout?.on('data', (d: Buffer) => { serverLog.push(d.toString()); });
    server.stderr?.on('data', (d: Buffer) => { serverLog.push(d.toString()); });

    let ready = false;
    const waitStart = Date.now();
    while (Date.now() - waitStart < 30_000) {
      const status = await fetchStatus(`${baseUrl}/api/health`, { method: 'GET', path: '/api/health' });
      if (status >= 200 && status < 500) {
        ready = true;
        break;
      }
      await new Promise(r => setTimeout(r, 1000));
    }

    if (!ready) {
      forceKill(server);
      const log = serverLog.join('').slice(-800);
      return { status: 'fail', detail: `Server not ready in 30s. Log:\n${log}` };
    }

    console.log(`     Server ready at ${baseUrl}`);
  } else {
    console.log(`\n     Using already-running server at ${baseUrl}`);
  }

  const failures: string[] = [];
  for (const ep of ENDPOINTS) {
    const url = `${baseUrl}${ep.path}`;
    const status = await fetchStatus(url, ep);
    if (status > 0 && status < 500) {
      console.log(`       ${ep.method} ${ep.path} → ${status} ✅`);
    } else {
      failures.push(`${ep.method} ${ep.path}: got ${status}`);
      console.log(`       ${ep.method} ${ep.path} → ${status} ❌`);
    }
  }

  if (weStartedServer && server) {
    forceKill(server);
  }

  if (failures.length > 0) {
    return { status: 'fail', detail: `${failures.length} endpoint(s) failed:\n       ${failures.join('\n       ')}` };
  }

  return { status: 'pass', detail: `${ENDPOINTS.length} endpoints OK` };
}
