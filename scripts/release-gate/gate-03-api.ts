import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');
const BENCHMARK_DIR = path.resolve(CLOUD_DIR, '..', 'sentinel-benchmark');
const API_GOLDEN_DIR = path.join(BENCHMARK_DIR, '.golden-api');
const DEFAULT_URL = 'http://localhost:3999';

interface ApiEndpoint {
  method: string;
  path: string;
  body?: string;
}

interface ApiSnapshot {
  endpoint: string;
  method: string;
  status: number;
  normalizedSha256: string;
  captured_at: string;
}

const ENDPOINTS: ApiEndpoint[] = [
  { method: 'GET', path: '/api/health' },
];

const DYNAMIC_KEYS = new Set([
  'timestamp', 'nonce', 'csrfToken', 'csrf', '_csrf', '__NEXT_DP__',
  'buildId', 'runtimeConfig', 'session', 'iat', 'exp',
]);

function stripDynamicFields(obj: unknown): unknown {
  if (Array.isArray(obj)) return obj.map(stripDynamicFields);
  if (obj !== null && typeof obj === 'object') {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (DYNAMIC_KEYS.has(k)) {
        cleaned[k] = '<dynamic>';
      } else {
        cleaned[k] = stripDynamicFields(v);
      }
    }
    return cleaned;
  }
  return obj;
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function normalizeResponse(text: string, contentType: string): string {
  if (contentType.includes('application/json')) {
    try {
      const parsed = JSON.parse(text);
      const cleaned = stripDynamicFields(parsed) as Record<string, unknown>;
      return JSON.stringify(cleaned, Object.keys(cleaned).sort());
    } catch {
      return text;
    }
  }
  return text;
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

async function fetchSnapshot(baseUrl: string, ep: ApiEndpoint): Promise<ApiSnapshot | null> {
  const url = `${baseUrl}${ep.path}`;
  try {
    const opts: RequestInit = {};
    if (ep.method === 'POST') {
      opts.method = 'POST';
      opts.headers = { 'Content-Type': 'application/json' };
      opts.body = ep.body;
    }
    const res = await fetchWithTimeout(url, opts);
    const text = await res.text();
    const ct = res.headers.get('content-type') || '';
    const normalized = normalizeResponse(text, ct);
    return {
      endpoint: ep.path,
      method: ep.method,
      status: res.status,
      normalizedSha256: sha256(normalized),
      captured_at: new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

async function serverReachable(baseUrl: string): Promise<boolean> {
  try {
    const res = await fetchWithTimeout(`${baseUrl}/api/health`, {}, 5_000);
    return true;
  } catch {
    return false;
  }
}

export async function gateApi(): Promise<{ status: 'pass' | 'fail' | 'skip'; detail?: string }> {
  const isCapture = process.argv.includes('--capture');
  const baseUrl = process.env.API_URL || DEFAULT_URL;

  if (!(await serverReachable(baseUrl))) {
    return { status: 'skip', detail: `Server not reachable at ${baseUrl}` };
  }

  fs.mkdirSync(API_GOLDEN_DIR, { recursive: true });
  const violations: string[] = [];

  for (const ep of ENDPOINTS) {
    const snap = await fetchSnapshot(baseUrl, ep);
    if (!snap) {
      violations.push(`${ep.method} ${ep.path}: failed to call`);
      continue;
    }

    const safePath = ep.path.replace(/[\/:?&=#]/g, '_');
    const snapPath = path.join(API_GOLDEN_DIR, `api_${ep.method}_${safePath}.json`);

    if (isCapture) {
      fs.writeFileSync(snapPath, JSON.stringify(snap, null, 2), 'utf-8');
      continue;
    }

    if (!fs.existsSync(snapPath)) {
      violations.push(`${ep.method} ${ep.path}: no baseline (run --capture first)`);
      continue;
    }

    const baseline = JSON.parse(fs.readFileSync(snapPath, 'utf-8')) as ApiSnapshot;

    if (snap.status !== baseline.status) {
      violations.push(`${ep.method} ${ep.path}: status ${baseline.status} → ${snap.status}`);
    }

    if (snap.normalizedSha256 !== baseline.normalizedSha256) {
      violations.push(`${ep.method} ${ep.path}: normalized body changed (SHA256 mismatch)`);
    }
  }

  if (violations.length > 0) {
    return { status: 'fail', detail: violations.join('\n') };
  }

  return {
    status: 'pass',
    detail: isCapture ? `Baseline captured (${ENDPOINTS.length} endpoints)` : `${ENDPOINTS.length} endpoints match baseline`,
  };
}
