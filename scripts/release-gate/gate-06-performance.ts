import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');
const BENCHMARK_DIR = path.resolve(CLOUD_DIR, '..', 'sentinel-benchmark');
const CLOUD_SCANNER_DIR = path.join(CLOUD_DIR, 'src', 'lib', 'scanner');
const INDEX_PATH = path.join(BENCHMARK_DIR, 'tests', 'index.json');
const BENCH_PATH = path.join(BENCHMARK_DIR, '.golden', '_benchmark.json');

interface FixtureTiming {
  fixture: string;
  module: string;
  durationMs: number;
  findingCount: number;
}

interface BenchmarkSnapshot {
  captured_at: string;
  fixtures: FixtureTiming[];
  summary: {
    [module: string]: {
      count: number;
      medianMs: number;
      p95Ms: number;
      meanMs: number;
      minMs: number;
      maxMs: number;
    };
  };
}

function getFileCategory(fileName: string): 'js' | 'python' | 'go' | 'rust' | 'manifest' | 'other' {
  const base = path.basename(fileName).toLowerCase();
  if (base.endsWith('.js') || base.endsWith('.ts') || base.endsWith('.mjs') || base.endsWith('.cjs')) return 'js';
  if (base.endsWith('.py')) return 'python';
  if (base.endsWith('.go')) return 'go';
  if (base.endsWith('.rs')) return 'rust';
  if (['package.json', 'requirements.txt', 'go.mod', 'cargo.toml'].includes(base)) return 'manifest';
  return 'other';
}

function percentile(sorted: number[], p: number): number {
  const idx = Math.ceil(p / 100 * sorted.length) - 1;
  return sorted[Math.max(0, idx)];
}

async function measureScanner(moduleName: string, filePath: string): Promise<FixtureTiming> {
  const code = fs.readFileSync(filePath, 'utf-8');
  const mod = await import(pathToFileURL(path.join(CLOUD_SCANNER_DIR, `${moduleName}.ts`)).href);
  const cat = getFileCategory(filePath);
  const basename = path.basename(filePath);

  const start = performance.now();
  let findings: unknown[] = [];

  switch (moduleName) {
    case 'secret_scanner':
      if (cat !== 'manifest' && cat !== 'other') findings = mod.scanSecrets(code, filePath);
      break;
    case 'threat_intel':
      findings = mod.scanText(code);
      break;
    case 'sbom':
      if (cat === 'manifest') {
        const res = mod.generateSBOM({ [basename]: code }, 'benchmark');
        findings = [res];
      }
      break;
    default:
      break;
  }

  const duration = performance.now() - start;
  return { fixture: path.basename(filePath), module: moduleName, durationMs: Math.round(duration * 100) / 100, findingCount: findings.length };
}

export async function gatePerformance(): Promise<{ status: 'pass' | 'fail' | 'skip'; detail?: string; snapshot?: BenchmarkSnapshot }> {
  const isBaseline = process.argv.includes('--baseline');
  const index = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf-8')) as Array<{ id: string; file: string }>;
  const extraPath = path.join(BENCHMARK_DIR, 'tests', 'fixtures-extra.json');
  const extra = JSON.parse(fs.readFileSync(extraPath, 'utf-8')) as Array<{ id: string; file: string }>;
  const allFixtures = [...index, ...extra];

  const modules = ['secret_scanner', 'threat_intel', 'sbom'];
  const timings: FixtureTiming[] = [];

  for (const fix of allFixtures) {
    const fixPath = path.join(BENCHMARK_DIR, fix.file);
    if (!fs.existsSync(fixPath)) continue;
    for (const mod of modules) {
      try {
        const t = await measureScanner(mod, fixPath);
        timings.push(t);
      } catch {
      }
    }
  }

  const byModule: Record<string, number[]> = {};
  for (const t of timings) {
    if (!byModule[t.module]) byModule[t.module] = [];
    byModule[t.module].push(t.durationMs);
  }

  const summary: BenchmarkSnapshot['summary'] = {};
  for (const [mod, vals] of Object.entries(byModule)) {
    const sorted = [...vals].sort((a, b) => a - b);
    const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
    summary[mod] = {
      count: vals.length,
      medianMs: percentile(sorted, 50),
      p95Ms: percentile(sorted, 95),
      meanMs: Math.round(mean * 100) / 100,
      minMs: sorted[0],
      maxMs: sorted[sorted.length - 1],
    };
  }

  const snapshot: BenchmarkSnapshot = {
    captured_at: new Date().toISOString(),
    fixtures: timings,
    summary,
  };

  if (fs.existsSync(BENCH_PATH) && !isBaseline) {
    const baseline = JSON.parse(fs.readFileSync(BENCH_PATH, 'utf-8')) as BenchmarkSnapshot;
    const violations: string[] = [];

    for (const [mod, current] of Object.entries(summary)) {
      const prev = baseline.summary[mod];
      if (!prev) continue;
      const medianRatio = current.medianMs / prev.medianMs;
      const p95Ratio = current.p95Ms / prev.p95Ms;

      if (medianRatio > 1.2) violations.push(`${mod}: median ${prev.medianMs}ms → ${current.medianMs}ms (${Math.round((medianRatio - 1) * 100)}% increase, limit 20%)`);
      if (p95Ratio > 1.3) violations.push(`${mod}: P95 ${prev.p95Ms}ms → ${current.p95Ms}ms (${Math.round((p95Ratio - 1) * 100)}% increase, limit 30%)`);
    }

    if (violations.length > 0) {
      return { status: 'fail', detail: violations.join('\n'), snapshot };
    }
  }

  if (isBaseline) {
    fs.writeFileSync(BENCH_PATH, JSON.stringify(snapshot, null, 2), 'utf-8');
    return { status: 'pass', detail: 'Baseline captured', snapshot };
  }

  return { status: 'pass', snapshot };
}
