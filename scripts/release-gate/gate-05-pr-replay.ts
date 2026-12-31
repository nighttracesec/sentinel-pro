import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');
const BENCHMARK_DIR = path.resolve(CLOUD_DIR, '..', 'sentinel-benchmark');
const CLOUD_SCANNER_DIR = path.join(CLOUD_DIR, 'src', 'lib', 'scanner');
const INDEX_PATH = path.join(BENCHMARK_DIR, 'tests', 'index.json');
const EXTRA_PATH = path.join(BENCHMARK_DIR, 'tests', 'fixtures-extra.json');
const PR_GOLDEN_DIR = path.join(BENCHMARK_DIR, '.golden-pr');

interface DeepFindingDiff {
  fixtureId: string;
  module: string;
  field: string;
  before: unknown;
  after: unknown;
}

interface PRResult {
  fixtureId: string;
  fixtureFile: string;
  modules: Record<string, {
    status: 'ok' | 'error' | 'skipped';
    findings: unknown[];
    sha256: string;
    raw: unknown;
  }>;
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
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

function stripTimeVarying(data: unknown): unknown {
  if (Array.isArray(data)) return data.map(stripTimeVarying);
  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (k === 'timestamp' || k === 'captured_at') continue;
      result[k] = stripTimeVarying(v);
    }
    return result;
  }
  return data;
}

function normalizeFindings(findings: unknown[]): string {
  const arr = Array.isArray(findings) ? findings : [findings];
  return JSON.stringify(arr.map(f => {
    if (f && typeof f === 'object' && 'content' in (f as Record<string, unknown>) && 'format' in (f as Record<string, unknown>)) {
      const sbom = f as Record<string, unknown>;
      const content = sbom.content as string;
      try {
        const parsed = JSON.parse(content);
        const stripped = stripTimeVarying(parsed);
        return { ...sbom, content: JSON.stringify(stripped) };
      } catch {
        const lines = content.split('\n').filter((l: string) => !l.startsWith('Created: '));
        return { ...sbom, content: lines.join('\n') };
      }
    }
    return f;
  }));
}

function deepCompare(obj1: unknown, obj2: unknown, path_: string, diffs: DeepFindingDiff[]): void {
  if (obj1 === obj2) return;
  if (typeof obj1 !== typeof obj2) {
    diffs.push({ fixtureId: '', module: '', field: path_, before: typeof obj1, after: typeof obj2 });
    return;
  }
  if (obj1 === null || obj2 === null || obj1 === undefined || obj2 === undefined) {
    if (obj1 !== obj2) diffs.push({ fixtureId: '', module: '', field: path_, before: obj1, after: obj2 });
    return;
  }
  if (Array.isArray(obj1) && Array.isArray(obj2)) {
    if (obj1.length !== obj2.length) {
      diffs.push({ fixtureId: '', module: '', field: `${path_}.length`, before: obj1.length, after: obj2.length });
      return;
    }
    for (let i = 0; i < obj1.length; i++) {
      deepCompare(obj1[i], obj2[i], `${path_}[${i}]`, diffs);
    }
    return;
  }
  if (typeof obj1 === 'object' && typeof obj2 === 'object') {
    const keys1 = Object.keys(obj1 as Record<string, unknown>).sort();
    const keys2 = Object.keys(obj2 as Record<string, unknown>).sort();
    if (JSON.stringify(keys1) !== JSON.stringify(keys2)) {
      const onlyIn1 = keys1.filter(k => !keys2.includes(k));
      const onlyIn2 = keys2.filter(k => !keys1.includes(k));
      if (onlyIn1.length) diffs.push({ fixtureId: '', module: '', field: `${path_} keys only in before`, before: onlyIn1, after: undefined });
      if (onlyIn2.length) diffs.push({ fixtureId: '', module: '', field: `${path_} keys only in after`, before: undefined, after: onlyIn2 });
    }
    for (const key of keys1) {
      if (keys2.includes(key)) {
        deepCompare((obj1 as Record<string, unknown>)[key], (obj2 as Record<string, unknown>)[key], `${path_}.${key}`, diffs);
      }
    }
    return;
  }
  if (obj1 !== obj2) {
    diffs.push({ fixtureId: '', module: '', field: path_, before: obj1, after: obj2 });
  }
}

export async function gatePrReplay(): Promise<{ status: 'pass' | 'fail' | 'skip'; detail?: string }> {
  const isCapture = process.argv.includes('--capture');
  const index = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf-8')) as Array<{ id: string; file: string }>;
  const extra = JSON.parse(fs.readFileSync(EXTRA_PATH, 'utf-8')) as Array<{ id: string; file: string }>;
  const allFixtures = [...index, ...extra];

  fs.mkdirSync(PR_GOLDEN_DIR, { recursive: true });

  async function loadModule(name: string) {
    return import(pathToFileURL(path.join(CLOUD_SCANNER_DIR, `${name}.ts`)).href);
  }

  const loaded: Record<string, any> = {};
  for (const name of ['secret_scanner', 'threat_intel', 'sbom', 'ast_inspector', 'go_inspector', 'python_inspector', 'rust_inspector', 'sca_engine', 'typo_squatting', 'vulnerability_db']) {
    try { loaded[name] = await loadModule(name); } catch {}
  }

  const allDiffs: DeepFindingDiff[] = [];

  for (const fix of allFixtures) {
    const fixPath = path.join(BENCHMARK_DIR, fix.file);
    if (!fs.existsSync(fixPath)) continue;
    const code = fs.readFileSync(fixPath, 'utf-8');
    const cat = getFileCategory(fix.file);
    const basename = path.basename(fix.file);

    const result: PRResult = {
      fixtureId: fix.id,
      fixtureFile: fix.file,
      modules: {},
    };

    const runners: Array<{ name: string; condition: boolean; fn: () => unknown }> = [
      { name: 'secret_scanner', condition: !!(loaded.secret_scanner && cat !== 'manifest' && cat !== 'other'), fn: () => loaded.secret_scanner.scanSecrets(code, fix.file) },
      { name: 'threat_intel', condition: !!loaded.threat_intel, fn: () => loaded.threat_intel.scanText(code) },
      { name: 'sbom', condition: !!(loaded.sbom && cat === 'manifest'), fn: () => [loaded.sbom.generateSBOM({ [basename]: code }, 'benchmark')] },
      { name: 'ast_inspector', condition: !!(loaded.ast_inspector && cat === 'js'), fn: () => loaded.ast_inspector.analyze(code, fix.file) },
      { name: 'go_inspector', condition: !!(loaded.go_inspector && cat === 'go'), fn: () => loaded.go_inspector.analyze(code, fix.file) },
      { name: 'sca_engine', condition: !!(loaded.sca_engine && cat === 'manifest'), fn: () => loaded.sca_engine.scanManifest(code, fix.file) },
      { name: 'typo_squatting', condition: !!(loaded.typo_squatting && cat === 'manifest'), fn: () => loaded.typo_squatting.scan({ code, filePath: fix.file }) },
    ];

    for (const r of runners) {
      if (!r.condition) {
        result.modules[r.name] = { status: 'skipped', findings: [], sha256: '', raw: null };
        continue;
      }
      try {
        const findings = r.fn() as unknown[];
        const findingsJson = JSON.stringify(findings);
        result.modules[r.name] = {
          status: 'ok',
          findings,
          sha256: sha256(findingsJson),
          raw: findings,
        };
      } catch (e: any) {
        result.modules[r.name] = { status: 'error', findings: [], sha256: '', raw: null };
      }
    }

    const snapPath = path.join(PR_GOLDEN_DIR, `${fix.id}.json`);

    if (isCapture) {
      fs.writeFileSync(snapPath, JSON.stringify(result, null, 2), 'utf-8');
      continue;
    }

    if (!fs.existsSync(snapPath)) {
      allDiffs.push({ fixtureId: fix.id, module: 'all', field: 'missing baseline', before: '(run --capture first)', after: undefined });
      continue;
    }

    const baseline = JSON.parse(fs.readFileSync(snapPath, 'utf-8')) as PRResult;

    for (const modName of Object.keys(result.modules)) {
      const cur = result.modules[modName];
      const prev = baseline.modules[modName];
      if (!prev) {
        allDiffs.push({ fixtureId: fix.id, module: modName, field: 'new module', before: undefined, after: cur.status });
        continue;
      }

      if (cur.status !== prev.status) {
        allDiffs.push({ fixtureId: fix.id, module: modName, field: 'status', before: prev.status, after: cur.status });
      }

      const normalizedCur = normalizeFindings(cur.findings);
      const normalizedPrev = normalizeFindings(prev.findings);
      const curHash = sha256(normalizedCur);
      const prevHash = sha256(normalizedPrev);

      if (curHash !== prevHash) {
        allDiffs.push({ fixtureId: fix.id, module: modName, field: 'findings (normalized)', before: prevHash, after: curHash });

        const rawCur = JSON.parse(normalizedCur);
        const rawPrev = JSON.parse(normalizedPrev);
        deepCompare(rawPrev, rawCur, 'findings', allDiffs);
        for (const d of allDiffs) {
          if (!d.fixtureId) d.fixtureId = fix.id;
          if (!d.module) d.module = modName;
        }
      }
    }
  }

  if (allDiffs.length > 0) {
    const unique = new Map<string, string>();
    for (const d of allDiffs) {
      const key = `${d.fixtureId}:${d.module}:${d.field}`;
      unique.set(key, `  ${d.fixtureId} / ${d.module}: ${d.field} — ${JSON.stringify(d.before)} → ${JSON.stringify(d.after)}`);
    }
    return { status: 'fail', detail: `${allDiffs.length} diffs found:\n${Array.from(unique.values()).slice(0, 30).join('\n')}` };
  }

  return { status: 'pass', detail: isCapture ? `Baseline captured (${allFixtures.length} PRs)` : `${allFixtures.length} PR replays match baseline` };
}
