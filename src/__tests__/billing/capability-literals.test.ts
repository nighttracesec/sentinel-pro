import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { getCapabilities } from '@/utils/planFeatures';

const require = createRequire(import.meta.url);
const worker = require(path.join(process.cwd(), 'packages', 'worker', 'plan-gate.js'));

const ROOT = process.cwd();
const norm = (p: string): string => p.replace(/\\/g, '/');

const GATE_CALL_RE = /checkPlanGate\(/;

const PLAN_COMPARISON_RE =
  /\b(tier|plan|userPlan|supabasePlan|requiredMinPlan|currentTierRaw)\b\s*(?:===|!==|==|!=)\s*['"](?:FREE|ENTERPRISE|PRO|PRO_QUANTUM|QUANTUM)['"]/;

const SCAN_DIRS = [
  path.join(ROOT, 'src', 'app'),
  path.join(ROOT, 'src', 'lib'),
  path.join(ROOT, 'src', 'components'),
  path.join(ROOT, 'src', 'core'),
  path.join(ROOT, 'packages', 'worker'),
];

// Known, documented exceptions. Authorization must be capability-based;
// these speak plan names for non-authorization reasons. Shrink this list
// over time (Hito 4 retires the plan aliases entirely).
const WHITELIST = [
  'src/utils/planFeatures.ts', // canonical source of truth
  'packages/worker/plan-gate.js', // worker-local capability adapter (NOT CANONICAL)
  'packages/worker/core/scanner/telemetry.js', // encodes legacy policy, left untouched
  'src/components/Dashboard.tsx', // UI still thinks in plans (TODO: currentCapabilities)
  'src/app/api/billing/webhook/route.ts', // billing domain: plan transition guard
  'src/app/api/billing/change-plan/route.ts', // billing domain: plan transition validation
  'src/app/api/admin/stats/route.ts', // billing/reporting aggregation query
];

function listSourceFiles(dir: string): string[] {
  const out: string[] = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listSourceFiles(full));
    else if (/\.(ts|tsx|js)$/.test(entry.name)) out.push(full);
  }
  return out;
}

describe('Capabilities as the only authorization language', () => {
  it('checkPlanGate is never called outside its definition and tests', () => {
    const offenders = listSourceFiles(path.join(ROOT, 'src'))
      .filter(f => !f.includes('__tests__'))
      .filter(f => !norm(f).endsWith('src/lib/plan-gate.ts'))
      .filter(f => GATE_CALL_RE.test(fs.readFileSync(f, 'utf8')));
    expect(offenders).toEqual([]);
  });

  it('no new plan-name authorization branches outside the whitelist', () => {
    const offenders: string[] = [];
    for (const dir of SCAN_DIRS) {
      for (const file of listSourceFiles(dir)) {
        const rel = norm(file).replace(norm(ROOT) + '/', '');
        if (WHITELIST.includes(rel)) continue;
        if (PLAN_COMPARISON_RE.test(fs.readFileSync(file, 'utf8'))) offenders.push(rel);
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe('Cloud↔Worker capability alignment', () => {
  const planInputs = ['FREE', 'ENTERPRISE', 'PRO', 'PRO_QUANTUM', 'QUANTUM', 'TRIAL', 'nonsense-tier', undefined, null];
  const caps = ['prScanning', 'baselineScanning'] as const;

  for (const input of planInputs) {
    for (const cap of caps) {
      it(`${cap} for tier '${String(input)}' matches canonical getCapabilities`, () => {
        expect(worker.resolveWorkerCapabilities(input)[cap]).toBe(getCapabilities(input)[cap]);
      });
    }
  }
});
