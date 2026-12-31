import { execSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

const CLOUD_DIR = path.resolve(__dirname, '..', '..');

export interface Gate2Result {
  lint: { status: 'pass' | 'fail' | 'skip'; detail?: string };
  typecheck: { status: 'pass' | 'fail' | 'skip'; scannerErrors: number; totalErrors: number; detail?: string };
  build: { status: 'pass' | 'fail' | 'skip'; detail?: string };
  test: { status: 'pass' | 'fail' | 'skip'; passed: number; failed: number; total: number; detail?: string };
}

function run(cmd: string, opts: { cwd?: string; timeout?: number; env?: Record<string, string> } = {}): string {
  try {
    return execSync(cmd, {
      cwd: opts.cwd || CLOUD_DIR,
      timeout: opts.timeout || 120_000,
      encoding: 'utf-8',
      env: { ...process.env, ...opts.env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (e: any) {
    throw new Error(e.stderr || e.stdout || e.message);
  }
}

export async function gateBuild(): Promise<Gate2Result> {
  const result: Gate2Result = {
    lint: { status: 'skip' },
    typecheck: { status: 'skip', scannerErrors: 0, totalErrors: 0 },
    build: { status: 'skip' },
    test: { status: 'skip', passed: 0, failed: 0, total: 0 },
  };

  try {
    run('npx eslint --max-warnings 0 2>&1', { timeout: 60_000 });
    result.lint = { status: 'pass' };
  } catch (e: any) {
    result.lint = { status: 'fail', detail: e.message.slice(0, 200) };
  }

  try {
    const out = run('npx tsc --noEmit 2>&1', { timeout: 60_000 });
    result.typecheck = { status: 'pass', scannerErrors: 0, totalErrors: 0 };
  } catch (e: any) {
    const out = e.message;
    const errors = out.split('\n').filter((l: string) => l.includes('error TS'));
    const scannerErrors = errors.filter((l: string) =>
      l.includes('src/lib/scanner/') || l.includes('packages/core-scanner/')
    );
    result.typecheck = {
      status: 'fail',
      scannerErrors: scannerErrors.length,
      totalErrors: errors.length,
      detail: scannerErrors.length > 0
        ? `Scanner type errors:\n${scannerErrors.join('\n')}`
        : `${errors.length} pre-existing errors (non-scanner)`,
    };
  }

  const envPath = path.join(CLOUD_DIR, '.env.local');
  if (fs.existsSync(envPath)) {
    try {
      run('npm run build 2>&1', { timeout: 180_000 });
      result.build = { status: 'pass' };
    } catch (e: any) {
      result.build = { status: 'fail', detail: e.message.slice(0, 300) };
    }
  } else {
    result.build = { status: 'skip', detail: 'no .env.local' };
  }

  try {
    const out = run('npx vitest run 2>&1', { timeout: 120_000 });
    const match = out.match(/(\d+) failed/);
    const passMatch = out.match(/(\d+) passed/);
    const totalMatch = out.match(/Tests\s+\d+.*\((\d+)\)/);
    const failed = match ? parseInt(match[1], 10) : 0;
    const passed = passMatch ? parseInt(passMatch[1], 10) : 0;
    const total = totalMatch ? parseInt(totalMatch[1], 10) : 0;
    result.test = {
      status: failed === 0 ? 'pass' : 'fail',
      passed,
      failed,
      total,
    };
    if (failed > 0) {
      const failures = out.split('\n').filter(l => l.includes('FAIL ') || l.includes('AssertionError'));
      result.test.detail = failures.slice(0, 10).join('\n');
    }
  } catch (e: any) {
    result.test = { status: 'fail', passed: 0, failed: -1, total: 0, detail: e.message.slice(0, 300) };
  }

  return result;
}
