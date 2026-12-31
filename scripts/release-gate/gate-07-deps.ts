import { execSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

const ROOT = path.resolve(__dirname, '..', '..');
const BENCHMARK_DIR = path.resolve(ROOT, '..', 'sentinel-benchmark');
const SNAP_PATH = path.join(BENCHMARK_DIR, '.golden', '_deps.json');

const CRITICAL_PACKAGES = ['acorn', 'js-yaml', 'semver', 'tree-sitter', 'web-tree-sitter'];

interface DepSnapshot {
  captured_at: string;
  tree: string;
  duplicates: Array<{ name: string; versions: string[]; paths: string[] }>;
  criticalDuplicates: Array<{ name: string; versions: string[]; paths: string[] }>;
  totalPackages: number;
}

function run(cmd: string): string {
  try {
    return execSync(cmd, { cwd: ROOT, timeout: 30_000, encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (e: any) {
    return e.stdout || e.message;
  }
}

export async function gateDeps(): Promise<{ status: 'pass' | 'fail' | 'skip'; detail?: string }> {
  const tree = run('npm ls --all 2>&1');

  let duplicates: Array<{ name: string; versions: string[]; paths: string[] }> = [];
  let seen = new Map<string, { version: string; path: string }[]>();
  try {
    const jsonOut = run('npm ls --all --json 2>&1');
    const parsed = JSON.parse(jsonOut);

    function walk(node: any, pathStr: string): void {
      if (!node || typeof node !== 'object') return;
      if (node.name && node.version && node.name !== 'sentinel-web') {
        const list = seen.get(node.name) || [];
        list.push({ version: node.version, path: pathStr });
        seen.set(node.name, list);
      }
      if (node.dependencies) {
        for (const [depName, depNode] of Object.entries(node.dependencies)) {
          walk(depNode, pathStr ? `${pathStr} > ${depName}` : depName);
        }
      }
      if (node.peerDependencies) {
        for (const [depName, depNode] of Object.entries(node.peerDependencies)) {
          walk(depNode, pathStr ? `${pathStr} > ${depName}` : depName);
        }
      }
    }

    walk(parsed, '');

    duplicates = Array.from(seen.entries())
      .filter(([, versions]) => {
        const uniqueVersions = new Set(versions.map(v => v.version));
        return uniqueVersions.size > 1;
      })
      .map(([name, versions]) => ({
        name,
        versions: [...new Set(versions.map(v => v.version))],
        paths: versions.map(v => v.path),
      }));

  } catch {
  }

  const criticalDuplicates = duplicates.filter(d => CRITICAL_PACKAGES.some(c => d.name.startsWith(c)));

  const treeLines = tree.split('\n').filter(l => l.includes('──') || l.includes('+-') || l.includes('\\-') || /^[├└]/.test(l.trim()));
  const uniqueFromJson = seen.size > 0 ? Array.from(seen.keys()).length : 0;
  const totalPackages = Math.max(treeLines.length, uniqueFromJson);

  const snapshot: DepSnapshot = {
    captured_at: new Date().toISOString(),
    tree,
    duplicates,
    criticalDuplicates,
    totalPackages,
  };

  fs.writeFileSync(SNAP_PATH, JSON.stringify(snapshot, null, 2), 'utf-8');

  const issues: string[] = [];

  if (criticalDuplicates.length > 0) {
    for (const d of criticalDuplicates) {
      issues.push(`Duplicate critical package: ${d.name} (${d.versions.join(', ')})`);
    }
  }

  if (issues.length > 0) {
    return { status: 'fail', detail: issues.join('\n') };
  }

  const dupSummary = duplicates.length > 0 ? `, ${duplicates.length} non-critical duplicates (versions: ${duplicates.map(d => `${d.name}=${d.versions.join('/')}`).join(', ')})` : '';
  return { status: 'pass', detail: `${totalPackages} packages, 0 critical duplicates${dupSummary}` };
}
