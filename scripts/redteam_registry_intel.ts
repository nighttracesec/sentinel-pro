/**
 * Red team: Registry Manifest Intelligence against the LIVE npm registry.
 *
 * Validates:
 *  1. ChainDrop-affected packages (keyv / file-entry-cache / cacheable / flat-cache)
 *     produce no false positives now that the malicious releases are despublished.
 *  2. Benign mainstream packages (express, lodash) produce no findings.
 *  3. A despublished malicious version (keyv@^6.0.0) degrades gracefully.
 *
 * Run: npx tsx scripts/redteam_registry_intel.ts
 */

import { inspectRegistryDependency } from '../src/lib/scanner/registry_manifest';

const probes: Array<{ name: string; spec: string; note: string }> = [
  { name: 'keyv', spec: '^6.0.0', note: 'ChainDrop target — malicious 6.0.0 despublished' },
  { name: 'keyv', spec: '^5.2.3', note: 'ChainDrop target — last clean stable line' },
  { name: 'file-entry-cache', spec: '^8.0.0', note: 'ChainDrop target' },
  { name: 'cacheable', spec: '^1.8.0', note: 'ChainDrop target' },
  { name: 'flat-cache', spec: '^4.0.0', note: 'ChainDrop target' },
  { name: 'express', spec: '^4.21.2', note: 'benign control' },
  { name: 'lodash', spec: '^4.17.21', note: 'benign control' },
];

async function main(): Promise<void> {
  let totalFindings = 0;
  for (const probe of probes) {
    const res = await inspectRegistryDependency(probe.name, probe.spec);
    const findings = [...res.alerts, ...res.deltas];
    totalFindings += findings.length;
    console.log(
      `[${findings.length ? 'HIT' : 'ok '}] ${probe.name}@${res.version ?? 'UNRESOLVED'}` +
      ` (spec ${probe.spec}, prev ${res.previousVersion ?? '-'}) — ${probe.note}`,
    );
    for (const f of findings) {
      console.log(`       ${f.severity.padEnd(8)} ${f.type} (risk ${f.riskLevel}): ${f.message.slice(0, 120)}`);
    }
  }
  console.log(`\nTotal findings across ${probes.length} probes: ${totalFindings}`);
  if (totalFindings === 0) console.log('Zero false positives on live registry — additive behavior confirmed.');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
