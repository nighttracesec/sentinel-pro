/**
 * Worker-local capability resolver.
 *
 * ⚠️  NOT CANONICAL — this is an adapter, not the source of truth.
 *
 * Canonical business capabilities live in:
 *   src/utils/planFeatures.ts  (Cloud app)
 *
 * This file exists only because the worker is a standalone service
 * (packages/worker/) deployed independently via Docker/Railway.
 * It cannot import TypeScript modules or resolve @/ path aliases.
 *
 * This adapter intentionally exposes only the capabilities
 * required by the worker (scan gating). Do not add business
 * logic here — keep it minimal.
 *
 * The regression test in src/__tests__/billing/capability-literals.test.ts
 * and the alignment test in the same file enforce that this stays
 * synchronized with the canonical capabilities. If you add a new
 * plan or capability, update BOTH files.
 */

const REPO_FULL_NAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const PR_NUMBER_RE = /^\d+$/;

// Recognized paid plan names, including legacy compatibility aliases
// (PRO/PRO_QUANTUM/QUANTUM normalize to ENTERPRISE capabilities in the
// canonical source of truth: src/utils/planFeatures.ts getCapabilities()).
const PAID_PLAN_NAMES = new Set(['ENTERPRISE', 'PRO', 'PRO_QUANTUM', 'QUANTUM']);

export function normalizeTier(tier) {
  return String(tier || 'FREE').trim().toUpperCase().replace(/\s+/g, '_');
}

export function resolveWorkerCapabilities(tier) {
  const normalized = normalizeTier(tier);
  if (!normalized || normalized === 'FREE' || !PAID_PLAN_NAMES.has(normalized)) {
    return { prScanning: false, baselineScanning: true };
  }
  // Any recognized paid plan enables PR scanning.
  // Canonical source of truth: src/utils/planFeatures.ts
  return { prScanning: true, baselineScanning: true };
}

export function isScanEnabled(tier, scanType) {
  const caps = resolveWorkerCapabilities(tier);
  return scanType === 'BASELINE' ? caps.baselineScanning : caps.prScanning;
}

export function isSafeRepoName(repoFullName) {
  return typeof repoFullName === 'string' && REPO_FULL_NAME_RE.test(repoFullName);
}

export function isSafePrNumber(prNumber) {
  if (prNumber == null) return true;
  if (typeof prNumber === 'number') return Number.isInteger(prNumber) && prNumber > 0;
  return typeof prNumber === 'string' && PR_NUMBER_RE.test(prNumber) && Number(prNumber) > 0;
}
