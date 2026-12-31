/**
 * Sentinel: Investigation gateway — ownership/authority parity (INV-03, INV-06,
 * INV-12).
 *
 * INV-03  capability ≠ repo ownership: scope resolution ONLY checks ownership
 *         and never re-evaluates plan capabilities.
 * INV-06  ownership cannot cross tenants: resolution delegates to
 *         `resolveOwnedRepo`, which never attributes a repo the caller's
 *         credential cannot read.
 * INV-12  single authority: this gateway delegates to `resolveOwnedRepo` (the
 *         same authority the scan/API routes use) so the two cannot drift.
 *
 * V0 is NOT scan-scoped: none of the 5 operations resolve a repo, so
 * `isScanScopedOperation` returns false for all of them. Scan scoping is
 * deferred; when a scan-scoped op is added it MUST be added here so the
 * gateway resolves ownership exactly like the scan routes do.
 */
import { resolveOwnedRepo } from '@/lib/repo-ownership';

const SCAN_SCOPED_OPS: ReadonlySet<string> = new Set();

export function isScanScopedOperation(operation: string): boolean {
  return SCAN_SCOPED_OPS.has(operation);
}

export async function resolveInvestigationOwnership(
  subjectId: string,
  repoFullName: string,
): Promise<{ id: string | number } | null> {
  return resolveOwnedRepo(repoFullName, subjectId);
}
