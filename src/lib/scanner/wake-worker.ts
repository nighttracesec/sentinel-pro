// Deliberately no @/lib/logger import here. That module pulls pino in at
// module scope, and this helper is loaded by the scan route; a module-level
// failure there takes down every method on the route with a bodiless 500 before
// the handler runs. Every other API route logs with console, so this matches.

/**
 * Wake the hosted worker after enqueuing work.
 *
 * The worker runs on Render's free tier, which suspends the service after a
 * period of inactivity. A suspended instance has no Realtime subscription
 * alive, so a row enqueued during sleep is never delivered, and the boot-time
 * drain can run before the row is committed. The result is a scan that sits in
 * PENDING indefinitely, with no way for the caller to tell that apart from a
 * queue that is merely slow.
 *
 * A cheap request to the worker's health endpoint is enough to make Render
 * resume the service. It does not wait for the process to finish booting; the
 * request only has to reach Render. That is why the budget is a short timeout
 * rather than a readiness wait.
 *
 * Strictly fail-open. A wake failure must never turn an accepted upload into an
 * error response: the worker's periodic sweep is the real correctness mechanism
 * and this is only a latency optimisation.
 */
const WAKE_TIMEOUT_MS = Number(process.env.WORKER_WAKE_TIMEOUT_MS || 3000);

export async function wakeRepositoryScanWorker(): Promise<boolean> {
  const base = process.env.SENTINEL_WORKER_URL?.trim();
  if (!base) {
    // Not configured: the worker's periodic sweep still drains the queue, so
    // this is a degraded-latency case, not a lost scan.
    return false;
  }

  const url = `${base.replace(/\/+$/, '')}/health`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), WAKE_TIMEOUT_MS);

  try {
    const res = await fetch(url, {
      method: 'GET',
      signal: controller.signal,
      cache: 'no-store',
      headers: { 'x-sentinel-wake': 'repository-scan' },
    });
    if (!res.ok) {
      console.warn('[wake-worker] ping returned a non-OK status', { status: res.status });
      return false;
    }
    return true;
  } catch (err) {
    // AbortError here is expected and benign: it means Render did not answer
    // within the budget, which still means it received the request.
    const reason = err instanceof Error ? err.name : 'unknown';
    console.warn('[wake-worker] ping failed; relying on the worker sweep', { reason });
    return false;
  } finally {
    clearTimeout(timer);
  }
}