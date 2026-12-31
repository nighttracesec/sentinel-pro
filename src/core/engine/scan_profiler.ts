/**
 * ScanProfiler — lightweight per-stage timing for the scan pipeline.
 *
 * Debug/observability data only. Never used for detection, scoring, or verdict
 * decisions (see ADR-0009). Output is intentionally small: a handful of stage
 * durations, safe to ship on every scan response.
 */

export interface ScanProfileStage {
  /** Stage wall time in ms (rounded to 0.01). */
  ms: number
  /** Share of total scan time in % (rounded to 0.1). */
  pct: number
}

export interface ScanProfile {
  /** Total scan wall time in ms. */
  totalMs: number
  filesAnalyzed: number
  findings: number
  /** Peak resident set (RSS) observed during the scan, in MB. */
  peakRssMb: number
  /** User + system CPU time consumed by this scan, in ms. */
  cpuMs: number
  stages: Record<string, ScanProfileStage>
}

const round = (n: number, p: number): number => {
  const k = 10 ** p;
  return Math.round(n * k) / k;
};

const MB = 1024 * 1024;

/** Sample window for RSS tracking (ms). Unref'd so it never holds the loop open. */
const RSS_SAMPLE_MS = 250;

export class ScanProfiler {
  private starts = new Map<string, number>();
  private ms: Record<string, number> = {};
  private readonly startTime = performance.now();
  private readonly cpuStart = process.cpuUsage();
  private peakRss = process.memoryUsage().rss;
  private readonly sampler: NodeJS.Timeout;

  constructor() {
    const sampler = setInterval(() => {
      const rss = process.memoryUsage().rss;
      if (rss > this.peakRss) this.peakRss = rss;
    }, RSS_SAMPLE_MS);
    sampler.unref();
    this.sampler = sampler;
  }

  start(stage: string): void {
    this.starts.set(stage, performance.now());
  }

  end(stage: string): void {
    const t0 = this.starts.get(stage);
    if (t0 === undefined) return;
    this.ms[stage] = (this.ms[stage] || 0) + (performance.now() - t0);
    this.starts.delete(stage);
  }

  result(filesAnalyzed: number, findings: number): ScanProfile {
    clearInterval(this.sampler);
    const rss = process.memoryUsage().rss;
    if (rss > this.peakRss) this.peakRss = rss;
    const cpu = process.cpuUsage(this.cpuStart);
    const totalMs = performance.now() - this.startTime;
    const stages: Record<string, ScanProfileStage> = {};
    for (const [name, stageMs] of Object.entries(this.ms)) {
      stages[name] = {
        ms: round(stageMs, 2),
        pct: totalMs > 0 ? round((stageMs / totalMs) * 100, 1) : 0,
      };
    }
    return {
      totalMs: round(totalMs, 2),
      filesAnalyzed,
      findings,
      peakRssMb: Math.round(this.peakRss / MB),
      cpuMs: round((cpu.user + cpu.system) / 1000, 2),
      stages,
    };
  }
}
