import { describe, expect, it } from "vitest";
import { getCapabilities } from "@/utils/planFeatures";
import { scanQuotaPeriod } from "@/lib/scan-quota";

describe("monthly hosted scan entitlements", () => {
  it.each([
    ["PRO", 50],
    ["PRO_QUANTUM", 250],
    ["ENTERPRISE", 2500],
  ])("keeps scan runs separate from API requests for %s", (plan, scanRuns) => {
    const caps = getCapabilities(plan);
    expect(caps.SCAN_RUNS_PER_MONTH).toBe(scanRuns);
    expect(caps.API_REQUESTS_PER_MONTH).not.toBe(scanRuns);
  });

  it("does not grant billable scans without a paid plan", () => {
    expect(getCapabilities("FREE").SCAN_RUNS_PER_MONTH).toBe(0);
  });

  it("uses a stable UTC calendar-month boundary", () => {
    expect(scanQuotaPeriod(new Date("2026-11-01T00:30:00-05:00"))).toBe("2026-11");
    expect(scanQuotaPeriod(new Date("2026-11-01T00:00:00Z"))).toBe("2026-11");
  });
});
