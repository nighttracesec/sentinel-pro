import { NextResponse } from "next/server";
import { createDistributedRateLimiter } from "@/lib/scanner/distributed_rate_limit";

const limiter = createDistributedRateLimiter({ name: "group-administration", limit: 20, windowMs: 60_000, failMode: "closed" });

export async function enforceGroupRateLimit(key: string): Promise<NextResponse | null> {
  const decision = await limiter.check(key);
  if (decision.allowed) return null;
  return NextResponse.json(
    { error: decision.degraded ? "Rate limiter unavailable." : "Group action rate limit exceeded." },
    { status: decision.degraded ? 503 : 429, headers: { "Retry-After": String(decision.retryAfterSeconds) } },
  );
}
