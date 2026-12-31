import { createDistributedRateLimiter, type RateLimitDecision } from "@/lib/scanner/distributed_rate_limit";

export const RATE_LIMIT_PER_MIN = 6;
const limiter = createDistributedRateLimiter({ name: "repository-scan", limit: RATE_LIMIT_PER_MIN, windowMs: 60_000, failMode: "closed" });
export const checkRepositoryScanRateLimit = (key: string): Promise<RateLimitDecision> => limiter.check(key);
const statusLimiter = createDistributedRateLimiter({ name: "repository-scan-status", limit: 30, windowMs: 60_000, failMode: "closed" });
export const checkRepositoryScanStatusRateLimit = (key: string): Promise<RateLimitDecision> => statusLimiter.check(key);
export const resetRepositoryScanRateLimit = () => limiter.reset();
