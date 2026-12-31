import { createSlidingWindowLimiter } from "@/lib/scanner/sliding_window";

export const MATCH_RATE_LIMIT_PER_MIN = 10;
const limiter = createSlidingWindowLimiter({ limit: MATCH_RATE_LIMIT_PER_MIN, windowMs: 60_000 });
export const checkMatchRateLimit = (key: string) => limiter.check(key);
export const resetMatchRateLimit = () => limiter.reset();
