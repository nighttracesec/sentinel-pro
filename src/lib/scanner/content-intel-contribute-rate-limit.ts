import { createSlidingWindowLimiter } from "@/lib/scanner/sliding_window";

export const CONTRIBUTE_RATE_LIMIT_PER_MIN = 10;
const limiter = createSlidingWindowLimiter({ limit: CONTRIBUTE_RATE_LIMIT_PER_MIN, windowMs: 60_000 });
export const checkContributeRateLimit = (key: string) => limiter.check(key);
export const resetContributeRateLimit = () => limiter.reset();
