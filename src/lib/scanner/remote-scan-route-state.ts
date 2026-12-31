import { createScanQueue, type ScanQueue } from "@/lib/scanner/remote_scan_queue";
import { createSlidingWindowLimiter } from "@/lib/scanner/sliding_window";

export const RATE_LIMIT_PER_MIN = 10;
export const QUEUE_MAX_DEPTH = 16;
export const QUEUE_CONCURRENCY = 4;
export const JOB_TIMEOUT_MS = 20_000;

const rateWindow = createSlidingWindowLimiter({ limit: RATE_LIMIT_PER_MIN, windowMs: 60_000 });
let scanQueue: ScanQueue = createScanQueue({ maxDepth: QUEUE_MAX_DEPTH, concurrency: QUEUE_CONCURRENCY, timeoutMs: JOB_TIMEOUT_MS });

export const checkRemoteScanRateLimit = (key: string) => rateWindow.check(key);
export const resetRemoteScanRateLimit = () => rateWindow.reset();
export const setScanQueueForTesting = (queue: ScanQueue) => { scanQueue = queue; };
export const getScanQueueForTesting = () => scanQueue;
export const resetScanQueueForTesting = () => {
  scanQueue = createScanQueue({ maxDepth: QUEUE_MAX_DEPTH, concurrency: QUEUE_CONCURRENCY, timeoutMs: JOB_TIMEOUT_MS });
};
