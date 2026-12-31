import pino from 'pino';

const isEdge = typeof process === 'undefined' || !process.env.NEXT_RUNTIME;

let logger: pino.Logger;

if (isEdge) {
  logger = pino({
    browser: { asObject: true },
    level: process.env.LOG_LEVEL || 'info',
  });
} else {
  logger = pino({
    level: process.env.LOG_LEVEL || 'info',
    formatters: {
      level(label) { return { level: label }; },
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  });
}

export function createLogger(context: string, req?: { headers?: { get?: (k: string) => string | null }; url?: string }) {
  const child = logger.child({ context });
  if (req) {
    const requestId = req.headers?.get?.('x-request-id') || req.headers?.get?.('x-vercel-id') || crypto.randomUUID?.() || Math.random().toString(36).slice(2);
    child.setBindings({ requestId, path: req.url });
  }
  return child;
}

export type Logger = ReturnType<typeof createLogger>;
export default logger;
