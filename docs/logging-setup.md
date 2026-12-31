# Centralized Logging Setup

## Options

### Axiom (Recommended)
```bash
npx @axiomhq/cli init
```
- Deploy alongside the Next.js app
- Captures structured logs, HTTP requests, and errors
- Dashboard with filtering, search, and alerting
- Free tier: 500 MB/day

### Logtail (Better Stack)
- Log management from Better Stack
- Ship logs via `pino` transport (`pino-logtail`) or HTTP ingestion
- Integrates with existing `pino` logger in the codebase
- Alerts via Slack webhook

### Sentry Performance (Already Configured)
- `@sentry/nextjs` is already set up (`sentry.client.config.ts`, `sentry.server.config.ts`, `sentry.edge.config.ts`)
- Captures errors and performance traces
- Can be extended with custom log-like breadcrumbs:
```typescript
import * as Sentry from '@sentry/nextjs';
Sentry.addBreadcrumb({ category: 'log', message: '...', level: 'info' });
```

## Recommendation
Use **Axiom** for full log aggregation with retention, and keep **Sentry** for error tracking. This gives observability coverage without duplication.
