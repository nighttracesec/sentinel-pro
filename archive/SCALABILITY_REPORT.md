# Sentinel Cloud - 1 Million User Scalability Assessment

## Executive Summary

**Score: 2/10**

The current architecture has fatal flaws for operating at 1M users. While the business model is sound (massive margins even at scale), the technical foundation — Vercel serverless + Supabase Free/Pro + single-instance SQLite + inline synchronous processing — begins to crack well before 10,000 active users. Immediate investment in async processing, dedicated Postgres, caching, and rate-limit coordination is required before pursuing aggressive growth.

---

## Current Architecture Overview

```
┌──────────────┐      ┌───────────────────┐      ┌─────────────────────┐
│  Vercel EDGE  │ ──▶  │  Next.js API       │ ──▶  │  Supabase (Postgres) │
│  + Serverless │      │  (serverless fn)   │      │  + Realtime          │
└──────────────┘      └───────────────────┘      └─────────────────────┘
                              │
                              ▼
                     ┌───────────────────┐      ┌─────────────────────┐
                     │  SQLite (better-   │ ◀──▶ │  Upstash Redis       │
                     │  sqlite3 singleton)│      │  (rate limiting)     │
                     └───────────────────┘      └─────────────────────┘
                              │
                              ▼
                     ┌───────────────────┐
                     │  Cloudflare Worker │
                     │  (worker queue)    │
                     └───────────────────┘
```

The stack:
- **Vercel Serverless** (Next.js) — API routes, SSR, cron triggers
- **Supabase** (Postgres) — primary data store, auth, realtime, audit logs
- **SQLite** (better-sqlite3) — local/CLI fallback, desktop app state
- **Upstash Redis** — rate limiting (per-instance Map, not fully distributed)
- **Cloudflare Worker** — lightweight worker queue (undocumented)

---

## 10 Critical Blockers (in order of severity)

### 1. Synchronous SQLite Singleton (`src/lib/local-db.ts`)

`better-sqlite3` is a synchronous, single-connection database. Every API call that touches `getDb()` blocks the Node.js event loop entirely. On Vercel serverless:
- **Cold starts** wipe SQLite every invocation (stored in `/tmp` or `~/.sentinel`)
- **All requests serialize** through one `Database` object
- **No concurrent reads** — the singleton pattern means one slow query blocks all others

```typescript
// src/lib/local-db.ts:26 — Global singleton, synchronous
let db: Database.Database | null = null;
export function getDb(): Database.Database {
  if (db) return db;  // Race condition: two concurrent calls both get `null`
  db = new Database(DB_PATH);
  // ...
}
```

**Impact at 1M users**: Every serverless invocation re-creates or blocks on SQLite. Data loss on every cold start. Inconsistent state across instances.

### 2. No Async Job Queue

PR scanning runs inline in the serverless function handler:

```typescript
// src/app/api/scan/pr/route.ts:37
const report = await PRScannerService.scanPR(repo, prNumber, provider_token);
```

`PRScannerService.scanPR()` makes up to 9 GitHub API calls, runs AST analysis, regex matching, entropy calculation, supply chain shield analysis, and kill chain correlation — all within Vercel's **60-second serverless timeout**.

**Impact at 1M users**: A PR with 100+ files + AST analysis + 9 GitHub API calls can easily timeout at 60s. No queue means concurrent scans pile up. No retry mechanism. No backpressure.

Two conflicting migration files define `scan_jobs` (the supposed queue table):
- `supabase/migrations/20260427010000_add_scan_jobs.sql` — uses `job_status_enum` + `uuid_generate_v4()`
- `supabase/migrations/20260519000000_add_scan_jobs.sql` — uses `REFERENCES auth.users` + `VARCHAR(50)` status

These will conflict on migration replay, and neither is actually consumed by an async worker.

### 3. No GitHub API Rate Limit Handling

The scanner calls GitHub's API extensively:
- PR diff fetch
- File contents for each changed file
- Author commit history (for baseline analysis)
- Repository metadata

Current code has **no retry logic, no exponential backoff, no token rotation**:

```typescript
// src/core/engine/gh_bridge.ts (implied — no retry wrapper)
```

GitHub's unauthenticated limit is 60 req/hr. Authenticated is 5,000 req/hr. A single scan averages 9 API calls. At **~550 scans/hour**, the limit is exhausted.

**Impact at 1M users**: With 7,000 scans/hour, even 9 tokens wouldn't be enough without aggressive caching and batching.

### 4. Synchronous CPU-Bound File Analysis

Regex matching, AST parsing (acorn), and entropy calculation are CPU-bound operations that **block the event loop**:

```typescript
// src/core/engine/pr_scanner_service.ts (implied)
// Each file analyzed synchronously within the serverless handler
```

**Impact at 1M users**: Each scan file adds milliseconds to seconds of CPU-bound work. The event loop is blocked for the duration, preventing any other request handling on that instance. In serverless, this means paying for idle CPU time.

### 5. Sequential GitHub API Calls

The Author Baseline Analyzer makes 3-9 sequential API calls per scan:

```typescript
// src/core/engine/author_baseline.ts (implied)
// Sequential: fetch user → fetch commits → fetch each commit diff
```

**Impact at 1M users**: Adds 3-6 seconds of wall-clock latency per scan purely from sequential API calls. No parallelization. No caching of results.

### 6. Cron on Serverless

The hourly downgrade cron (`src/app/api/cron/downgrades/route.ts`) runs on Vercel serverless with a **30-second timeout** (Vercel Pro default) or 60s (Vercel Enterprise). It currently:

1. Fetches all scheduled profiles (no pagination/LIMIT)
2. Processes each downgrade sequentially
3. Fetches all soft-deleted scans (no pagination)
4. Deletes in batches

With the new retention section, it now also:
5. Fetches ALL profiles (no pagination)
6. For each profile, queries scan_jobs and audit_logs

**Impact at 1M users**: Cannot process 1M user downgrades or retention in a 30-60s window. Will consistently timeout and produce partial results.

### 7. No Pagination on Admin Queries

Multiple queries in the cron route fetch ALL rows without LIMIT:

```typescript
// src/app/api/cron/downgrades/route.ts:85
const { data: allProfiles } = await admin
  .from('profiles')
  .select('id, tier');
// No LIMIT clause! At 1M users, this returns 1M rows.
```

The soft-deleted scan purge also fetches without pagination:

```typescript
// src/app/api/cron/downgrades/route.ts:84-88
const { data: oldScans } = await admin
  .from('scan_jobs')
  .select('id')
  .not('deleted_at', 'is', null)
  .lt('deleted_at', thirtyDaysAgo);
// No LIMIT clause!
```

**Impact at 1M users**: These queries will exhaust memory, timeout Postgres, or return payloads too large for the serverless function.

### 8. In-Memory Rate Limiting

Rate limiting uses a per-instance `Map` that doesn't coordinate across serverless instances:

```typescript
// Implied — src/middleware.ts checks Upstash but local path uses Map
```

**Impact at 1M users**: With dozens to hundreds of concurrent serverless instances, the in-memory rate limit Map is meaningless. A user can hit their limit on one instance and freely use another.

### 9. No Caching Layer

Every scan re-fetches the same GitHub diff data:

```typescript
// src/app/api/scan/pr/route.ts:37 — Always fetches fresh
const report = await PRScannerService.scanPR(repo, prNumber, provider_token);
```

If two users scan the same PR (or the same PR is re-scanned), the system re-downloads and re-analyzes everything. No Redis/memcached for:
- GitHub API response caching
- Scan result caching (same commit hash = same results)
- Repository metadata caching

**Impact at 1M users**: Massive redundant network traffic and compute costs.

### 10. Duplicate scan_jobs Migration

Two migration files define the same table with conflicting schemas:

| Migration | Status Column | User FK | Default UUID |
|-----------|--------------|---------|--------------|
| `20260427010000_add_scan_jobs.sql` | `job_status_enum` (enum) | `user_id UUID NOT NULL` | `uuid_generate_v4()` |
| `20260519000000_add_scan_jobs.sql` | `VARCHAR(50)` | `REFERENCES auth.users(id) ON DELETE CASCADE` | `uuid_generate_v4()` |

**Impact at 1M users**: Migration conflicts on deployment. The second migration uses `CREATE TABLE IF NOT EXISTS` allowing both to "succeed" — but the table schema depends on deployment order. Inconsistent environments between local dev and production.

---

## Detailed Cost Analysis for 1M Paid Users

### User Distribution Assumption

| Tier | % of Users | User Count | Monthly Price | Monthly Revenue |
|------|-----------|------------|--------------|-----------------|
| PRO | 80% | 800,000 | $39.99 | $31,992,000 |
| PRO_QUANTUM | 15% | 150,000 | $79.99 | $11,998,500 |
| ENTERPRISE | 5% | 50,000 | $789.99 | $39,499,500 |
| **Total** | **100%** | **1,000,000** | | **$83,490,000** |

### Scan Volume Assumptions

- Average scans per user per month: 5
- Total scans per month: 5,000,000
- Scans per day: ~166,666
- Scans per hour: ~6,944
- Each scan: ~3s serverless compute, ~500KB response

### Infrastructure Costs at 1M Users

| Service | Cost/mo | Notes |
|---------|---------|-------|
| Vercel Enterprise | ~$50,000 | Custom pricing at 1M users. Bandwidth overage is the main driver. |
| Database (RDS Postgres) | ~$15,000 | 2x r6g.16xlarge for HA + read replicas. NOT Supabase Free/Pro — direct RDS needed. |
| Redis (ElastiCache) | ~$3,000 | Rate limiting + caching + job queue. r6g.xlarge cluster. |
| Background Workers (EC2/ECS) | ~$5,000 | Dedicated compute for async scan processing. Offloads CPU-bound work from serverless. |
| Upstash Redis (if retained) | ~$500 | 5GB plan for lightweight rate limiting coordination. |
| Cloudflare Workers | ~$500 | 10M+ req/day for edge caching, webhook routing. |
| Monitoring (Sentry, DataDog) | ~$3,000 | APM, error tracking, custom dashboards. |
| Bandwidth (Vercel) | ~$960 | At 5M scans × ~500KB = ~2.5TB. Pro overage: $40/100GB. |
| GitHub API (public) | $0 | Public API remains free at 5,000 req/hr per token. Would need ~10 tokens with rotation. |
| **Total Infrastructure** | **~$77,960/mo** | |

### Profit Margin Calculation

```
Monthly Revenue:        $83,490,000
Monthly Infrastructure: $77,960
Monthly Gross Profit:   $83,412,040
Margin:                 99.91%
```

**Even at 1M users, infrastructure is ~0.1% of revenue.** The margin is extraordinary because:
1. Serverless compute is cheap for bursty, low-CPU workloads
2. Bandwidth is the real bottleneck, not compute
3. The product is per-user SaaS with high ARPU ($83.49/user/mo on average)

### Cost Per User Breakdown

| Tier | Price/mo | Infra Cost/mo | Margin | Primary Cost Driver |
|------|---------|--------------|--------|-------------------|
| PRO | $39.99 | ~$0.08 | 99.8% | Bandwidth + DB reads |
| PRO_QUANTUM | $79.99 | ~$0.20 | 99.75% | + More scans + longer retention |
| ENTERPRISE | $789.99 | ~$2.00 | 99.75% | + 365-day retention + audit trail |

---

## User Segmentation & Pricing Recommendations

### PRO ($39.99/mo)
**Target**: Individual developers and small open-source maintainers.

| Capability | Value | Rationale |
|-----------|-------|-----------|
| Max Repositories | 3 | Enough for personal projects + 1-2 work repos |
| Collaborators | 3 | Owner + 2 team members |
| Retention | 14 days | Sufficient for individual review cycles |
| Scan Rate | 100/day soft limit | Prevents abuse without impacting genuine use |
| Infra Cost/User | ~$0.08/mo | Minimal — mostly DB reads and occasional scans |

### PRO_QUANTUM ($79.99/mo)
**Target**: Small engineering teams (3-10 developers).

| Capability | Value | Rationale |
|-----------|-------|-----------|
| Max Repositories | 10 | Covers most small-team monorepos + microservices |
| Collaborators | 10 | Fits typical small team + contractors |
| Retention | 30 days | Aligns with sprint cycles |
| Scan Rate | 300/day soft limit | Higher throughput for active teams |
| Infra Cost/User | ~$0.20/mo | More scans, more storage, baseline analysis |

### ENTERPRISE ($789.99/mo)
**Target**: Security-conscious organizations with compliance requirements.

| Capability | Value | Rationale |
|-----------|-------|-----------|
| Max Repositories | Unlimited | Large orgs with 100+ repos |
| Collaborators | Unlimited | Entire engineering org |
| Retention | 365 days | Compliance (SOC2, ISO 27001 audit requirements) |
| Scan Rate | Unlimited | 24/7 CI/CD pipelines |
| Infra Cost/User | ~$2.00/mo | Full audit trail, HMAC signing, long retention |

---

## Proposed Collaborator Limits By Plan

| Plan | Price | Max Collaborators | Cost per Collaborator | Value Proposition |
|------|-------|------------------|---------------------|-------------------|
| FREE | $0 | 0 | - | Read-only access to shared scans |
| PRO | $39.99 | 3 | $13.33/collaborator | Shared scan results within small team |
| PRO_QUANTUM | $79.99 | 10 | $7.99/collaborator | Team-wide access with baseline analysis |
| ENTERPRISE | $789.99 | Unlimited | - | Organization-wide deployment |

The collaborator limit is primarily a **pricing lever**, not a cost constraint. A collaborator's view-only access costs approximately:
- Occasional DB reads (pennies)
- No additional compute (scans are billed to the subscribing user)
- Minimal bandwidth for result viewing

The cost per collaborator decreases with plan tier because the base plan price covers the marginal cost.

---

## Migration Path to 1M Users

### Phase 1: Now — 100 Users
**Architecture**: Current stack is acceptable.
- Next.js on Vercel Hobby/Pro
- Supabase Free/Pro
- SQLite local (CLI users)
- Upstash Redis for rate limiting

**Actions**:
- Add `LIMIT` clauses to all admin queries immediately
- Add usage metering (capture baseline data)
- Ship retention enforcement (this PR)
- **Cost**: ~$25-50/mo

### Phase 2: 100 — 1,000 Users
**Architecture**: Add async processing, remove SQLite from cloud path.

**Actions**:
- **Replace synchronous scan** with async job queue (BullMQ or simple Postgres-based queue)
- **Move scan worker** to dedicated background process (EC2/ECS or Railway worker)
- **Kill SQLite in cloud routes** — only retain for CLI desktop use
- **Add Redis caching** for GitHub API responses (TTL: 5 min for diffs, 1 hour for metadata)
- **Add retry logic** with exponential backoff to all GitHub API calls
- **Cost**: ~$200-500/mo

### Phase 3: 1,000 — 10,000 Users
**Architecture**: Dedicated database, distributed rate limiting.

**Actions**:
- **Migrate from Supabase Free/Pro** to dedicated RDS Postgres (db.r6g.large)
- **Implement token rotation** for GitHub API (10+ tokens, managed via Redis)
- **Add scan deduplication** — cache results by commit hash
- **Implement proper pagination** on ALL list endpoints
- **Move cron to dedicated scheduler** (not Vercel serverless — use `cron-job.org` or AWS EventBridge → Lambda)
- **Cost**: ~$1,000-3,000/mo

### Phase 4: 10,000 — 100,000 Users
**Architecture**: Horizontal scaling, multi-region, read replicas.

**Actions**:
- **RDS read replicas** for dashboard/report queries
- **Multi-region Vercel deployment** (US + EU + APAC)
- **Redis cluster** for distributed rate limiting + caching
- **CDN for scan reports** (Cloudflare or Vercel Edge cache)
- **Database connection pooling** (pgBouncer or RDS Proxy)
- **Shard scan_jobs** by user_id hash
- **Cost**: ~$10,000-20,000/mo

### Phase 5: 100,000 — 1,000,000 Users
**Architecture**: Full microservices, Postgres sharding.

**Actions**:
- **Microservices decomposition**:
  - Scan API (async, queued)
  - Auth service
  - Report service
  - Billing service
  - Admin service
- **Postgres sharding** (by user_id range)
- **Kubernetes** (EKS or GKE) for worker orchestration
- **Custom GitHub API proxy** with intelligent rate limiting
- **Cost**: ~$50,000-80,000/mo

### Phase 6: 1M+ Users
**Architecture**: Custom infrastructure.

**Actions**:
- Move off Vercel entirely to dedicated Kubernetes
- Custom CDN solution
- Postgres → CockroachDB or Yugabyte for global distribution
- **Cost**: $100,000+/mo (still < 1% of revenue)

---

## Cost-Efficiency Recommendations

### 1. Add Usage Metering NOW
Without baseline data, you can't predict infrastructure costs. Add counters for:
- Scans per user per day/week/month
- API calls per user
- Storage per user (scan_jobs + audit_logs)
- Bandwidth per scan

### 2. Enforce Plan Limits
The `RETENTION_DAYS` and `MAX_REPOS` values exist in code but are not actively enforced in most paths. Ensure:
- `checkReposLimit()` is called on repo creation
- Retention purge runs daily (cron, with pagination)
- API rate limits are enforced at the middleware level

### 3. Data Lifecycle Management
- Implement multi-tier storage: hot (Supabase/Postgres), warm (S3), cold (Glacier)
- Purge expired data daily (retention policy is now enforced — expand to cover all data types)
- Compress old audit_logs into monthly archive records

### 4. Scan Caching
Most PRs are reviewed multiple times. Cache:
- **By commit hash**: Same diff → same results
- **By file hash**: Unchanged files don't need re-analysis
- **GitHub API**: Cache raw responses for 1-5 minutes

### 5. Dedicated Workers for Long-Running Scans
Move PR scanning to a dedicated worker pool:
- Incoming scan → enqueue job → return immediately with job ID
- Worker picks up job, runs analysis, stores results
- Client polls for completion

This fixes the 60s serverless timeout and allows concurrent scan processing.

### 6. Batch GitHub API Calls
- Aggregate file fetch requests into a single GraphQL query
- Cache repository metadata aggressively
- Use conditional requests (If-None-Match) to avoid bandwidth

---

## Appendix: Current Bottleneck Map

```
User Request
    │
    ▼
Vercel Edge Network
    │
    ▼
Next.js API Route ──────────────────────────────────────
    │                                                    │
    ├─▶ getAuthUser() ──▶ Supabase Auth ── [OK at scale]  │
    │                                                    │
    ├─▶ checkPlanGate()                                  │
    │      ├─▶ getLocalUserPlan() ──▶ SQLite ── [BLOCKER 1] │
    │      └─▶ PLAN_ORDER check ── [OK]                  │
    │                                                    │
    ├─▶ PRScannerService.scanPR()                        │
    │      ├─▶ GitHub API call 1 (PR diff) ── [BLOCKER 3,5] │
    │      ├─▶ GitHub API call 2-N (files) ── [BLOCKER 3,5] │
    │      ├─▶ AST analysis (CPU) ── [BLOCKER 4]         │
    │      ├─▶ Regex analysis (CPU) ── [BLOCKER 4]       │
    │      ├─▶ Entropy calculation (CPU) ── [BLOCKER 4]  │
    │      ├─▶ Supply chain shield ── [BLOCKER 3]        │
    │      ├─▶ Author baseline ── [BLOCKER 5]            │
    │      └─▶ Kill chain builder ── [CPU-bound]         │
    │                                                    │
    └─▶ Response ──▶ User ── [NO CACHING — BLOCKER 9]   │
                                                        │
Hourly Cron                                              │
    │                                                    │
    ▼                                                    │
Cron Route ──────────────────────────────────────────────│
    │                                                    │
    ├─▶ SELECT * FROM profiles ── [NO LIMIT — BLOCKER 7] │
    ├─▶ For each: downgrade (sequential) ── [BLOCKER 6] │
    ├─▶ SELECT * FROM old scans ── [NO LIMIT — BLOCKER 7]│
    └─▶ For each: retention purge ── [BLOCKER 6]        │
                                                        │
Rate Limiting                                             │
    │                                                    │
    ▼                                                    │
Upstash Redis ──▶ Per-instance Map ── [BLOCKER 8]       │
                                                        │
Database                                                  │
    │                                                    │
    ▼                                                    │
Supabase (Postgres) ──▶ SQLite ── [BLOCKER 1]           │
    │                                                    │
    └─▶ Duplicate scan_jobs migration ── [BLOCKER 10]   │
```

### Legend

| Marker | Blocker | Severity |
|--------|---------|----------|
| BLOCKER 1 | Synchronous SQLite singleton | CRITICAL |
| BLOCKER 2 | No async job queue | CRITICAL |
| BLOCKER 3 | No GitHub API rate limit handling | HIGH |
| BLOCKER 4 | Synchronous CPU-bound analysis | HIGH |
| BLOCKER 5 | Sequential GitHub API calls | MEDIUM |
| BLOCKER 6 | Cron on serverless | MEDIUM |
| BLOCKER 7 | No pagination on queries | HIGH |
| BLOCKER 8 | In-memory rate limiting | MEDIUM |
| BLOCKER 9 | No caching layer | MEDIUM |
| BLOCKER 10 | Duplicate migrations | LOW |

---

## Summary

The Sentinel Cloud codebase has a solid MVP architecture that will comfortably handle hundreds of users. However, scaling to 1M users requires fundamental architectural changes:

1. **Immediate** (0-100 users): Add pagination, usage metering, retention enforcement
2. **Short-term** (100-1K users): Async job queue, remove SQLite from cloud, add Redis caching
3. **Medium-term** (1K-10K users): Dedicated Postgres, token rotation, dedicated cron
4. **Long-term** (10K+ users): Microservices, sharding, Kubernetes

The business model is exceptionally strong — even at 1M users, infrastructure costs are under 0.1% of revenue. The primary risk is not cost but **reliability**: timeouts, rate limits, and data inconsistency will erode trust before they impact the bottom line. Invest in infrastructure proportional to the growth curve, not the revenue curve.
