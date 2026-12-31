# Sentinel Cloud — Product Readiness Report

**Date**: 2026-05-29
**Version analyzed**: `4.0.0` (commit `ff3e696`)
**Scope**: Full-stack: billing, SAST engine, frontend, infrastructure, security, operations

---

## Executive Summary

Sentinel Cloud has a **solid architectural foundation** with strong security practices (AES-256-GCM encryption, PBKDF2 password hashing, CSRF defense, audit chain) and an **impressive forensic analysis UI**. However, the product is **not ready for market**.

8 **BLOCKER** issues would cause paid users to be unable to access features, break core flows, or make the product unavailable. Additionally, 24 **HIGH** issues represent significant customer-impacting risks.

**Estimated time to market-ready**: 3-4 weeks of focused engineering.

---

## 🔴 BLOCKERS (Must Fix Before Launch)

### B-1: Plan tier string mismatch — PRO QUANTUM users cannot downgrade
- **Area**: Billing
- **Severity**: Critical — paying customers blocked
- **Root cause**: PayPal webhook stores `'PRO QUANTUM'` (space) in Supabase, but `PLAN_ORDER` uses `'PRO_QUANTUM'` (underscore). `indexOf('PRO QUANTUM')` returns `-1` → downgrade logic treats it as an upgrade → creates duplicate PayPal subscription.
- **Fix**: Normalize tier with `.replace(' ', '_')` when reading from Supabase.

### B-2: Plan gate reads from SQLite only — Supabase users appear as FREE
- **Area**: Billing/Auth
- **Severity**: Critical — paying customers blocked
- **Root cause**: `checkPlanGate()` → `getLocalUserPlan()` queries **SQLite only**. Users who register via GitHub OAuth have their tier stored in **Supabase PostgreSQL**. If SQLite write fails or on cold start, the gate returns `FREE` → all paid features return 403.
- **Fix**: Fall back to Supabase tier when SQLite has no record or returns FREE.

### B-3: Webhook idempotency broken on Vercel serverless
- **Area**: Billing/Infrastructure
- **Severity**: Critical — duplicate billing state changes
- **Root cause**: Idempotency writes to local SQLite `webhook_events` table. On Vercel, SQLite is in ephemeral `/tmp` — not shared across function instances. Same PayPal webhook event can be processed multiple times → duplicate tier upgrades, duplicate audit logs.
- **Fix**: Use Supabase `INSERT ... ON CONFLICT DO NOTHING` with unique constraint on `(event_id)`.

### B-4: No CI deploy step — builds but never deploys
- **Area**: Infrastructure
- **Severity**: Critical — product cannot reach production
- **Root cause**: `.github/workflows/ci.yml` runs `npm run build` but never executes `vercel --prod`. Vercel project is linked (`.vercel/project.json`) but manual deploy is required.
- **Fix**: Add `vercel deploy --prod --token=${{ secrets.VERCEL_TOKEN }}` step.

### B-5: Rate limiter is purely in-memory — resets on every cold start
- **Area**: Infrastructure/Security
- **Severity**: Critical — rate limiting is ineffective on serverless
- **Root cause**: `middleware.ts` uses a `Map<string, {count, resetTime}>`. On Vercel, each cold start creates a fresh map. Comment mentions "Upstash Redis" but no Redis client exists.
- **Fix**: Implement Upstash Redis rate limiter, or accept serverless limitation and document it.

### B-6: Missing `/auth/login` page — callback redirect 404s
- **Area**: Frontend/Auth
- **Severity**: Critical — broken auth flow
- **Root cause**: `auth/callback/route.ts` redirects to `/auth/login?error=...` on failure, but no page exists at that path → browser 404.
- **Fix**: Create a simple error page at `/auth/login`.

### B-7: Hardcoded production URL in LandingPage GitHub CTA
- **Area**: Frontend
- **Severity**: Critical — breaks all non-production deployments
- **Root cause**: `LandingPage.tsx:63` uses `redirectTo: 'https://sentinel-psi-nueve.vercel.app/auth/callback'` (note: `nueve` not `nine` — likely a typo). Breaks local dev, preview deployments, custom domain.
- **Fix**: Use `window.location.origin` dynamically.

### B-8: Zero ARIA attributes — app invisible to screen readers
- **Area**: Frontend/Accessibility
- **Severity**: Critical — legal exposure in regulated markets
- **Root cause**: Only 3 `aria-hidden` attributes in entire app. No `aria-label`, `role`, `aria-describedby`, `sr-only` classes. WCAG 2.1 AA non-compliant.
- **Fix**: Add semantic ARIA to interactive elements, tables, forms.

---

## 🟠 HIGH (Fix Within First Sprint Post-Launch)

### Billing & Plans
| # | Issue | Impact |
|---|-------|--------|
| H-1 | `subscription_start`/`subscription_end` never set by ACTIVATED webhook | Cron downgrades never fire; subscription API returns null dates |
| H-2 | PayPal API URL sandbox/live inconsistency across files | Sandbox users hit live PayPal API → 401 on cancel/change-plan |
| H-3 | Cron downgrade doesn't update SQLite | Users stuck with stale local tier after scheduled downgrade |
| H-4 | `PAYMENT.SALE.COMPLETED` doesn't extend `subscription_end` | Paying customers prematurely downgraded at end of first cycle |
| H-5 | Account deletion leaves SQLite + session orphans | `shared_access`, `finding_feedback`, PayPal cookie not cleaned |

### Core Product
| # | Issue | Impact |
|---|-------|--------|
| H-6 | CLI binary build untested — may fail on some Node versions | CLI users cannot scan locally |
| H-7 | No CI self-scan step | No automated quality gate for SAST engine changes |
| H-8 | Author trust whitelist hardcoded in scoring_engine.js | False negatives on attacks from unknown authors |
| H-9 | YAML rule engine may not load all rules correctly | Incomplete scan coverage |

### Frontend
| # | Issue | Impact |
|---|-------|--------|
| H-10 | Mixed Spanish/English in Dashboard user-facing alerts | Confusing for English-speaking customers |
| H-11 | `RepoDetailView.tsx` is 1974 lines | Unmaintainable; violates single-responsibility |
| H-12 | `javier20dev25` hardcoded as fallback user in forensic modals | Shows developer's name to end users |
| H-13 | No i18n framework — Spanish/English mixing without pattern | Impossible to maintain localizations |
| H-14 | Tiny default font sizes (8px–11px) | WCAG 1.4.4 violation — text cannot be resized |
| H-15 | No `sr-only` classes for screen readers | WCAG violations across data tables |
| H-16 | No `/settings` or `/profile` page | Users cannot manage API keys, preferences |

### Infrastructure
| # | Issue | Impact |
|---|-------|--------|
| H-17 | No external uptime monitoring | Team only knows about outages via Sentry or user reports |
| H-18 | No centralized log storage | Vercel logs retained ~3 days; cannot debug issues past that |
| H-19 | Worker CORS wide open — `cors()` with no options | Any website can call worker HTTP endpoint |
| H-20 | No graceful Supabase fallback | Entire app dies if Supabase is unavailable |
| H-21 | Express v4 (worker) vs v5 (web) mismatch | Two different major versions in same project |
| H-22 | `npm audit` failures silently allowed via `continue-on-error` | Known vulnerabilities pass CI |
| H-23 | No business/ops metrics dashboard | No visibility into scan throughput, error rates, downgrade processing |
| H-24 | Backup stored only in GitHub Artifacts | Lost if GitHub org is deleted or compromised |

---

## 🟡 MEDIUM (Address Within First Month)

1. **Billing**: `checkReposLimit` returns `{allowed: false}` on SQLite error — blocks repo creation unnecessarily
2. **Billing**: `getAccessToken()` called twice per upgrade (no caching) — unnecessary latency
3. **Billing**: No try-catch in upgrade block — unhandled PayPal network errors return 500
4. **Billing**: `.env.example` lists `NEXT_PUBLIC_PAYPAL_*_PLAN_ID` but code uses `PAYPAL_*_PLAN_ID`
5. **Billing**: Frontend subscribes with `user_metadata.user_name` instead of Supabase UUID — may not match profiles
6. **Billing**: Hardcoded `ALLOWED_URLS` in PayPal callback — breaks custom domains
7. **Billing**: No `/api/billing/plans` endpoint — prices require frontend rebuild
8. **Frontend**: No customer testimonials/social proof on landing page
9. **Frontend**: Admin panel has no pagination on users/audit tables
10. **Frontend**: No skeleton/shimmer loaders — only text-based loading states
11. **Frontend**: Color-only severity indicators — no fallback for colorblind users
12. **Frontend**: `onKeyDown` only on guest password input — some interactive elements lack keyboard support
13. **Frontend**: Tables lack `<th scope="col">` — weak semantic structure
14. **Frontend**: No webhook management UI — no way to view/manage GitHub webhooks
15. **Frontend**: No billing history page — users cannot see past invoices
16. **Infrastructure**: CSP is report-only — not enforced
17. **Infrastructure**: No bundle size analysis — risk of bloated JS
18. **Infrastructure**: All API responses `Cache-Control: no-store` — no edge caching possible
19. **Infrastructure**: `provider_token` flows through worker memory/logs — could leak in Sentry
20. **Infrastructure**: No DR drills or backup restore testing
21. **Infrastructure**: Worker excluded from ESLint entirely
22. **Core**: No pagination on any API response — unbounded result sets
23. **Security**: Guest CHECK constraints missing in existing SQLite databases (applied only to new tables)

---

## 🔵 LOW (Nice to Have Before Launch)

1. `getPlanByPrice` returns space-separated name incompatible with `PLAN_ORDER`
2. `change-plan/route.ts` imports `getAuthUser()` but ignores result (dead code)
3. `integrity.json` has placeholder signature string
4. Supabase SSL enforcement disabled in config (`config.toml`)
5. Runbook uses `SUPABASE_DB_URL` but `.env.example` has `DATABASE_URL` — naming mismatch
6. ESLint config uses deprecated `eslint-config-next` imports (needs flat config migration)
7. No `robots.txt` or `sitemap.xml`
8. No FAQ section on landing page

---

## ✅ What's Ready (Strengths)

### Security
- AES-256-GCM encryption for sensitive tokens (PayPal sessions, guest tokens)
- CSRF protection on all mutation endpoints (header + origin validation)
- Security headers: HSTS, X-Frame-Options, X-Content-Type-Options, COOP/COEP/CORP, Permissions-Policy
- CSP set (report-only), Referrer-Policy, X-XSS-Protection
- Rate limiting per endpoint with alerts
- Gitleaks in CI — secrets scanned on every push
- PBKDF2-SHA512 (100k iterations) + timingSafeEqual for password verification
- Guest access: 3-attempt lockout with 6h cooldown, AES-256-GCM guest cookies, server-side Set-Cookie

### Architecture
- Clean separation: Next.js 16 App Router, server/client components
- Supabase RLS on repositories table
- SHA-256 chained audit log (tamper-evident)
- WAL mode + FK constraints on SQLite
- Runbooks for all critical operations (backup, restore, incident response, secret rotation, audit verify)
- Sentry on all three runtimes (client, server, edge) with PII scrubbing

### UX
- Empty states everywhere — no blank pages
- Loading states on all async operations
- Error states: 404, 403, 429, connection error, auth failure — all handled distinctly
- Toast notification system with auto-dismiss
- Forensic analysis terminal with real-time validation, syntax highlighting
- Guest collaborator flow: GitHub OAuth → password → limited repo view
- Dark forensic evidence modal — polished security UI

### DevOps
- Daily encrypted backups with 30-day retention
- Automated Supabase migrations on push
- Dependabot for weekly dependency updates
- Slack alerts integrated for rate limiting and key events
- Health endpoint checking Supabase connectivity

---

## 📊 Readiness Scorecard

| Dimension | Score | Notes |
|-----------|-------|-------|
| **Security** | 7/10 | Strong foundations (encryption, CSRF, headers). Weak: rate limiter stateless, CSP not enforced |
| **Billing** | 3/10 | 3 blockers. Tier string mismatch, SQLite-only plan gate, broken idempotency |
| **SAST Engine** | 6/10 | Solid detection rules but CLI build untested, no CI self-scan |
| **Frontend UX** | 6/10 | Forensic UI is excellent. Blocked by missing auth page, accessibility, i18n mess |
| **Infrastructure** | 4/10 | No deploy step, no centralized logs, no uptime monitoring, no Supabase fallback |
| **Operations** | 5/10 | Runbooks exist but DR drills untested. Backups in GitHub-only, no S3 offload |
| **Test Coverage** | 2/10 | Only 3 test files. Billing, auth, SAST engine — all untested |
| **Accessibility** | 1/10 | WCAG non-compliant. Zero ARIA, tiny fonts, color-only indicators |

**Overall**: **4/10** — Not market-ready. 3-4 weeks of focused engineering required.

---

## 🗺 Recommended Roadmap

### Week 1-2: Blockers + Billing
- Fix B-1: Normalize PRO QUANTUM tier string
- Fix B-2: Dual-read plan gate (Supabase + SQLite)
- Fix B-3: Webhook idempotency via Supabase
- Fix H-1: Store subscription dates from webhook
- Fix H-2: Unify PayPal API URL with shared function
- Fix H-4: Extend subscription_end on PAYMENT.SALE.COMPLETED
- Fix H-5: Complete account deletion (SQLite cleanup + cookie)

### Week 2-3: Infrastructure + CI/CD
- Fix B-4: Add Vercel deploy step to CI
- Fix B-5: Implement Upstash Redis rate limiter
- Fix H-17: Set up external uptime monitoring (Better Uptime / Checkly)
- Fix H-18: Configure centralized log storage (Logtail / Axiom)
- Fix H-20: Add Supabase circuit breaker / fallback
- Fix H-22: Address npm audit vulnerabilities (remove continue-on-error)
- Fix H-24: Add S3 backup offload

### Week 3-4: Frontend + Core
- Fix B-6: Create `/auth/login` error page
- Fix B-7: Dynamic redirect URL in LandingPage
- Fix B-8: Add ARIA attributes to key components
- Fix H-6: Fix CLI binary build
- Fix H-10: Unify language (decide English or Spanish) or add i18n
- Fix H-12: Remove hardcoded developer info
- Fix H-14: Increase minimum font sizes
- Fix H-16: Create settings/profile page

### Ongoing
- Write tests: billing lifecycle, plan gates, webhook processing, SAST rules
- Fix H-18: Worker CORS restriction
- Fix H-7: Add CI self-scan step
- Monitor CSP violation reports → enforce CSP
- Add bundle analysis to CI
- Schedule monthly DR drills

---

## 🚀 Verdict

**Sentinel Cloud should NOT launch as-is.** The 8 blockers would cause:
- Paying customers unable to access features (B-1, B-2)
- Duplicate billing state changes (B-3)
- Product unreachable (B-4, B-6, B-7)
- Security theater (B-5, B-8)

After the 3-4 week roadmap above, re-score to 7/10 and launch with a "Early Access" / beta label while addressing the HIGH items post-launch.

**Competitive advantage**: The forensic terminal, kill chain builder, and evidence modal with attack topology graphs are genuinely differentiated. No other OSS/indie SAST tool provides this level of UX for security findings.

**Biggest risk**: The SAST engine accuracy is unknown — no tests, no CI self-scan, no benchmark against known vulnerabilities. If false positive rate is high, churn will be too.
