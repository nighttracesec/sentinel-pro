# Security Policy

## Supported Versions

Only the latest production release (deployed from `master` branch) receives security updates.

| Version | Supported          |
| ------- | ------------------ |
| latest  | :white_check_mark: |
| < latest| :x:                |

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities.**

Please report security issues via one of the following channels:

1. **GitHub Security Advisories**: https://github.com/javier20dev25/sentinel-cloud/security/advisories/new
2. **Email**: sleytherjavier2025@gmail.com

You should receive an acknowledgment within 48 hours. If you don't, please follow up.

### What to include

- Type of vulnerability
- Steps to reproduce (PoC preferred, but minimal reproduction is fine)
- Affected version(s)
- Impact description
- Suggested fix (if available)

### Response timeline

- **Acknowledgment**: within 48 hours
- **Triage**: within 5 business days
- **Fix for CRITICAL/HIGH**: within 7 days
- **Fix for MEDIUM**: within 30 days
- **Fix for LOW**: next release cycle

---

## Security Measures

### Web Application Firewall (WAF)
Sentinel Cloud implements a layered WAF that inspects all API traffic for:
- **SQL injection** (UNION, OR/AND patterns, time-based, stacked queries)
- **Cross-Site Scripting (XSS)** (script tags, event handlers, javascript: URIs, eval)
- **Path traversal** (../, %2e%2e/, encoded variants)
- **Command injection** (shell metacharacters with system commands)
- **Server-Side Request Forgery (SSRF)** (internal IP ranges, cloud metadata endpoints)
- **Malicious User-Agents** (Burp Suite, sqlmap, nikto, OpenVAS, nmap, Metasploit, and 30+ other tools)

### IP Reputation & Graduated Blocking
Repeated violations trigger increasingly severe IP blocks:
1. **First violation**: 5-minute block
2. **Second violation**: 30-minute block
3. **Third+ violations**: 24-hour block
4. **10+ violations**: permanent block (requires manual review)

### Rate Limiting
Per-endpoint rate limits enforced via Upstash Redis (with in-memory fallback):
- Auth endpoints: 10 req/min
- Billing endpoints: 10 req/min
- Forensics analysis: 10 req/min
- Repository operations: 20 req/min
- Admin operations: 20 req/min
- General API: 60 req/min

### HTTP Security Headers
- `Strict-Transport-Security`: 2 years, include subdomains, preload
- `X-Frame-Options`: DENY
- `X-Content-Type-Options`: nosniff
- `X-XSS-Protection`: 1; mode=block
- `Referrer-Policy`: strict-origin-when-cross-origin
- `Permissions-Policy`: restricted to none
- `Cross-Origin-Opener-Policy`: same-origin
- `Cross-Origin-Embedder-Policy`: require-corp
- `Cross-Origin-Resource-Policy`: same-origin

### Content Security Policy
Enforced CSP restricts resources to:
- Scripts: self + Vercel + Supabase (no eval)
- Styles: self + inline
- Connections: self + Supabase + PayPal APIs
- Frames: PayPal only
- Objects: none
- Base URIs: self
- Form actions: self
- Frame ancestors: none

### CSRF Protection
- Custom `X-Sentinel-CSRF` header required for all mutating requests
- Origin/Referer header validation
- Preflight CORS enforcement

### Authentication & Authorization
- GitHub OAuth (primary) via Supabase
- PayPal OAuth (secondary)
- Guest access via AES-256-GCM encrypted tokens
- Row-Level Security (RLS) on all Supabase tables
- Service-role-only access for admin operations

### Session Management
- httpOnly, Secure, SameSite=Strict cookies
- No persistent sessions for guest users
- Idle timeout enforcement
- Guest collaborator: 3-attempt lockout on password

### Data Protection
- AES-256-GCM encryption for sensitive tokens
- AES-256-CBC for backup encryption
- Data retention enforced per plan (PRO: 30d, PRO_QUANTUM: 180d)
- Automated purging of expired data via daily cron

### Monitoring & Alerting
- Sentry error tracking
- Slack alerts for security events (rate limit hits, WAF blocks, auth anomalies)
- Daily automated backup (30-day retention on GitHub)
- Audit log chain with tamper-evident hashing

---

## Incident Response Plan

### Detection
- Automated monitoring via Sentry and Slack alerts
- Rate limit violations trigger alerts
- WAF blocks trigger alerts with full payload metadata
- Anomalous auth patterns trigger alerts

### Triage (within 15 minutes)
1. Confirm the alert is not a false positive
2. Determine affected systems and data
3. Classify severity (CRITICAL / HIGH / MEDIUM / LOW)
4. Engage on-call engineer via Slack

### Containment
1. **For active attacks**: WAF rules auto-block repeat offenders
2. **For compromised credentials**: Revoke session, force re-auth, rotate affected secrets
3. **For data breaches**: Isolate affected database, rotate all secrets
4. Rate limiting automatically throttles abusive traffic

### Eradication
1. Identify root cause
2. Deploy targeted fix
3. Verify WAF rules caught or would have caught the vector
4. Add new WAF signatures if needed

### Recovery
1. Restore from last clean backup if data was corrupted
2. Verify all services operational
3. Monitor for recurrence over next 72 hours

### Post-Mortem
1. Document timeline and impact
2. Identify process failures
3. Implement preventive measures
4. Update runbooks

---

## Security.txt
This project publishes a `security.txt` file at:
https://sentinel-psi-nine.vercel.app/.well-known/security.txt
