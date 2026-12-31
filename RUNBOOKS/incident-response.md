# Incident Response Runbook

## Triage Steps
1. **Identify scope**: Which service is affected? (API, Web, Auth, Billing)
2. **Check health**: `GET /api/health` — is the service alive?
3. **Check audit logs**: `/api/admin/audit` — any suspicious events?
4. **Check Sentry**: Any new errors or spikes?
5. **Check rate limits**: Are we being scraped or attacked?
6. **Rotate if compromised**: See [rotate-secrets.md](./rotate-secrets.md)

## Severity Levels
| Level | Response Time | Example |
|---|---|---|
| CRITICAL | Immediate | Auth bypass, data leak, service down |
| HIGH | 1 hour | Rate limit bypass, webhook replay |
| MEDIUM | 24 hours | Brute force attempt, spam |
| LOW | 72 hours | Minor config issue |

## Playbooks

### Auth Bypass
1. Revoke Supabase service_role key immediately
2. Deploy fix (add missing auth check)
3. Rotate all secrets
4. Review audit logs for unauthorized access
5. Notify affected users

### Data Breach
1. Isolate the affected service
2. Rotate ALL secrets (service_role, PayPal, encryption key)
3. Restore database from last clean backup
4. Run `verifyAuditChain()` to check for tampering
5. Report to authorities if PII was exposed

### Service Down
1. Check Vercel deployment status
2. Check Supabase status page
3. Check `/api/health`
4. Rollback last deploy if recent change
5. Contact support if platform issue
