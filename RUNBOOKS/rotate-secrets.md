# Secrets Rotation

## When to Rotate
- After a suspected compromise
- Every 90 days (quarterly)
- After an employee leaves the team

## What to Rotate
| Secret | Where to Update |
|---|---|
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase Dashboard → Project Settings → API |
| `PAYPAL_CLIENT_SECRET` | PayPal Developer Dashboard |
| `SENTINEL_ENCRYPTION_KEY` | Generate new, update Vercel + GitHub Secrets |
| `PAYPAL_WEBHOOK_ID` | PayPal Developer Dashboard → Webhooks |
| `CRON_SECRET` | Generate new, update Vercel + GitHub Secrets |
| `BACKUP_ENCRYPTION_KEY` | Generate new, update GitHub Secrets only |

## Encryption Key Rotation
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```
Update Vercel env var. Old encrypted sessions will fail — users re-authenticate.
