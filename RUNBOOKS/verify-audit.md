# Audit Chain Verification

Run monthly to verify the cryptographic integrity of the audit trail.

## Verification via API
```bash
curl -X GET https://sentinel-psi-nine.vercel.app/api/admin/audit/verify \
  -H "Authorization: Bearer <session>"
```

## What It Checks
1. Each entry's `integrity_hash` matches its content
2. Each entry's `previous_hash` matches the previous entry's `integrity_hash`
3. Genesis block has `previous_hash = 'GENESIS_BLOCK'`

## If Tampering Detected
1. Identify the broken link via the `brokenAt` field
2. Determine when the tampering occurred (timestamps)
3. Restore from backup before the tampering date
4. Rotate all secrets
5. Investigate how the attacker gained write access
