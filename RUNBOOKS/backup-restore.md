# Backup & Restore

## Automated Backups
Backups run daily via `.github/workflows/backup.yml`:
- Full Supabase schema + data dump
- Stored as encrypted GitHub Actions artifact
- Retention: 30 days

## Manual Restore
```bash
# Download the latest artifact from GitHub Actions
# Then decrypt and restore:
openssl enc -aes-256-cbc -d -in backup.sql.enc -out backup.sql -pass pass:"<key>" -pbkdf2
psql "$SUPABASE_DB_URL" < backup.sql
```
