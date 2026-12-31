# Uptime Monitoring

## Recommended Service
Use **Better Uptime** or **Checkly** for external uptime monitoring.

## Monitors to Create

| Monitor | URL | Frequency | Expected Response Time |
|---|---|---|---|
| Main Page | `https://sentinel-psi-nine.vercel.app` | 5 min | < 2000ms |
| Health API | `https://sentinel-psi-nine.vercel.app/api/health` | 1 min | < 500ms |
| Auth Status | `https://sentinel-psi-nine.vercel.app/api/auth/status` | 1 min | < 1000ms |

## Alert Channels
- **Slack** — Use existing Slack webhook (configured in project settings)
- **Email** — Notify on-call engineer if Slack alert not acknowledged within 5 min

## Setup Steps
1. Sign up at [Better Uptime](https://betteruptime.com) or [Checkly](https://checklyhq.com)
2. Create three monitors matching the table above
3. Configure the Slack integration via the existing webhook URL
4. Set alert escalation: Slack immediate → email after 5 min
5. Enable status page at `status.sentinel.dev` (optional)

## Expected Responses
- **Health API**: `{"status":"healthy","timestamp":"..."}` with HTTP 200
- **Auth Status**: `{"authenticated":false}` or similar JSON with HTTP 200
- **Main Page**: HTML with HTTP 200

## Graceful Degradation
The `/api/health` endpoint checks both Supabase and local SQLite. If one is down, the endpoint returns `status: degraded` with HTTP 503, but the app continues to function with the remaining backend.
