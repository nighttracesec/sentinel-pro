# Sentinel Pro

Local-first Sentinel security dashboard and scan orchestrator. Runs the Sentinel local experience (dashboard + scan workflows + CLI) on your machine, with optional connection to Sentinel Cloud.

> Sentinel Pro is the local/public edition. It does **not** include Sentinel Cloud's full hosted multi-tenant engine or cloud-only infrastructure. Use Sentinel Cloud for the hosted full-engine SaaS.

## What it includes

- Local web dashboard (Next.js) for scans, repositories, findings, and history
- Sentinel CLI (local SAST / verification commands) via `sentinel scan ...`
- Local scan orchestration and evidence views
- Optional Cloud connection (API token) for Cloud-backed features when configured
- Integration surfaces for Oracle / Audit workflows when those modules are configured locally

## Not included (Cloud-only)

- Hosted full Sentinel Cloud engine and multi-tenant SaaS backend
- Cloud billing/subscription enforcement infrastructure
- Managed cloud worker fleet / hosted production runtime
- Cloud-only operational controls and admin infrastructure

## Requirements

- Node.js 20+
- npm
- Git
- GitHub CLI (`gh`) recommended for GitHub-auth flows used by some local flows

## Install

```bash
git clone https://github.com/nighttracesec/sentinel-pro.git
cd sentinel-pro
npm install
```

## Run (one command)

```bash
npm run build
npm link
sentinel
```

`sentinel` starts the local Sentinel Pro dashboard (builds on first run when needed).

Useful commands:

```bash
sentinel            # start local dashboard (default http://localhost:3000)
sentinel dev        # dev mode
sentinel build      # production build
sentinel scan .     # run local CLI/SAST scan commands
sentinel --help
```

If you do not want a global command, run directly:

```bash
npm run start
# or
node bin/sentinel.js
```

## Environment (optional)

Create `.env.local` only if you need cloud/local integrations:

```env
# Optional: connect to Sentinel Cloud
SENTINEL_CLOUD_URL=https://your-sentinel-cloud-domain
SENTINEL_CLOUD_API_TOKEN=your_token

# Optional: Supabase (only for cloud-connected/local dev setups that require it)
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_ANON_KEY=
```

## Oracle / GitHub permissions / Tailscale notes

Sentinel Oracle integration (when used) can require local configuration for GitHub access and merge-authorization workflows:

- GitHub credentials (PAT or GitHub App: App ID, Installation ID, private key)
- Webhook/authorization settings depending on your workflow
- Local config directory (default Oracle config: `~/.sentinel-oracle/`)

If you expose Oracle remotely, use a secure private network (e.g. Tailscale). Oracle supports Tailscale-aware bind/origin detection in its own module config. Do **not** expose local admin/auth endpoints publicly without proper auth and network controls.

Sentinel Pro local dashboard binds to localhost by default when started via `sentinel`/Next start; review any custom host/port settings before exposing it.

## Security

- Never commit `.env`, tokens, or private keys.
- API tokens are shown once at creation (cloud side).
- Use least-privilege GitHub credentials for Oracle/Audit integrations.

## Development

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

## License

See [LICENSE](./LICENSE).
