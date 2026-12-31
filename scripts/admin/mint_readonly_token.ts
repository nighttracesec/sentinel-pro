/**
 * Mint a read-only admin JWT for the /cloud skill.
 *
 * Issues an HS256 JWT whose `role` claim is `sentinel_readonly` (created by
 * supabase/migrations/20260805000000_create_readonly_admin_role.sql). The token
 * only carries SELECT power on the public schema — safe to hand to the agent as
 * SUPABASE_READONLY_KEY instead of SUPABASE_SERVICE_ROLE_KEY.
 *
 * Requires env: SUPABASE_URL, SUPABASE_JWT_SECRET (never the service role key).
 *
 * Run:  npx tsx scripts/admin/mint_readonly_token.ts
 */

import * as crypto from 'crypto'

const ROLE = 'sentinel_readonly'
const ISS = 'supabase'

function b64url(input: Buffer): string {
  return input.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_')
}

function sign(payload: string, secret: string): string {
  return b64url(crypto.createHmac('sha256', secret).update(payload).digest())
}

function main() {
  const url = process.env.SUPABASE_URL
  const secret = process.env.SUPABASE_JWT_SECRET

  if (!url || !secret) {
    console.error('Missing env: SUPABASE_URL and SUPABASE_JWT_SECRET are required (JWT secret, NOT the service role key).')
    process.exit(1)
  }
  if (secret.length < 24) {
    console.error('SUPABASE_JWT_SECRET looks too short to be the project JWT secret; aborting.')
    process.exit(1)
  }

  const now = Math.floor(Date.now() / 1000)
  const header = b64url(Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })))
  const body = b64url(Buffer.from(JSON.stringify({ iss: ISS, role: ROLE, iat: now, exp: now + 86400, sub: 'sentinel-readonly-admin' })))
  const unsigned = `${header}.${body}`
  const token = `${unsigned}.${sign(unsigned, secret)}`

  console.log(`Minted read-only admin JWT (role=${ROLE}, expires in 24h).`)
  console.log('SUPABASE_READONLY_KEY=' + token)
  console.log('SUPABASE_READONLY_URL=' + url)
  console.log('')
  console.log('Set these as Railway variables (re-mint after rotation):')
  console.log('  railway variables -k SUPABASE_READONLY_KEY -s "PASSWORD=<token>"')
}

main()
