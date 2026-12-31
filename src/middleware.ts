/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { type NextRequest, NextResponse } from 'next/server'
import { createServerClient } from '@supabase/ssr'
import { sendAlert } from '@/lib/notifier'
import { Ratelimit } from '@upstash/ratelimit'
import { Redis } from '@upstash/redis'
import { wafCheck } from '@/lib/waf'
import { checkIpBlock, recordIpViolation } from '@/lib/ip-block'
import { checkBruteForce, recordFailedAttempt, resetAttempts } from '@/lib/brute-force'
// import { logSecurityEvent } from '@/lib/audit-log'

const SECURITY_HEADERS: Record<string, string> = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-XSS-Protection': '1; mode=block',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
}

const ALLOWED_ORIGINS = [
  'https://sentinel-psi-nine.vercel.app',
  'http://localhost:3000',
  'http://localhost:3001',
]

const MAX_REQUEST_URL_BYTES = 8_000

function getClientIdentifier(request: NextRequest): string {
  return request.headers.get('x-vercel-forwarded-for')
    || request.headers.get('x-real-ip')
    || request.headers.get('cf-connecting-ip')
    || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
    || 'anonymous'
}

function generateRequestId(): string {
  return crypto.randomUUID()
}

const AUTH_PATHS = ['/api/auth', '/api/account']

function getCorsHeaders(origin: string | null): Record<string, string> {
  const isAllowed = origin && ALLOWED_ORIGINS.includes(origin)
  const headers: Record<string, string> = {
    'Access-Control-Allow-Origin': isAllowed ? origin : 'null',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With, X-Sentinel-CSRF',
    'Access-Control-Max-Age': '86400',
  }
  if (isAllowed) {
    headers['Access-Control-Allow-Credentials'] = 'true'
  }
  return headers
}

// ══════════════════════════════════════════════════════════════
// CSP — enforced
// ══════════════════════════════════════════════════════════════
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://*.vercel.app https://*.supabase.co",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://*.vercel.app https://*.githubusercontent.com https://*.paypal.com",
  "connect-src 'self' https://*.supabase.co wss://*.supabase.co https://*.paypal.com https://api-m.paypal.com https://api.github.com",
  "frame-src https://*.paypal.com",
  "font-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ')

// ══════════════════════════════════════════════════════════════
// RATE LIMITER — Upstash Redis with in-memory fallback
// ══════════════════════════════════════════════════════════════

let redisRatelimit: Ratelimit | null = null
const UPSTASH_URL = process.env.UPSTASH_REDIS_REST_URL
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN
if (UPSTASH_URL && UPSTASH_TOKEN) {
  try {
    redisRatelimit = new Ratelimit({
      redis: Redis.fromEnv(),
      limiter: Ratelimit.slidingWindow(60, '1 m'),
      analytics: true,
      prefix: '@upstash/ratelimit',
    })
  } catch {
    // Redis unavailable — falling back to in-memory
  }
}

const RATE_LIMITS: Record<string, { maxRequests: number; windowMs: number }> = {
  '/api/forensics': { maxRequests: 10, windowMs: 60_000 },
  '/api/webhooks':  { maxRequests: 30, windowMs: 60_000 },
  '/api/billing':   { maxRequests: 10, windowMs: 60_000 },
  '/api/repos':     { maxRequests: 20, windowMs: 60_000 },
  '/api/admin':     { maxRequests: 20, windowMs: 60_000 },
  '/api/auth':      { maxRequests: 10, windowMs: 60_000 },
  '/api/account':   { maxRequests: 5, windowMs: 60_000 },
  '/api/access':    { maxRequests: 30, windowMs: 60_000 },
  '/api':           { maxRequests: 60, windowMs: 60_000 },
}

function getRateLimit(pathname: string): { maxRequests: number; windowMs: number } {
  for (const [prefix, limit] of Object.entries(RATE_LIMITS)) {
    if (pathname.startsWith(prefix)) return limit
  }
  return { maxRequests: 120, windowMs: 60_000 }
}

const MAX_RATE_LIMIT_ENTRIES = 10_000
const rateLimitMap = new Map<string, { count: number; resetTime: number }>()

async function checkRateLimit(identifier: string, pathname: string): Promise<{ allowed: boolean; remaining: number; resetIn: number }> {
  if (redisRatelimit) {
    try {
      const { success, remaining, reset } = await redisRatelimit.limit(identifier)
      return { allowed: success, remaining, resetIn: reset }
    } catch {
      // fall through to in-memory
    }
  }

  const { maxRequests, windowMs } = getRateLimit(pathname)
  const now = Date.now()

  if (rateLimitMap.size > MAX_RATE_LIMIT_ENTRIES * 0.9) {
    for (const [key, value] of rateLimitMap.entries()) {
      if (now > value.resetTime) rateLimitMap.delete(key)
      if (rateLimitMap.size < MAX_RATE_LIMIT_ENTRIES * 0.7) break
    }
  }

  if (rateLimitMap.size >= MAX_RATE_LIMIT_ENTRIES) {
    const oldestKey = rateLimitMap.keys().next().value
    if (oldestKey) rateLimitMap.delete(oldestKey)
  }

  const entry = rateLimitMap.get(identifier)
  if (!entry || now > entry.resetTime) {
    rateLimitMap.set(identifier, { count: 1, resetTime: now + windowMs })
    return { allowed: true, remaining: maxRequests - 1, resetIn: windowMs }
  }

  entry.count++
  const remaining = Math.max(0, maxRequests - entry.count)

  if (entry.count > maxRequests) {
    return { allowed: false, remaining: 0, resetIn: entry.resetTime - now }
  }

  return { allowed: true, remaining, resetIn: entry.resetTime - now }
}

// ══════════════════════════════════════════════════════════════
// MAIN MIDDLEWARE
// ══════════════════════════════════════════════════════════════
export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl
  const origin = request.headers.get('origin')
  const identifier = getClientIdentifier(request)
  const requestId = generateRequestId()

  // ── Guard: max URL length ──
  if (request.nextUrl.href.length > MAX_REQUEST_URL_BYTES) {
    return new NextResponse(null, { status: 414 })
  }

  // ── OPTIONS preflight ──
  if (request.method === 'OPTIONS') {
    const isAllowed = origin && ALLOWED_ORIGINS.includes(origin)
    if (origin && !isAllowed) {
      return new NextResponse(null, { status: 403 })
    }
    return new NextResponse(null, {
      status: 204,
      headers: { ...getCorsHeaders(origin), 'X-Request-Id': requestId },
    })
  }

  // ── Brute-force check on auth routes ──
  const isAuthRoute = AUTH_PATHS.some(p => pathname.startsWith(p))
  if (isAuthRoute) {
    const bf = checkBruteForce(identifier)
    if (!bf.allowed) {
      console.warn('BRUTE_FORCE_LOCKOUT', identifier, 'warning', { retryAfterMs: bf.retryAfterMs, pathname })
      return NextResponse.json(
        { error: 'Too many attempts. Try again later.', retryAfterMs: bf.retryAfterMs },
        {
          status: 429,
          headers: {
            'Retry-After': String(Math.ceil((bf.retryAfterMs || 0) / 1000)),
            'X-Request-Id': requestId,
            ...SECURITY_HEADERS,
          },
        }
      )
    }
    if (bf.delayMs > 0) {
      // Progressive delay — actual enforcement for auth endpoints
      await new Promise(r => setTimeout(r, bf.delayMs))
    }
  }

  // ── WAF checks for all API requests ──
  const isApiOrGuest = pathname.startsWith('/api') || pathname.startsWith('/guest')
  const isStaticOrNext = pathname.startsWith('/_next') || pathname.startsWith('/favicon')

  if (isApiOrGuest && !isStaticOrNext) {
    // IP block check
    const ipStatus = await checkIpBlock(identifier)
    if (ipStatus.blocked) {
      console.warn(`[IP-BLOCK] Blocked ${identifier} — ${ipStatus.remainingMs}ms remaining, ${ipStatus.violations} violations`)
      console.warn('IP_BLOCK', identifier, 'warning', { remainingMs: ipStatus.remainingMs, violations: ipStatus.violations, pathname, requestId })
      return NextResponse.json(
        { error: 'Access denied', retryAfterMs: ipStatus.remainingMs },
        {
          status: 403,
          headers: {
            'Retry-After': String(Math.ceil((ipStatus.remainingMs || 0) / 1000)),
            'X-Request-Id': requestId,
            ...getCorsHeaders(origin),
            ...SECURITY_HEADERS,
          },
        }
      )
    }

    // WAF check
    const wafResult = await wafCheck(request, identifier)
    if (wafResult) {
      recordIpViolation(identifier, wafResult.reason || 'WAF block').catch(() => {})
      console.warn('WAF_BLOCK', identifier, 'warning', { category: wafResult.category, reason: wafResult.reason, pathname, requestId })
      return NextResponse.json(
        { error: 'Bad request' },
        {
          status: 400,
          headers: {
            'X-Request-Id': requestId,
            ...getCorsHeaders(origin),
            ...SECURITY_HEADERS,
            'X-Waf-Blocked': wafResult.category || 'true',
          },
        }
      )
    }
  }

  // ── Rate limiting for API ──
  const isAllowlisted = pathname.startsWith('/api/cron') || pathname.startsWith('/api/health')

  if (pathname.startsWith('/api') && !isAllowlisted) {
    const { allowed, remaining, resetIn } = await checkRateLimit(identifier, pathname)

    if (!allowed) {
      recordIpViolation(identifier, `Rate limit exceeded on ${pathname}`).catch(() => {})
      console.warn(`[RATE-LIMIT] Exceeded: ${identifier} on ${pathname}`)
      sendAlert({ severity: 'warning', title: 'Rate limit exceeded', message: `${identifier} hit rate limit on ${pathname}`, metadata: { remaining, resetIn, pathname, identifier, requestId } }).catch(() => {})
      console.warn('RATE_LIMIT_EXCEEDED', identifier, 'warning', { remaining, resetIn, pathname, requestId })
      return NextResponse.json(
        { error: 'Rate limit exceeded. Please try again later.', retryAfterMs: resetIn },
        {
          status: 429,
          headers: {
            'Retry-After': String(Math.ceil(resetIn / 1000)),
            'X-RateLimit-Remaining': '0',
            'X-Request-Id': requestId,
            ...getCorsHeaders(origin),
            ...SECURITY_HEADERS,
          },
        }
      )
    }

    const response = NextResponse.next({ request })
    response.headers.set('X-RateLimit-Remaining', String(remaining))
    response.headers.set('X-Request-Id', requestId)
    response.headers.set('Cache-Control', 'no-store, private, max-age=0')
    response.headers.set('Content-Security-Policy', CSP)
    response.headers.set('Cross-Origin-Opener-Policy', 'same-origin')
    response.headers.set('Cross-Origin-Embedder-Policy', 'require-corp')
    response.headers.set('Cross-Origin-Resource-Policy', 'same-origin')

    for (const [key, value] of Object.entries(getCorsHeaders(origin))) {
      response.headers.set(key, value)
    }
    for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
      response.headers.set(key, value)
    }

    return response
  }

  // ── Non-API routes: auth + guest ──
  let supabaseResponse = NextResponse.next({ request })

  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL
  const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY

  if (supabaseUrl && supabaseKey) {
    const supabase = createServerClient(supabaseUrl, supabaseKey, {
      cookies: {
        getAll() { return request.cookies.getAll() },
        setAll(cookiesToSet) {
          cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value))
          supabaseResponse = NextResponse.next({ request })
          cookiesToSet.forEach(({ name, value, options }) =>
            supabaseResponse.cookies.set(name, value, options)
          )
        },
      },
    })
    await supabase.auth.getUser()
  }

  // Guest route protection
  const GUEST_ALLOWED_PATHS = ['/guest', '/api/access', '/api/auth', '/auth/callback']
  const guestToken = request.cookies.get('guest_token')?.value || request.cookies.get('__Host-guest_token')?.value

  if (guestToken) {
    const isAllowed = GUEST_ALLOWED_PATHS.some(p => pathname.startsWith(p))
    if (!isAllowed) {
      if (pathname.startsWith('/api')) {
        return NextResponse.json(
          { error: 'Acceso restringido: solo vista compartida' },
          { status: 403, headers: { 'X-Request-Id': requestId } }
        )
      }
      const guestUrl = new URL('/guest', request.url)
      return NextResponse.redirect(guestUrl)
    }
  }

  // Reset brute-force counter on successful auth (login, callback)
  if (isAuthRoute && request.method === 'POST') {
    resetAttempts(identifier)
    console.warn('AUTH_SUCCESS', identifier, 'info', { pathname, requestId })
  }

  supabaseResponse.headers.set('X-Request-Id', requestId)
  supabaseResponse.headers.set('Cache-Control', 'no-store, private, max-age=0')
  supabaseResponse.headers.set('Content-Security-Policy', CSP)
  supabaseResponse.headers.set('Cross-Origin-Opener-Policy', 'same-origin')
  supabaseResponse.headers.set('Cross-Origin-Embedder-Policy', 'require-corp')
  supabaseResponse.headers.set('Cross-Origin-Resource-Policy', 'same-origin')

  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    supabaseResponse.headers.set(key, value)
  }

  return supabaseResponse
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)',
  ],
}
