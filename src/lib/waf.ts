import { type NextRequest } from 'next/server'
import { sendAlert } from './notifier'

// Manual homoglyph mapping (script confusables commonly used in XSS/SQLi evasion)
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', // Cyrillic а → a
  '\u0435': 'e', // Cyrillic е → e
  '\u043E': 'o', // Cyrillic о → o
  '\u0456': 'i', // Cyrillic і → i
  '\u0441': 'c', // Cyrillic с → c
  '\u0440': 'p', // Cyrillic р → p
  '\u0445': 'x', // Cyrillic х → x
  '\u0455': 's', // Cyrillic ѕ → s
  '\u03BF': 'o', // Greek ο → o
}

// ── Normalization ──
export function normalizeInput(input: string): string {
  let once: string
  try {
    once = decodeURIComponent(input)
  } catch {
    once = input
  }

  let twice: string
  try {
    twice = decodeURIComponent(once)
  } catch {
    twice = once
  }

  let result: string
  if (twice !== once) {
    result = twice
  } else {
    result = once
  }

  result = result.normalize('NFKC')

  result = result.replace(/\0/g, '')

  const homoglyphChars = Object.keys(HOMOGLYPH_MAP).join('')
  result = result.replace(new RegExp(`[${homoglyphChars}]`, 'g'), ch => HOMOGLYPH_MAP[ch] || ch)

  result = result.toLowerCase()

  return result
}

// ── User-Agent patterns: whitelist-first ──
const ALLOWED_UA_PATTERNS: RegExp[] = [
  /^Mozilla\/[\d.]+\s*\(/,
  /\bChrome\//i,
  /\bFirefox\//i,
  /\bSafari\//i,
  /\bEdge\//i,
  /\bOpera\//i,
  /\bMSIE\s/i,
  /\bTrident\//i,
  /\bGooglebot/i,
  /\bgoogle-cloud-functions/i,
  /\bGoogle-Apps-Script/i,
  /\bingbot/i,
  /\bslackbot/i,
  /\bSlack-?SecurityResearch/i,
  /\bgithub-camo/i,
  /\bgithub\.com/i,
  /\bdiscordbot/i,
  /\btelegrambot/i,
  /\btwitterbot/i,
  /\bfacebookexternalhit/i,
  /\blinkedinbot/i,
  /\bcurl\/[89]/i,
  /\bcurl\/\d{2}/i,
  /\bWget\//i,
  /\bnode-fetch\//i,
  /\bnode\//i,
  /\bDeno\//i,
  /\bbot\b/i,
  /\bspider\b/i,
  /\bcrawler\b/i,
  /\baxios\//i,
  /\bfetch\b/i,
  /\bx\-requested\-with/i,
  /\bPostmanRuntime/i,
  /\bThunder\s*Client/i,
  /\bInsomnia/i,
  /\bJava\/[\d._]+/i,
  /\bpython-requests/i,
  /\bpython-httpx/i,
  /\bpython\/[\d.]+/i,
  /\bgo-http-client/i,
  /\bnginx/i,
  /\bAmazon\s*CloudFront/i,
  /\bCloudflare/i,
  /\bFastly/i,
  /\bAkamai/i,
  /\bBun\//i,
  /\bHTTPie/i,
]

const MALICIOUS_UA_PATTERNS: RegExp[] = [
  /\bburp\s*suit/i,
  /\bsqlmap/i,
  /\bnikto/i,
  /\bnmap/i,
  /\bmetasploit/i,
  /\bnessus/i,
  /\bopenvas/i,
  /\bwpscan/i,
  /\bacunetix/i,
  /\bnetsparker/i,
  /\bgobuster/i,
  /\bdirbuster/i,
  /\bwfuzz/i,
  /\bffuf/i,
  /\bhydra/i,
  /\bmedusa/i,
  /\bw3af/i,
  /\bzap\b/i,
  /\bghosteye/i,
  /\bwebinspect/i,
  /\bappscan/i,
  /\bparos/i,
  /\bgrendel/i,
  /\bhavij/i,
  /\bfaraday/i,
  /\bja3/i,
  /\bdotdotpwn/i,
  /\bhttpclient/i,
]

// ── SQL injection patterns (50+) ──
const SQLI_PATTERNS: RegExp[] = [
  // Tautologies
  /'\s*\bOR\b\s*1\s*=\s*1/i,
  /'\s*\bOR\s*'\s*'\s*=\s*'/i,
  /'\s*\bOR\s*'\s*\w\s*'\s*=\s*'\s*\w/i,
  /"\s*\bOR\b\s*1\s*=\s*1/i,
  /\bOR\b\s+1\s*=\s*1\s*--/i,
  /\bOR\b\s+'1'\s*=\s*'1'/i,
  /\bOR\b\s+"1"\s*=\s*"1"/i,
  /\bOR\b\s+\d+\s*=\s*\d+/i,
  /\bAND\b\s+\d+\s*=\s*\d+/i,
  // Boolean-based blind
  /'\s*\bAND\b\s*1\s*=\s*1\s*--/i,
  /'\s*\bAND\b\s*1\s*=\s*2\s*--/i,
  /'\s*\bAND\s*'\s*'\s*=\s*'/i,
  /1'\s*\bAND\s*'1'\s*=\s*'1/i,
  /'\s*\bOR\s*'\s*\w\s*'\s*>\s*'/i,
  /\bOR\b\s+\d+\s*>\s*\d+/i,
  /\bAND\b\s+\d+\s*>\s*\d+/i,
  // Time-based
  /\bWAITFOR\b\s+\bDELAY\b/i,
  /\bSLEEP\b\s*\(/i,
  /\bPG_SLEEP\b\s*\(/i,
  /\bBENCHMARK\b\s*\(/i,
  /DBMS_LOCK\.SLEEP/i,
  /\bSYS\b\.\bEXEC\b/i,
  // UNION-based
  /\bUNION\b\s+\bALL\b\s+\bSELECT\b/i,
  /\bUNION\b\s+\bSELECT\b/i,
  /\bUNION\b\s*\(/i,
  /\bUNION\b\s+\bALL\s*\(/i,
  // Error-based
  /\bCONVERT\s*\(/i,
  /\bCAST\s*\(/i,
  /\bXP_CMDSHELL\b/i,
  /\bUTL_HTTP\b/i,
  /\bDBMS_METADATA\.GET_DDL\b/i,
  /\bDBMS_XMLGEN/i,
  /\bXMLTYPE\b/i,
  // DDL/DML
  /\bDROP\b\s+\bTABLE\b/i,
  /\bDROP\b\s+\bDATABASE\b/i,
  /\bDROP\b\s+\bSCHEMA\b/i,
  /\bDROP\b\s+\bVIEW\b/i,
  /\bDELETE\b\s+\bFROM\b/i,
  /\bINSERT\b\s+\bINTO\b/i,
  /\bALTER\b\s+\bTABLE\b/i,
  /\bALTER\b\s+\bDATABASE\b/i,
  /\bCREATE\b\s+\bTABLE\b/i,
  /\bCREATE\b\s+\bDATABASE\b/i,
  /\bTRUNCATE\b\s+\bTABLE\b/i,
  /\bEXEC\b\s*\(/i,
  /\bEXECUTE\b\s*\(/i,
  /\bEXEC\s+/i,
  // Comment-based
  /'\s*--\s*$/mi,
  /'\s*#/i,
  /\/\*.*\*\//i,
  /;\s*$/mi,
  // Stacked queries
  /';\s*\bDROP\b/i,
  /';\s*\bSELECT\b/i,
  /';\s*\bINSERT\b/i,
  /';\s*\bDELETE\b/i,
  /';\s*\bALTER\b/i,
  /';\s*\bUPDATE\b/i,
  // Information gathering
  /@@version/i,
  /\bINFORMATION_SCHEMA\b/i,
  /\bTABLE_NAME\b.*\bFROM\b/i,
  /\bCOLUMN_NAME\b.*\bFROM\b/i,
  /\bSYS\.\b/i,
  /\bINTO\s+OUTFILE\b/i,
  /\bINTO\s+DUMPFILE\b/i,
  /\bLOAD_FILE\s*\(/i,
  /\bCHAR\s*\(\d+/i,
  /\bCONCAT\s*\(.*0x/i,
  // OR/AND 1=1 variants
  /['"]\s*\bOR\b[^=]*=\s*['"]/i,
  /\bOR\b\s+'a'\s*=\s*'a'/i,
  /\bOR\b\s+'x'\s*=\s*'x'/i,
]

// ── XSS patterns (30+) ──
const XSS_PATTERNS: RegExp[] = [
  // Script tags
  /<script[\s>]/i,
  /<\/script>/i,
  /<script\b[^>]*>/i,
  // Event handlers
  /\bonerror\s*=/i,
  /\bonload\s*=/i,
  /\bonclick\s*=/i,
  /\bonmouseover\s*=/i,
  /\bonfocus\s*=/i,
  /\bonblur\s*=/i,
  /\bonchange\s*=/i,
  /\bonsubmit\s*=/i,
  /\bonkeydown\s*=/i,
  /\bonkeyup\s*=/i,
  /\bonkeypress\s*=/i,
  /\bonpointer\w+\s*=/i,
  /\bontouch\w+\s*=/i,
  /\bontoggle\s*=/i,
  /\bon\w+\s*=\s*['"]?javascript/i,
  // URI schemes
  /javascript\s*:/i,
  /vbscript\s*:/i,
  /data\s*:\s*(?:text\/html|application\/x-javascript|text\/javascript)/i,
  // Dangerous HTML tags
  /<iframe[\s>]/i,
  /<embed[\s>]/i,
  /<object[\s>]/i,
  /<svg[\s>]/i,
  /<math[\s>]/i,
  /<link[\s>]/i,
  /<style[\s>]/i,
  /<img[\s>]/i,
  /<body[\s>]/i,
  /<input[\s>]/i,
  /<details[\s>]/i,
  /<meta[\s>]/i,
  /<base[\s>]/i,
  /<template[\s>]/i,
  /<marquee[\s>]/i,
  // Dangerous JS access
  /\bdocument\.cookie\b/i,
  /\bdocument\.write\b/i,
  /\bwindow\.location\b/i,
  /\beval\s*\(/i,
  /\balert\s*\(/i,
  /\bprompt\s*\(/i,
  /\bconfirm\s*\(/i,
  /\bString\.fromCharCode\b/i,
  /\bfromCharCode\s*\(/i,
  /\bsetTimeout\s*\(/i,
  /\bsetInterval\s*\(/i,
  /\bFunction\s*\(/i,
  // IE CSS expression and @import
  /expression\s*\(/i,
  /@import\b/i,
]

// ── Path traversal patterns (10+) ──
const PATH_TRAVERSAL_PATTERNS: RegExp[] = [
  /\.\.(?:\\|\/)/i,
  /\.\.%5[cC]/i,
  /\.\.%2[fF]/i,
  /%2[eE]%2[eE](?:%5[cC]|%2[fF])/i,
  /%2e%2e(?:%5c|%2f)/i,
  /~\.\./i,
  /\.\.\.\//i,
  /\.\.\\/i,
  /\.\.\\\//i,
  /\.\.%00/i,
  /%00/i,
  /%2e%2e%2f/i,
  /%2e%2e\//i,
  /\.\.%252f/i,
  /\.\.%255c/i,
  /\.\.%c0%ae/i,
  /\.\.%c0%2e/i,
  /\.\.%c0%af/i,
  /%c0%ae%c0%ae/i,
  /\.\.%ef%bc%8f/i,
  /\.\.%ef%bc%bc/i,
  /\.\.\u2215/i,
  /\.\.\u2216/i,
  /\.\.\uff0f/i,
  /\.\.\uff3c/i,
  /\.\.\u2025/i,
  /\.\u3000\.\//i,
  /\.\.\u2026/i,
  /\.\.%c0%ae%c0%ae/i,
]

// ── Command injection patterns (15+) ──
const CMD_INJECTION_PATTERNS: RegExp[] = [
  /;\s*(?:ls|cat|rm|mv|cp|wget|curl|chmod|chown|kill|ps|grep|find|id|whoami|pwd|uname|ifconfig|netstat|tcpdump|nmap|apt|yum|pip|npm|node|python|perl|ruby|php|bash|sh|zsh|killall|pkill|systemctl|docker|kubectl|sudo|su|passwd|shadow)\b/i,
  /\|(?!\|)\s*(?:ls|cat|rm|mv|cp|wget|curl|chmod|chown|kill|ps|grep|find|id|whoami|pwd|uname|ifconfig|netstat|tcpdump|nmap|apt|yum|pip|npm|node|python|perl|ruby|php|bash|sh|zsh|killall|pkill|systemctl|docker|kubectl|sudo|su|passwd|shadow)\b/i,
  /`.*(?:ls|cat|rm|mv|cp|wget|curl|chmod|chown|kill|ps|grep|find|id|whoami|pwd|uname|ifconfig|netstat|tcpdump|nmap|apt|yum|pip|npm|node|python|perl|ruby|php|bash|sh|zsh|killall|pkill|systemctl|docker|kubectl|sudo|su|passwd|shadow).*`/i,
  /\$\((?:ls|cat|rm|mv|cp|wget|curl|chmod|chown|kill|ps|grep|find|id|whoami|pwd|uname|ifconfig|netstat|tcpdump|nmap|apt|yum|pip|npm|node|python|perl|ruby|php|bash|sh|zsh|killall|pkill|systemctl|docker|kubectl|sudo|su|passwd|shadow)/i,
  /;\s*\/bin\//i,
  /\|(?!\|)\s*\/bin\//i,
  /\|(?!\|)\s*\/usr\//i,
  /`\s*\//,
  /\$\{\s*IFS\s*\}/i,
  /;\s*echo\s+\w/i,
  /\|(?!\|)\s*echo\s+\w/i,
  /;\s*env\b/i,
  /\|(?!\|)\s*env\b/i,
  /;\s*export\s/i,
  /\|(?!\|)\s*export\s/i,
  /;\s*printenv\b/i,
  /\|(?!\|)\s*printenv\b/i,
  /;\s*hostname\b/i,
  /\|(?!\|)\s*hostname\b/i,
]

// ── SSRF patterns (15+) ──
const SSRF_PATTERNS: RegExp[] = [
  /https?:\/\/127\.0\.0\.1/i,
  /https?:\/\/localhost/i,
  /https?:\/\/0\.0\.0\.0/i,
  /https?:\/\/\[::1\]/i,
  /https?:\/\/\[::\]/i,
  /https?:\/\/\[::ffff:127\.0\.0\.1\]/i,
  /https?:\/\/169\.254\.169\.254/i,
  /https?:\/\/169\.254\./i,
  /https?:\/\/10\.\d{1,3}\.\d{1,3}\.\d{1,3}/i,
  /https?:\/\/172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}/i,
  /https?:\/\/192\.168\./i,
  /https?:\/\/metadata\.google/i,
  /https?:\/\/metadata\.google\.internal/i,
  /https?:\/\/100\.100\.100\.200/i,
  /https?:\/\/2130706433/i,
  /https?:\/\/0x7f000001/i,
  /https?:\/\/0177\.0\.0\.1/i,
  /https?:\/\/0x0\./i,
  /https?:\/\/\[0:0:0:0:0:ffff:127\.0\.0\.1\]/i,
]

// ── Route classification: scan ingest routes ────────────────────────────────

/**
 * Routes whose request body IS the artifact under analysis. A malicious
 * `package.json` or a gzip archive of malicious source is this product's INPUT,
 * not an attack against this API — so the WAF must not decide that the object
 * being analysed is an attack. Deciding that is the engine's job, not the
 * perimeter's.
 *
 * ONLY the semantic content-pattern inspection of the body is skipped. Every
 * other control still applies to these routes:
 *
 *   - user-agent inspection (malicious-UA blocklist)
 *   - URL/host inspection (path traversal, SSRF literals in path/query)
 *   - transport checks (chunked-encoding smuggling, declared/actual body size)
 *   - and, further in: auth, capability, quota, rate limiting, archive/content
 *     validation and extraction limits inside the route and the worker.
 */
const SCAN_INGEST_PATHS = [
  '/api/scan/remote',
  '/api/scan/repository',
  '/api/runtime/incidents',
  '/api/runtime/tasks',
]

/** True for a scan ingest route or one of its nested children. */
export function isScanIngestPath(pathname: string): boolean {
  return SCAN_INGEST_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`))
}

export interface WafResult {
  blocked: boolean
  reason?: string
  category?: string
}

function checkUserAgent(request: NextRequest): WafResult | null {
  const ua = request.headers.get('user-agent') || ''
  if (!ua) return null

  // Whitelist-first: known-good UAs pass immediately
  for (const pattern of ALLOWED_UA_PATTERNS) {
    if (pattern.test(ua)) return null
  }

  // Then check known malicious patterns
  for (const pattern of MALICIOUS_UA_PATTERNS) {
    if (pattern.test(ua)) {
      return { blocked: true, reason: `Blocked malicious User-Agent: ${pattern.source}`, category: 'malicious_ua' }
    }
  }

  return null
}

function scanValue(value: string): WafResult | null {
  for (const pattern of SQLI_PATTERNS) {
    if (pattern.test(value)) {
      return { blocked: true, reason: `SQL injection detected: ${pattern.source}`, category: 'sqli' }
    }
  }
  for (const pattern of XSS_PATTERNS) {
    if (pattern.test(value)) {
      return { blocked: true, reason: `XSS attempt detected: ${pattern.source}`, category: 'xss' }
    }
  }
  for (const pattern of PATH_TRAVERSAL_PATTERNS) {
    if (pattern.test(value)) {
      return { blocked: true, reason: `Path traversal detected: ${pattern.source}`, category: 'path_traversal' }
    }
  }
  for (const pattern of CMD_INJECTION_PATTERNS) {
    if (pattern.test(value)) {
      return { blocked: true, reason: `Command injection detected: ${pattern.source}`, category: 'cmd_injection' }
    }
  }
  for (const pattern of SSRF_PATTERNS) {
    if (pattern.test(value)) {
      return { blocked: true, reason: `SSRF attempt detected: ${pattern.source}`, category: 'ssrf' }
    }
  }
  return null
}

function checkUrl(request: NextRequest): WafResult | null {
  const raw = request.nextUrl.pathname + request.nextUrl.search
  const normalized = normalizeInput(raw)
  return scanValue(normalized)
}

function scanDeep(obj: unknown): WafResult | null {
  if (typeof obj === 'string') {
    const normalized = normalizeInput(obj)
    return scanValue(normalized)
  }
  if (Array.isArray(obj)) {
    for (const item of obj) {
      const result = scanDeep(item)
      if (result) return result
    }
    return null
  }
  if (obj && typeof obj === 'object') {
    for (const val of Object.values(obj as Record<string, unknown>)) {
      const result = scanDeep(val)
      if (result) return result
    }
    return null
  }
  return null
}

async function checkBody(
  request: NextRequest,
  opts?: { contentScan?: boolean },
): Promise<WafResult | null> {
  if (request.method === 'GET' || request.method === 'HEAD' || request.method === 'OPTIONS') return null

  const contentType = request.headers.get('content-type') || ''
  if (!contentType.includes('application/json') &&
      !contentType.includes('application/x-www-form-urlencoded') &&
      !contentType.includes('multipart/form-data') &&
      !contentType.includes('text/plain') &&
      !contentType.includes('text/xml') &&
      !contentType.includes('application/xml')) return null

  const contentLengthStr = request.headers.get('content-length')
  const transferEncoding = request.headers.get('transfer-encoding')

  let contentLength = 0
  if (contentLengthStr) {
    contentLength = parseInt(contentLengthStr, 10)
  }

  // Transfer-encoding chunked without content-length — possible DoS
  if (transferEncoding && transferEncoding.toLowerCase().includes('chunked')) {
    if (!contentLengthStr) {
      return { blocked: true, reason: 'Chunked transfer encoding without content-length', category: 'body_size' }
    }
  }

  const isFormData = contentType.includes('multipart/form-data')
  const isJson = contentType.includes('application/json')
  const sizeLimit = isFormData ? 500_000 : 100_000

  if (contentLength > 0 && contentLength > sizeLimit) {
    return { blocked: true, reason: `Request body too large: ${contentLength} bytes`, category: 'body_size' }
  }

  let text: string
  try {
    const cloned = request.clone()
    text = await cloned.text()
    if (text.length > sizeLimit) {
      return { blocked: true, reason: `Request body too large: ${text.length} bytes`, category: 'body_size' }
    }
  } catch {
    return { blocked: true, reason: 'Unable to read request body', category: 'body_error' }
  }

  if (!text) return null

  // Scan ingest routes (see isScanIngestPath): the body IS the artifact under
  // analysis, so the semantic content-pattern scan is skipped. The transport
  // checks above (chunked smuggling, declared/actual size) already ran and still
  // apply, as do UA/URL inspection and everything enforced inside the route.
  if (opts?.contentScan === false) return null

  // Multipart form-data — split on boundary, scan each part
  if (isFormData) {
    const boundaryMatch = contentType.match(/boundary=([^;\s]+)/i)
    if (boundaryMatch) {
      const boundary = boundaryMatch[1]
      const parts = text.split(`--${boundary}`)
      for (const part of parts) {
        // Skip boundary markers / preamble / epilogue
        if (part === '' || part === '--' || part === '--\r\n' || part === '--\n') continue
        // Split headers from body (first \r\n\r\n or \n\n)
        const bodyMatch = part.split(/\r?\n\r?\n/)
        if (bodyMatch.length < 2) continue
        const partBody = bodyMatch.slice(1).join('\n\n').trim()
        if (!partBody) continue
        const normalized = normalizeInput(partBody)
        const result = scanValue(normalized)
        if (result) return result
      }
    } else {
      const normalized = normalizeInput(text)
      const result = scanValue(normalized)
      if (result) return result
    }
    return null
  }

  // JSON — scan raw then parse deeply
  if (isJson) {
    const normalized = normalizeInput(text)
    const rawResult = scanValue(normalized)
    if (rawResult) return rawResult

    try {
      const parsed = JSON.parse(text)
      const deepResult = scanDeep(parsed)
      if (deepResult) return deepResult
    } catch {
      return { blocked: true, reason: 'Malformed JSON body', category: 'body_error' }
    }

    return null
  }

  // Other content types (form-urlencoded, XML, text/plain)
  const normalized = normalizeInput(text)
  return scanValue(normalized)
}

export async function wafCheck(request: NextRequest, identifier: string): Promise<WafResult | null> {
  const uaResult = checkUserAgent(request)
  if (uaResult) {
    await sendAlert({ severity: 'warning', title: 'WAF blocked: malicious UA', message: `Identifier: ${identifier}`, metadata: { reason: uaResult.reason, ua: request.headers.get('user-agent') } }).catch(() => {})
    return uaResult
  }

  const urlResult = checkUrl(request)
  if (urlResult) {
    await sendAlert({ severity: 'warning', title: `WAF blocked: ${urlResult.category}`, message: `Identifier: ${identifier}`, metadata: { reason: urlResult.reason, path: request.nextUrl.pathname } }).catch(() => {})
    return urlResult
  }

  // Scan ingest routes skip the semantic body scan only; UA/URL inspection and
  // the transport checks inside checkBody still run for every request.
  const bodyResult = await checkBody(request, {
    contentScan: !isScanIngestPath(request.nextUrl.pathname),
  })
  if (bodyResult) {
    await sendAlert({ severity: 'warning', title: `WAF blocked: ${bodyResult.category}`, message: `Identifier: ${identifier}`, metadata: { reason: bodyResult.reason } }).catch(() => {})
    return bodyResult
  }

  return null
}
