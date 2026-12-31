/**
 * Semantic false-positive filter for the Sentinel pre-commit hook.
 *
 * `sentinel scan --staged` is a regex/lexical scanner: it flags attack patterns
 * anywhere on a line, including inside test fixtures, string literals (data,
 * not execution), comments, and the engine's own detection regexes. That made
 * the generated pre-commit hook block real commits over self-matches (the
 * ChainDrop hardening commit needed `--no-verify`).
 *
 * This module is deliberately dependency-free and runs in plain Node. It applies
 * cheap "string vs execution" context: for every finding it decides whether the
 * flagged line still contains an attack keyword OUTSIDE strings/comments. If it
 * does not, the match lived in data and the finding is dropped. Secrets and
 * filename-based findings are never dropped on that basis.
 *
 * Policy for the hook (see semantic-precommit.mjs):
 *   - drop findings in test/fixture/example paths
 *   - drop content-signal findings whose attack keyword only appears inside
 *     a string or comment on the flagged line
 *   - drop detector-rule definition lines and benign `process.env.*` reads
 *   - block only findings at/above SENTINEL_HOOK_MIN_SEVERITY (default CRITICAL,
 *     matching `sentinel scan`'s own fail-on-critical behavior)
 */
import { readFileSync } from 'node:fs'

export const TEST_SEGMENTS = new Set([
  '__tests__', '__mocks__', '__snapshots__', 'test', 'tests',
  'fixtures', 'mocks', 'examples', 'example', 'benchmarks',
])

const TEST_FILE_RE = /\.(test|spec|fixture|stories?)\./i

export function isTestPath(p) {
  if (!p) return false
  const segs = String(p).split(/[\\/]/)
  return segs.some(s => TEST_SEGMENTS.has(s.toLowerCase())) || TEST_FILE_RE.test(p)
}

/** Rule families whose match must survive string/comment masking to be real. */
const CONTENT_TYPES = new Set([
  'NETWORK_ACTIVITY', 'WORKFLOW_RISK', 'OS_CAPABILITY', 'OS_COMMAND',
  'UNSAFE_EVAL', 'LIFECYCLE_CURL_BASH', 'SHELL_PIVOT', 'DYNAMIC_CODE',
  'EXEC_RISK', 'PERSISTENCE', 'MALICIOUS', 'INJECTION', 'SUSPICIOUS',
])

export function isContentSignal(type) {
  return CONTENT_TYPES.has(String(type || '').toUpperCase())
}

export function isSecret(f) {
  const cat = String(f.category || '').toLowerCase()
  const type = String(f.type || '').toUpperCase()
  if (cat === 'secret' || cat === 'secrets' || cat === 'token') return true
  if (/^(SECRET|TOKEN|CREDENTIAL|PASSWORD|API_?KEY|ENV_FILE|SSH)/.test(type)) return true
  return false
}

export function isDetectorDef(line) {
  if (/\bregex\s*:/.test(line)) return true
  if (/new\s+RegExp\s*\(|\bRegExp\s*\(/.test(line)) return true
  return false
}

export function isBenignEnvRead(f, line) {
  if (!/ENV/.test(String(f.type || '').toUpperCase())) return false
  if (!/process\.env\.[A-Za-z_][A-Za-z0-9_]*/.test(line)) return false
  if (/console\.(log|error|warn)\s*\(|fetch\s*\(|\.writeFile|exec\s*\(|spawn\s*\(/.test(line)) return false
  return true
}

const ATTACK_KEYWORDS = [
  'curl', 'wget', 'eval', 'exec', 'execSync', 'execFile', 'execFileSync',
  'execFileAsync', 'spawn', 'spawnSync', 'spawnAsync', 'popen', 'subprocess',
  'system(', 'fork(', 'fetch', 'axios', 'http.', 'https.', 'net.', 'websocket',
  'xmlhttprequest', 'bash', 'sh', 'powershell', 'cmd.exe', 'cmd /c', 'iwr',
  'invoke-webrequest', 'child_process', 'require(', 'node -e', 'function(',
  'base64', 'fromcharcode', 'readfile', 'writefile', 'unlink', 'screenshot',
  'clipboard', 'smtp',
]

export function hasAttackKeyword(masked) {
  const low = masked.toLowerCase()
  return ATTACK_KEYWORDS.some(k => {
    if (k.endsWith('(') || k.endsWith('.')) return low.includes(k)
    return new RegExp('\\b' + k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b', 'i').test(masked)
  })
}

/**
 * Exec-family sinks. Used to fail CLOSED: when a file contains any of these,
 * a string literal holding an attack keyword may be the operand of that call
 * (even on a different line), so the finding is kept rather than dropped as
 * "data".
 */
const EXEC_FAMILY_RE =
  /\b(?:exec(?:Sync|File(?:Sync|Async)?|Async)?|eval|spawn(?:Sync|Async)?|popen|system|child_process|subprocess)\b/i

export function hasExecFamilyInFile(srcLines) {
  for (const l of srcLines) {
    // Sinks are code, not data: mask strings/comments so a keyword list like
    // ['exec', 'eval'] never counts as a sink.
    if (EXEC_FAMILY_RE.test(maskStringsAndComments(l))) return true
  }
  return false
}

/**
 * Return `line` with string/comment characters replaced by spaces, preserving
 * length so the caller can reason about code positions. Handles line comments,
 * block comments, single/double quotes, backtick templates (per line) and `#`
 * YAML comments at line start.
 */
export function maskStringsAndComments(line) {
  const out = line.split('')
  const n = line.length
  let state = 'code' // code | s | d | t | lc | bc
  let blockDepth = 0
  let i = 0
  while (i < n) {
    const c = line[i]
    const nx = line[i + 1]
    if (state === 'code') {
      if (c === '/' && nx === '/') { out[i] = ' '; state = 'lc'; i++; continue }
      if (c === '/' && nx === '*') { out[i] = ' '; out[i + 1] = ' '; state = 'bc'; blockDepth = 1; i += 2; continue }
      if (c === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) { out[i] = ' '; state = 'lc'; i++; continue }
      if (c === "'" || c === '"' || c === '`') { state = c; out[i] = ' '; i++; continue }
      if (c === '\\') { i += 2; continue }
      i++
    } else if (state === 'bc') {
      out[i] = ' '
      if (c === '/' && nx === '*') { blockDepth++; i += 2; continue }
      if (c === '*' && nx === '/') { blockDepth--; out[i + 1] = ' '; i += 2; if (blockDepth === 0) state = 'code'; continue }
      i++
    } else if (state === 'lc') {
      out[i] = ' '
      i++
    } else {
      out[i] = ' '
      if (c === '\\') { if (i + 1 < n) out[i + 1] = ' '; i += 2; continue }
      if (c === state) state = 'code'
      i++
    }
  }
  return out.join('')
}

/**
 * Decide whether a finding represents a real executable threat in production
 * code. Returns { keep, reason }.
 */
export function classifyFinding(f, srcLines) {
  if (isTestPath(f.file)) return { keep: false, reason: 'test/fixture/example path' }

  // Secrets and filename-based findings (line 0) are real regardless of context.
  if (isSecret(f)) return { keep: true, reason: 'secret' }
  if (!f.line || !srcLines) return { keep: true, reason: 'filename-based or unreadable source' }

  const line = srcLines[f.line - 1] || ''
  if (!line.trim()) return { keep: true, reason: 'line unavailable (keep conservative)' }

  if (isDetectorDef(line)) return { keep: false, reason: 'detector rule definition' }
  if (isBenignEnvRead(f, line)) return { keep: false, reason: 'benign process.env read' }

  if (isContentSignal(f.type)) {
    const masked = maskStringsAndComments(line)
    if (!hasAttackKeyword(masked)) {
      // Fail-closed: an exec-family sink anywhere in this file makes a string
      // literal that holds an attack keyword a potential operand (the sink may
      // live on another line, e.g. `const cmd = "curl ..."; exec(cmd)`).
      if (hasAttackKeyword(line) && hasExecFamilyInFile(srcLines)) {
        return { keep: true, reason: 'string may be operand of exec-family sink in file' }
      }
      return { keep: false, reason: 'attack keyword only inside string/comment' }
    }
  }
  return { keep: true, reason: 'code context' }
}

export function loadFileLines(file) {
  try {
    return readFileSync(file, 'utf8').split('\n')
  } catch {
    return null
  }
}
