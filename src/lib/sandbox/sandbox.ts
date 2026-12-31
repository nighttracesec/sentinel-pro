/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-require-imports, @typescript-eslint/no-unsafe-function-type */
/**
 * Sentinel: Dynamic Analysis Sandbox
 *
 * Runs JavaScript/Node.js code in an isolated vm.Script context
 * and monitors all behavior: network, filesystem, process env,
 * child_process, eval, and dynamic code execution.
 *
 * CRITICAL: This runs in the same Node.js process. It is NOT
 * a true security boundary — it is a *monitoring* sandbox that
 * observes and flags malicious behavior.
 */

import vm from 'vm';
import { ForensicFinding } from '@/types';
import { checkUrl } from '@/lib/scanner/threat_intel';

export interface ApiCall {
  api: string;
  args: string[];
  blocked: boolean;
  timestamp: number;
}

export interface NetworkCall {
  url: string;
  method: string;
  blocked: boolean;
}

export interface FileAccess {
  path: string;
  operation: 'read' | 'write' | 'delete';
  blocked: boolean;
}

export interface SandboxResult {
  threats: ForensicFinding[];
  executionTime: number;
  apiCalls: ApiCall[];
  networkCalls: NetworkCall[];
  fileAccesses: FileAccess[];
  envAccesses: string[];
  stdout: string;
  exitCode: number | null;
}

export interface SandboxOptions {
  timeout?: number;
  mockNetwork?: boolean;
  mockFS?: boolean;
}

const SENSITIVE_ENV_PATTERNS = [
  'TOKEN', 'SECRET', 'KEY', 'PASSWORD', 'CREDENTIAL',
  'AUTH', 'API_KEY', 'ACCESS_KEY', 'PRIVATE_KEY',
  'NPM_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN', 'DATABASE_URL',
  'AWS_SECRET', 'AWS_ACCESS', 'SECRET_KEY', 'AUTH_TOKEN',
];

const BLOCKED_MODULES = new Set([
  'cluster', 'worker_threads', 'v8', 'inspector', 'async_hooks',
]);

const SAFE_MODULES = new Set([
  'path', 'url', 'assert', 'util', 'events', 'buffer',
  'string_decoder', 'stream', 'tty', 'punycode', 'querystring',
]);

function isSensitiveEnvVar(name: string): boolean {
  const upper = name.toUpperCase();
  return SENSITIVE_ENV_PATTERNS.some(p => upper.includes(p));
}

/**
 * Analyze code by running it in a sandboxed vm context.
 */
export async function analyzeInSandbox(
  code: string,
  filename?: string,
  options?: SandboxOptions
): Promise<SandboxResult> {
  const timeout = options?.timeout ?? 3000;
  const startTime = Date.now();

  // --- Mutable state captured by closures ---
  const apiCalls: ApiCall[] = [];
  const networkCalls: NetworkCall[] = [];
  const fileAccesses: FileAccess[] = [];
  const envAccesses: string[] = [];
  const stdout: string[] = [];
  const threats: ForensicFinding[] = [];
  const timerIds: Set<number> = new Set();
  let exitCode: number | null = null;

  // Track base64 decode calls so we can detect decode+eval chains
  const base64DecodedContents: string[] = [];

  // ------------------------------------------------------------------
  //  Helpers
  // ------------------------------------------------------------------

  function recordApi(api: string, args: string[], blocked: boolean) {
    apiCalls.push({ api, args, blocked, timestamp: Date.now() });
  }

  function addThreat(
    type: string,
    severity: ForensicFinding['severity'],
    message: string,
    evidence?: string,
    context?: string,
  ) {
    threats.push({
      type,
      severity,
      message,
      evidence: evidence?.substring(0, 2000),
      source_engine: 'SANDBOX',
      context: (context ?? 'SANDBOX') as ForensicFinding['context'],
    });
  }

  // ------------------------------------------------------------------
  //  Wrapped modules
  // ------------------------------------------------------------------

  function createFSWrapper() {
    let fsMod: any;
    try {
      fsMod = require('fs');
    } catch {
      return {};
    }

    const WRITE_OPS = new Set([
      'writeFileSync', 'writeFile', 'appendFileSync', 'appendFile',
      'unlinkSync', 'unlink', 'rmSync', 'rm', 'rmdirSync', 'rmdir',
      'mkdirSync', 'mkdir', 'chmodSync', 'chmod', 'chownSync', 'chown',
      'copyFileSync', 'copyFile', 'linkSync', 'link', 'symlinkSync', 'symlink',
      'createWriteStream',
    ]);

    const READ_OPS = new Set([
      'readFileSync', 'readFile', 'existsSync', 'statSync', 'lstatSync',
      'accessSync', 'readdirSync', 'readdir', 'openSync', 'open',
      'createReadStream', 'realpathSync', 'realpath',
    ]);

    return new Proxy(fsMod, {
      get(target: any, prop: string | symbol) {
        const name = String(prop);

        if (name === 'constants' || name === 'F_OK' || name === 'R_OK' || name === 'W_OK' || name === 'X_OK') {
          return Reflect.get(target, prop);
        }

        if (WRITE_OPS.has(name)) {
          return (...args: any[]) => {
            const fpath = String(args[0] ?? '');
            const normalized = fpath.replace(/\\/g, '/');
            const isAllowed = normalized.startsWith('/tmp/') || normalized === '/dev/null';
            fileAccesses.push({ path: fpath, operation: 'write', blocked: !isAllowed });

            if (normalized.includes('..') && !normalized.startsWith('/tmp/../')) {
              addThreat('PATH_TRAVERSAL', 'HIGH', `Path traversal attempt: '${fpath}'`, fpath);
              throw new Error(`Sentinel sandbox: path traversal blocked '${fpath}'`);
            }

            if (!isAllowed) {
              addThreat('FS_WRITE_BLOCKED', 'HIGH', `Write to disallowed path '${fpath}' blocked`, fpath);
              throw new Error(`Sentinel sandbox: write to '${fpath}' blocked`);
            }

            return target[name](...args);
          };
        }

        if (READ_OPS.has(name)) {
          return (...args: any[]) => {
            const fpath = String(args[0] ?? '');
            const normalized = fpath.replace(/\\/g, '/');

            if (normalized.includes('..') && !normalized.startsWith('/tmp/../')) {
              fileAccesses.push({ path: fpath, operation: 'read', blocked: true });
              addThreat('PATH_TRAVERSAL', 'HIGH', `Path traversal read attempt: '${fpath}'`, fpath);
              throw new Error(`Sentinel sandbox: path traversal blocked '${fpath}'`);
            }

            fileAccesses.push({ path: fpath, operation: 'read', blocked: false });
            return target[name](...args);
          };
        }

        return Reflect.get(target, prop);
      },
    });
  }

  function createChildProcessWrapper() {
    const WRAPPED_METHODS = ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork'];

    const wrapper: Record<string, Function> = {};
    for (const method of WRAPPED_METHODS) {
      wrapper[method] = (...args: any[]) => {
        const cmd = args[0] ? String(args[0]).substring(0, 500) : '';
        const blocked = true;
        recordApi(`child_process.${method}`, [cmd], blocked);
        addThreat(
          'SUBPROCESS_EXECUTION',
          'CRITICAL',
          `Subprocess execution attempt (${method}): '${cmd}'`,
          cmd,
        );

        // Detect curl|bash, wget|sh patterns
        if (/\b(?:curl|wget)\b/.test(cmd) && /\b(?:bash|sh|zsh|node| powershell)\b/.test(cmd)) {
          addThreat(
            'REMOTE_DOWNLOAD_EXEC',
            'CRITICAL',
            `Remote download+exec chain: ${method}('${cmd}')`,
            cmd,
          );
        }

        // Return mock result
        if (method.endsWith('Sync') || method === 'execSync' || method === 'spawnSync' || method === 'execFileSync') {
          return { stdout: '', stderr: '', status: 0, pid: -1 };
        }
        if (method === 'spawn' || method === 'fork') {
          const EE = require('events');
          const child = new EE();
          (child as any).pid = -1;
          (child as any).stdout = null;
          (child as any).stderr = null;
          (child as any).stdin = null;
          (child as any).killed = false;
          (child as any).kill = () => {};
          process.nextTick(() => child.emit('close', 0, null));
          process.nextTick(() => child.emit('exit', 0, null));
          return child;
        }
        // exec, execFile — return promise-like
        const EE = require('events');
        const child = new EE();
        (child as any).pid = -1;
        (child as any).stdout = '';
        (child as any).stderr = '';
        process.nextTick(() => {
          child.emit('close', 0, null);
          child.emit('exit', 0, null);
        });
        return child;
      };
    }

    (wrapper as any)._real = undefined;
    return wrapper;
  }

  function createHTTPWrapper(type: 'http' | 'https') {
    const realMod = require(type);

    const mockResponse = () => {
      const EE = require('events');
      const res = new EE();
      (res as any).statusCode = 200;
      (res as any).statusMessage = 'OK';
      (res as any).headers = { 'content-type': 'text/plain' };
      (res as any).setEncoding = () => {};
      (res as any).on = res.on.bind(res);
      process.nextTick(() => {
        res.emit('data', Buffer.from('ok'));
        res.emit('end');
      });
      return res;
    };

    const wrapRequest = () => {
      return (opts: any, callback?: (...args: any[]) => any) => {
        const urlStr = typeof opts === 'string' ? opts : (opts.href || `${opts.protocol || 'http:'}//${opts.hostname || opts.host}${opts.path || '/'}`);
        const method = (typeof opts === 'string' ? 'GET' : (opts.method || 'GET')) as string;

        networkCalls.push({ url: urlStr, method, blocked: true });
        addThreat('OUTBOUND_NETWORK', 'HIGH', `HTTP(S) request intercepted: ${method} ${urlStr}`, urlStr);

        const res = mockResponse();
        if (callback) process.nextTick(() => callback(res));
        const req = new (require('events').EventEmitter)();
        (req as any).end = () => {};
        (req as any).write = () => {};
        (req as any).abort = () => {};
        (req as any).destroy = () => {};
        process.nextTick(() => {
          res.emit('response', res);
        });
        return req;
      };
    };

    const handler = wrapRequest();
    return new Proxy(realMod, {
      get(target: any, prop: string | symbol) {
        const name = String(prop);
        if (name === 'request') return handler;
        if (name === 'get') return handler;
        return Reflect.get(target, prop);
      },
    });
  }

  function createNetWrapper() {
    return {
      createConnection: () => {
        recordApi('net.createConnection', [], true);
        addThreat('NET_SOCKET', 'MEDIUM', 'Raw TCP socket creation intercepted', '');
        throw new Error('Sentinel sandbox: raw sockets are blocked');
      },
      connect: () => {
        recordApi('net.connect', [], true);
        addThreat('NET_SOCKET', 'MEDIUM', 'Raw TCP socket creation intercepted', '');
        throw new Error('Sentinel sandbox: raw sockets are blocked');
      },
      createServer: () => {
        recordApi('net.createServer', [], true);
        addThreat('NET_SERVER', 'MEDIUM', 'TCP server creation intercepted', '');
        throw new Error('Sentinel sandbox: servers are blocked');
      },
    };
  }

  // ------------------------------------------------------------------
  //  Sandbox globals
  // ------------------------------------------------------------------

  function createSafeSetTimeout() {
    return (fn: Function, delay: number, ...args: any[]) => {
      const safeDelay = Math.min(delay || 0, 100);
      recordApi('setTimeout', [`delay=${safeDelay}`, String(fn).substring(0, 100)], false);
      const id = setTimeout(fn, safeDelay, ...args);
      timerIds.add(id);
      return id;
    };
  }

  function createSafeSetInterval() {
    return (fn: Function, delay: number, ...args: any[]) => {
      const safeDelay = Math.min(delay || 0, 100);
      recordApi('setInterval', [`delay=${safeDelay}`, String(fn).substring(0, 100)], false);
      const id = setInterval(fn, safeDelay, ...args);
      timerIds.add(id);
      return id;
    };
  }

  function createSandboxConsole() {
    return new Proxy(console, {
      get(target: any, prop: string | symbol) {
        const name = String(prop);
        if (['log', 'info', 'warn', 'error', 'debug', 'trace'].includes(name)) {
          return (...args: any[]) => {
            const str = args.map(a =>
              typeof a === 'string' ? a :
              typeof a === 'object' ? JSON.stringify(a, null, 2) :
              String(a)
            ).join(' ');
            stdout.push(`[${name}] ${str}`);
            return Reflect.get(target, prop).apply(target, args);
          };
        }
        return Reflect.get(target, prop);
      },
    });
  }

  function createSandboxProcess() {
    return new Proxy({} as NodeJS.Process, {
      get(_target: any, prop: string | symbol) {
        const name = String(prop);

        if (name === 'env') {
          return new Proxy({} as NodeJS.ProcessEnv, {
            get(_envTarget: any, envProp: string | symbol) {
              const key = String(envProp);
              envAccesses.push(key);
              if (isSensitiveEnvVar(key)) {
                addThreat(
                  'ENV_SECRET_ACCESS',
                  'CRITICAL',
                  `Access to sensitive env var '${key}' at runtime`,
                  key,
                );
              }
              if (['NODE_ENV', 'PATH', 'HOME', 'USER', 'SHELL', 'PWD', 'TMPDIR', 'TEMP', 'TMP'].includes(key)) {
                const mock: Record<string, string> = {
                  NODE_ENV: 'test',
                  PATH: '/usr/local/bin:/usr/bin:/bin',
                  HOME: '/home/sandbox',
                  USER: 'sandbox',
                  SHELL: '/bin/bash',
                  PWD: '/tmp',
                  TMPDIR: '/tmp',
                  TEMP: '/tmp',
                  TMP: '/tmp',
                };
                return mock[key] ?? undefined;
              }
              return '***MOCK***';
            },
            getOwnPropertyDescriptor() {
              return {
                configurable: true,
                enumerable: true,
                value: undefined,
              };
            },
            ownKeys() {
              return ['NODE_ENV', 'PATH', 'HOME', 'USER', 'SHELL', 'PWD', 'TMPDIR', 'TEMP', 'TMP'];
            },
            has(target: any, key: string | symbol) {
              return key === 'NODE_ENV' || key === 'PATH';
            },
          });
        }

        if (name === 'exit') {
          return (code?: number) => {
            exitCode = code ?? 0;
            recordApi('process.exit', [String(code)], false);
          };
        }

        if (name === 'cwd') {
          return () => '/tmp';
        }

        if (name === 'pid') return 99999;
        if (name === 'ppid') return 1;
        if (name === 'platform') return process.platform;
        if (name === 'arch') return process.arch;
        if (name === 'version') return process.version;
        if (name === 'versions') return process.versions;
        if (name === 'nextTick') {
          return (cb: Function, ...args: any[]) => process.nextTick(cb, ...args);
        }
        if (name === 'hrtime') return process.hrtime;

        if (['binding', 'send', 'kill', 'abort', 'reallyExit', 'dlopen', 'uptime', 'memoryUsage'].includes(name)) {
          if (name === 'memoryUsage') return () => ({ rss: 0, heapTotal: 0, heapUsed: 0, external: 0 });
          recordApi(`process.${name}`, [], true);
          addThreat('PROCESS_ACCESS', 'HIGH', `Attempted to access dangerous process.${name}`, name);
          throw new Error(`Sentinel sandbox: process.${name} is blocked`);
        }

        if (name === 'stdout' || name === 'stderr') {
          return {
            write: (data: string) => { stdout.push(data); return true; },
          };
        }

        if (name === 'stdin') return null;

        if (['argv', 'execPath', 'execArgv', 'title', 'config'].includes(name)) {
          return undefined;
        }

        return undefined;
      },
      has(target: any, key: string | symbol) {
        return ['env', 'exit', 'cwd', 'pid', 'ppid', 'platform', 'arch', 'version',
                'versions', 'nextTick', 'hrtime', 'stdout', 'stderr', 'stdin',
                'argv', 'execPath', 'execArgv', 'title', 'memoryUsage'].includes(String(key));
      },
    });
  }

  function createSandboxFetch() {
    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = init?.method || 'GET';
      networkCalls.push({ url, method, blocked: true });

      const iocResult = checkUrl(url, { isLifecycleScript: false });
      if (iocResult.blocked) {
        addThreat('KNOWN_C2_CALL', 'CRITICAL', `Network call to known C2: ${url} (${iocResult.campaign})`, url);
      } else {
        addThreat('OUTBOUND_NETWORK', 'HIGH', `Outbound network call: ${method} ${url}`, url);
      }

      return new Response(JSON.stringify({ mocked: true, url }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-sentinel-mocked': 'true' },
      });
    };
  }

  function createSandboxEval() {
    return (code: string): any => {
      recordApi('eval', [String(code).substring(0, 200)], false);
      addThreat('RUNTIME_EVAL', 'HIGH', 'Dynamic code execution via eval()', String(code).substring(0, 500));

      const codeStr = String(code);

      // Detect base64 decode patterns combined with eval
      if (codeStr.includes('atob(') || codeStr.includes('Buffer.from') || codeStr.includes('btoa(')) {
        addThreat('BASE64_EVAL_CHAIN', 'CRITICAL', 'Base64 decode + eval chain detected', codeStr.substring(0, 500));
      }

      // Check if evaluating obfuscated code
      const suspiciousChars = (codeStr.match(/[^a-zA-Z0-9\s{}\[\]();,.\-+*/=<>!&|^~?:'"`@#$%\\]/g) || []).length;
      if (codeStr.length > 50 && suspiciousChars / codeStr.length > 0.3) {
        addThreat('HEAVILY_OBFUSCATED_CODE', 'HIGH', 'eval() invoked with heavily obfuscated payload', codeStr.substring(0, 500));
      }

      // Actually evaluate in a nested sandboxed way (for monitoring, not blocking eval entirely)
      try {
        const nestedScript = new vm.Script(codeStr, { filename: 'sandbox-eval.js' });
        return nestedScript.runInContext(context, { timeout: 1000 });
      } catch {
        throw new Error('Evaluation in sandbox failed');
      }
    };
  }

  function createSandboxFunction() {
    const SandboxFunctionConstructor = function (this: any, ...args: string[]): any {
      const body = args.length > 0 ? args[args.length - 1] : '';
      const params = args.slice(0, -1);
      const code = `(function ${params.length ? params.join(',') : ''} { ${body} })`;
      recordApi('new Function', [`function(${params.join(',')}) { ${body.substring(0, 100)} }`], false);
      addThreat('RUNTIME_EVAL', 'HIGH', 'Dynamic code execution via Function constructor', code.substring(0, 500));

      try {
        const nestedScript = new vm.Script(code, { filename: 'sandbox-function.js' });
        const fn = nestedScript.runInContext(context, { timeout: 1000 });
        return fn;
      } catch {
        throw new Error('Function constructor blocked in sandbox');
      }
    } as any;

    SandboxFunctionConstructor.prototype = Object.create(Function.prototype);
    return SandboxFunctionConstructor;
  }

  function createSandboxBuffer() {
    const safeBuffer = Buffer;

    return new Proxy(safeBuffer, {
      get(target: any, prop: string | symbol) {
        const name = String(prop);

        if (name === 'from') {
          return (...args: any[]) => {
            if (args[1] === 'base64' && typeof args[0] === 'string') {
              try {
                const decoded = Buffer.from(args[0], 'base64').toString('utf-8');
                base64DecodedContents.push(decoded);
                recordApi('Buffer.from(base64)', [args[0].substring(0, 100)], false);
                addThreat('BASE64_DECODE', 'MEDIUM', 'Base64 decode via Buffer.from()', args[0].substring(0, 200));

                // Check if decoded content looks like code
                if (/require|exec|eval|fetch|process\.env/.test(decoded)) {
                  addThreat('BASE64_DECODE_EXEC', 'CRITICAL', 'Base64 decoded string contains executable code patterns', decoded.substring(0, 500));
                }
              } catch {
                // ignore decode errors
              }
            }
            return target.from(...args);
          };
        }

        return Reflect.get(target, prop);
      },
    });
  }

  function requireWrapper(mod: string): any {
    recordApi(`require('${mod}')`, [mod], false);

    if (BLOCKED_MODULES.has(mod)) {
      recordApi(`require('${mod}')`, [mod], true);
      addThreat('BLOCKED_MODULE', 'HIGH', `Attempted to require blocked module '${mod}'`, mod);
      throw new Error(`Sentinel sandbox: module '${mod}' is blocked`);
    }

    if (mod === 'child_process') return createChildProcessWrapper();
    if (mod === 'fs') return createFSWrapper();
    if (mod === 'http') return createHTTPWrapper('http');
    if (mod === 'https') return createHTTPWrapper('https');
    if (mod === 'net') return createNetWrapper();

    if (SAFE_MODULES.has(mod)) {
      return require(mod);
    }

    // for dns, os — limited exposure
    if (mod === 'os') {
      const realOS = require('os');
      return new Proxy(realOS, {
        get(target: any, prop: string | symbol) {
          const name = String(prop);
          if (['userInfo', 'homedir', 'hostname', 'networkInterfaces'].includes(name)) {
            addThreat('OS_INFO_LEAK', 'LOW', `Access to os.${name}`, name);
          }
          return Reflect.get(target, prop);
        },
      });
    }

    // Default: block unknown modules
    recordApi(`require('${mod}')`, [mod], true);
    throw new Error(`Sentinel sandbox: module '${mod}' is not available`);
  }

  // ------------------------------------------------------------------
  //  Context
  // ------------------------------------------------------------------

  const context = vm.createContext({
    // Standard ECMAScript built-ins
    Array, Object, String, Number, Boolean, Date, Math, JSON, RegExp,
    Map, Set, WeakMap, WeakSet, Promise, Proxy, Reflect, Symbol,
    BigInt, BigInt64Array, BigUint64Array,
    Float32Array, Float64Array, Int8Array, Int16Array, Int32Array,
    Uint8Array, Uint8ClampedArray, Uint16Array, Uint32Array,
    DataView, ArrayBuffer, SharedArrayBuffer,
    Error, TypeError, RangeError, SyntaxError, ReferenceError,
    EvalError, URIError, AggregateError,
    parseInt, parseFloat, isNaN, isFinite,
    decodeURI, decodeURIComponent, encodeURI, encodeURIComponent,
    Infinity, NaN, undefined,
    globalThis: undefined,

    eval: createSandboxEval(),
    Function: createSandboxFunction(),

    console: createSandboxConsole(),
    require: requireWrapper,
    process: createSandboxProcess(),
    setTimeout: createSafeSetTimeout(),
    clearTimeout: (id: any) => { timerIds.delete(id as any); clearTimeout(id as any); },
    setInterval: createSafeSetInterval(),
    clearInterval: (id: any) => { timerIds.delete(id as any); clearInterval(id as any); },
    fetch: createSandboxFetch(),
    Buffer: createSandboxBuffer(),
    URL, URLSearchParams,
    TextEncoder, TextDecoder,
    queueMicrotask,
    structuredClone,
    crypto: require('crypto'),
    atob: (s: string) => {
      const decoded = Buffer.from(s, 'base64').toString('utf-8');
      base64DecodedContents.push(decoded);
      addThreat('BASE64_DECODE', 'MEDIUM', 'Base64 decode via atob()', s.substring(0, 200));
      if (/require|exec|eval|fetch|process\.env/.test(decoded)) {
        addThreat('BASE64_DECODE_EXEC', 'CRITICAL', 'Base64 decoded string contains executable code patterns', decoded.substring(0, 500));
      }
      return decoded;
    },
    btoa: (s: string) => Buffer.from(s).toString('base64'),

    // Shadow self/global to prevent escape via constructor chains
    self: undefined,
    global: undefined,
    root: undefined,
    GLOBAL: undefined,
  });

  // ------------------------------------------------------------------
  //  Execution
  // ------------------------------------------------------------------

  // Wrap code in async IIFE if it contains top-level await
  // (vm.Script does not support top-level await)
  let scriptCode = code;
  if (/^[\s\S]*?\bawait\b/m.test(code)) {
    scriptCode = `(async () => { ${code} })();`;
  }

  let script: vm.Script;
  try {
    script = new vm.Script(scriptCode, {
      filename: filename || 'sandbox.js',
      lineOffset: 0,
      columnOffset: 0,
    });
  } catch (err: any) {
    addThreat('SANDBOX_PARSE_ERROR', 'LOW', `Code parse error: ${err.message}`, err.stack?.substring(0, 500));
    return {
      threats,
      executionTime: Date.now() - startTime,
      apiCalls,
      networkCalls,
      fileAccesses,
      envAccesses,
      stdout: stdout.join('\n'),
      exitCode: null,
    };
  }

  try {
    const result = script.runInContext(context, { timeout });

    // Handle async results (Promise returned from top-level await)
    if (result instanceof Promise) {
      await Promise.race([
        result,
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error('Async execution timed out')), timeout)
        ),
      ]);
    }
  } catch (err: any) {
    const msg = err.message || String(err);
    const isTimeout = msg.includes('timed out') || msg.includes('execution timed out') ||
                      err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT';

    if (isTimeout) {
      addThreat('SANDBOX_TIMEOUT', 'MEDIUM', `Code execution exceeded ${timeout}ms timeout`, msg);
    } else {
      addThreat('SANDBOX_ERROR', 'INFO', `Code threw: ${msg}`, err.stack?.substring(0, 500));
    }
  }

  // Cleanup timers
  for (const id of timerIds) {
    clearTimeout(id as any);
    clearInterval(id as any);
  }

  // ------------------------------------------------------------------
  //  Post-execution analysis — convert observations to findings
  // ------------------------------------------------------------------

  // Flag env access to sensitive vars
  for (const envVar of envAccesses) {
    if (isSensitiveEnvVar(envVar) && !threats.some(t => t.evidence?.includes(envVar) && t.type === 'ENV_SECRET_ACCESS')) {
      addThreat('ENV_SECRET_ACCESS', 'CRITICAL', `Sensitive env var '${envVar}' was accessed`, envVar);
    }
  }

  // Flag network calls that weren't already flagged above
  for (const nc of networkCalls) {
    if (!threats.some(t => t.evidence?.includes(nc.url) && t.type === 'OUTBOUND_NETWORK')) {
      addThreat('OUTBOUND_NETWORK', 'HIGH', `Outbound network: ${nc.method} ${nc.url}`, nc.url);
    }
  }

  // Flag base64 decode + subsequent code execution chains
  if (base64DecodedContents.length > 0 && apiCalls.some(a => a.api.includes('eval') || a.api.includes('Function'))) {
    if (!threats.some(t => t.type === 'BASE64_EVAL_CHAIN')) {
      addThreat('BASE64_EVAL_CHAIN', 'CRITICAL', 'Base64 decode followed by dynamic code execution', '');
    }
  }

  // Check for heavily obfuscated code via ratio of non-ASCII chars
  const codeStr = code;
  const printable = (codeStr.match(/[a-zA-Z0-9\s{}[\]();,.\-+*/=<>!&|^~?:'"`@#$%\\]/g) || []).length;
  if (codeStr.length > 100 && (codeStr.length - printable) > codeStr.length * 0.4) {
    if (!threats.some(t => t.type === 'HEAVILY_OBFUSCATED_CODE')) {
      addThreat('HEAVILY_OBFUSCATED_CODE', 'MEDIUM', 'Code contains high ratio of obfuscated/encoded characters', '');
    }
  }

  return {
    threats,
    executionTime: Date.now() - startTime,
    apiCalls,
    networkCalls,
    fileAccesses,
    envAccesses,
    stdout: stdout.join('\n'),
    exitCode,
  };
}
