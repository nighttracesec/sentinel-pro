/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * Cloud-V2 P0 exfiltration capability (contract: cloud-v2/p0/v1).
 *
 * P0 is the CLOSED, verifiable exfiltration predicate:
 *
 *   P0  ⇐  SensitiveSource ∧ CausalPropagation ∧ NetworkSink ∧ StrongTarget
 *
 *   SensitiveSource  ∈ { HIGH_VALUE_SECRET, CREDENTIAL, SENSITIVE_FILE }.
 *                     NEVER GenericEnv (NODE_ENV, PATH, HOME, …), NEVER RECON
 *                     alone (hostname/platform/version), NEVER a blind
 *                     recon-aggregation unless the payload is materially
 *                     sensitive. These red lines are enforced by classifyEnvName /
 *                     the RECON handling — a generic source is NEVER promoted.
 *   CausalPropagation — the sensitive binding's value is a real term of a
 *                     network call expression (file-local, variable-name data
 *                     flow: source → zero or more supported transforms → sink).
 *                     No proximity, no co-occurrence, no blind target matching.
 *   NetworkSink      — http(s).request|get, fetch, request.write/end emitting.
 *   StrongTarget     ∈ { webhook.site, OAST/Burp Collaborator family, hardcoded
 *                     externally-routable public IPv4 }. A weak target only
 *                     DENIES P0; it never triggers.
 *
 * Emission goes through the SAME Evidence Pack v1 contract
 * (evidence-pack/schema/v1 — builder and verifier untouched). PRESENTATION
 * ONLY: this module never feeds scoring, risk orchestration, arbitration or
 * the decision badge. It is a sibling of the M1 shadow: P0 is the product
 * capability that refines observed causal flow into a Closed P0 verdict.
 *
 * Honest limits (v1): file-local linear data flow by variable identity; no
 * interprocedural or cross-file tracking; DNS of the sink host is never
 * resolved. Anything not observed is NOT_ENTAILED/UNKNOWN, never inferred.
 */
import type { M1EvidenceBlock, M1ExfilEvidence, M1Verdict, EvidencePack } from '@/types';
import type { PRFileLike } from '@/core/engine/m1_shadow_adapter';
import { buildEvidencePack } from './evidence_pack';

export const CLOUD_V2_P0_CONTRACT_VERSION = 'cloud-v2/p0/v1';
export const P0_HYPOTHESIS = 'P0-EXFIL-DATA';

export type P0SourceClass = 'HIGH_VALUE_SECRET' | 'CREDENTIAL' | 'SENSITIVE_FILE';
export type P0TargetClass = 'WEBHOOK_SITE' | 'OAST' | 'HARDCODED_PUBLIC_IP';

export const P0_SOURCE_CLASSES: readonly P0SourceClass[] = ['HIGH_VALUE_SECRET', 'CREDENTIAL', 'SENSITIVE_FILE'];
export const P0_TARGET_CLASSES: readonly P0TargetClass[] = ['WEBHOOK_SITE', 'OAST', 'HARDCODED_PUBLIC_IP'];

const P0_SOURCE_CLASS_SET = new Set<string>(P0_SOURCE_CLASSES);

/** Env var names that carry high-value material (CREDENTIAL). Barely matches generic names. */
const SENSITIVE_ENV_RE =
    /(AWS_|GITHUB_|STRIPE_|TWILIO_|SENDGRID_|SLACK_|FIREBASE_|DROPBOX_|DATABASE_URL|MONGODB_URI|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|(^|_)TOKEN($|_)|(^|_)KEY($|_))/i;

/** Paths that materially hold secrets/credentials (SENSITIVE_FILE). */
const SENSITIVE_FILE_RE =
    /(\.env([.\-]|$)|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa$|id_dsa$|id_ed25519$|credentials\.json$|service.?account|secret\.(json|ya?ml|txt)$|\.envrc$)/i;

/** Shape of a hardcoded, secret-shaped literal (HIGH_VALUE_SECRET). */
const SECRET_LITERAL_RE = /^(sk-[\w-]{16,}|ghp_[\w]{36}|xox[baprs]-[\w-]+|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{20,}|[a-zA-Z0-9]{40,})$/;

/** Supported data transforms between source and sink (0..n). */
const TRANSFORM_CALL_NAMES = new Set([
    'JSON.stringify',
    'encodeURIComponent',
    'decodeURIComponent',
    'String',
    'btoa',
    'atob',
]);

/** Strong-target OAST / Burp Collaborator suffix families (suffix match). */
const OAST_SUFFIXES = [
    'oast.pro',
    'oast.online',
    'oast.fun',
    'oast.me',
    'oast.site',
    'oast.live',
    'oastify.com',
    'interact.sh',
    'burpcollaborator.net',
];

const MAX_SOURCE_FILES = 200;
const MAX_ENTRY_BYTES = 512 * 1024;
const SOURCE_RE = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;

export interface SourceCandidate {
    class: P0SourceClass | null; // null = discovered but NOT high-value (red line)
    kind: string; // canonical kind emitted on edges (class, or PROCESS_ENV / RECON)
    label: string;
    line: number;
    name: string; // bound variable name ('' when inline-only)
}

export interface SinkCandidate {
    api: string;
    channel: string;
    host: string; // '' when unresolved (honest UNKNOWN)
    line: number;
}

export interface P0Edge {
    filePath: string;
    line: number;
    sourceKinds: string[];
    sourceLabels: string[];
    sinkApi: string;
    channel: string;
    host: string;
    viaSummary: boolean;
    confidence: number;
    transformations: string[];
}

export interface P0Result {
    contractVersion: typeof CLOUD_V2_P0_CONTRACT_VERSION;
    mode: 'REAL' | 'SKIPPED';
    skippedReason?: string;
    hypothesis: typeof P0_HYPOTHESIS;
    verdict: M1Verdict;
    confidence: number;
    reason: string;
    sourceClass: P0SourceClass | null;
    targetClass: P0TargetClass | null;
    source: { kind: string; label: string; line: number } | null;
    transformations: string[];
    sink: { api: string; channel: string; host: string; line: number } | null;
    target: { api: string; channel: string; host: string; line: number } | null;
    causalChain: P0Edge[];
    egressObserved: number;
    execObserved: number;
    sourceCandidates: SourceCandidate[];
    sinkCandidates: SinkCandidate[];
    sourceFiles: string[];
    ruleClosed: boolean;
    limitations: string[];
}

export interface P0PackContext {
    repo: string;
    prNumber: number;
    engineVersion: number;
    decisionHash: string; // orchestrator traceId shape (16 or 64 hex)
    files: PRFileLike[];
}

export interface P0EvidencePackReport {
    p0: P0Result;
    evidencePack: EvidencePack;
}

function sha256Hex(input: string): string {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const crypto = require('crypto');
    return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function normPath(p: string | undefined): string {
    return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/{2,}/g, '/');
}

function propName(node: any): string {
    if (!node?.property) return '';
    const k = node.property;
    if (k.type === 'StringLiteral') return String(k.value);
    return typeof k.name === 'string' ? k.name : '';
}

function fullName(node: any): string {
    if (!node) return '';
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'MemberExpression') return `${fullName(node.object)}.${propName(node)}`;
    return '';
}

function isFsReadCall(node: any): boolean {
    if (!node || node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return false;
    const fn = propName(node.callee);
    const obj = node.callee.object;
    let base = '';
    if (obj.type === 'Identifier') base = obj.name;
    else if (obj.type === 'CallExpression' && fullName(obj.callee) === 'require' && obj.arguments?.[0]?.type === 'StringLiteral') {
        base = String(obj.arguments[0].value);
    }
    return (base === 'fs' || base === 'fs/promises' || base === 'fs-extra') && (fn === 'readFileSync' || fn === 'readFile');
}

function isNetRequestCall(node: any): boolean {
    if (!node || node.type !== 'CallExpression') return false;
    if (node.callee.type === 'Identifier' && node.callee.name === 'fetch') return true;
    if (node.callee.type !== 'MemberExpression') return false;
    const obj = node.callee.object?.type === 'Identifier' ? node.callee.object.name : '';
    const fn = propName(node.callee);
    return (obj === 'http' || obj === 'https' || obj === 'axios') && ['request', 'get', 'post', 'put', 'patch', 'delete'].includes(fn);
}

/** public IPv4 (non-private, non-loopback, non-link-local, non-reserved). */
function isRoutableIPv4(host: string): boolean {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (!m) return false;
    const [a, b, c, d] = m.slice(1).map((s) => Number(s));
    if ([a, b, c, d].some((o) => o < 0 || o > 255)) return false;
    if (a === 10) return false;
    if (a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 0) return false;
    if (a === 224) return false;
    if (a >= 240) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    return true;
}

/** Normalizes a candidate host (scheme/userinfo/port/path removed). */
export function normalizeHost(input: string | null | undefined): string {
    if (!input) return '';
    let h = String(input).trim().toLowerCase();
    h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    h = h.split(/[/?#]/)[0];
    h = h.split('@').pop() || '';
    h = h.replace(/:\d+$/, '');
    return h.replace(/\.$/, '');
}

/** Strong-target classifier. Returns null for generic or unresolved hosts. */
export function classifyTarget(host: string | null | undefined): P0TargetClass | null {
    const h = normalizeHost(host);
    if (!h) return null;
    if (h === 'webhook.site' || h.endsWith('.webhook.site')) return 'WEBHOOK_SITE';
    if (OAST_SUFFIXES.some((s) => h === s || h.endsWith(`.${s}`))) return 'OAST';
    if (isRoutableIPv4(h)) return 'HARDCODED_PUBLIC_IP';
    return null;
}

/** Env-var name → CREDENTIAL, or null (generic env → red line, never a source). */
export function classifyEnvName(name: string): P0SourceClass | null {
    if (!name) return null;
    return SENSITIVE_ENV_RE.test(name) ? 'CREDENTIAL' : null;
}

/** File path → SENSITIVE_FILE, or null. */
export function classifyFilePath(p: string): P0SourceClass | null {
    if (!p) return null;
    return SENSITIVE_FILE_RE.test(p) ? 'SENSITIVE_FILE' : null;
}

/** Secret-shaped literal → HIGH_VALUE_SECRET, or null. */
export function classifySecretLiteral(value: string | null | undefined): P0SourceClass | null {
    if (!value) return null;
    return SECRET_LITERAL_RE.test(value) ? 'HIGH_VALUE_SECRET' : null;
}

interface PerFileAnalysis {
    path: string;
    sources: SourceCandidate[];
    sinks: SinkCandidate[];
    edges: P0Edge[];
    execObserved: number;
}

interface WalkContext {
    path: string;
    fileOf: PerFileAnalysis;
    bindings: Map<string, SourceCandidate[]>;
    urlBindings: Map<string, { host: string; api: string }>;
    requestVars: Map<string, { host: string; api: string }>;
    parents: Map<any, any>;
    declarators: Array<{ name: string; init: any }>;
}

function bindFromParent(ctx: WalkContext, node: any, cand: SourceCandidate): void {
    const p = ctx.parents.get(node);
    const target = p?.type === 'VariableDeclarator' ? p.id : p?.type === 'AssignmentExpression' ? p.left : null;
    if (target?.type === 'Identifier' && target.name) {
        ctx.bindings.set(target.name, [cand]);
    }
}

function walk(node: any, ctx: WalkContext, parent: any): void {
    if (!node || typeof node !== 'object') return;
    ctx.parents.set(node, parent);

    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
        ctx.declarators.push({ name: node.id.name, init: node.init });
        // URL/options string bindings (help resolve sink hosts and weak targets).
        const host = hostOfUrlExpr(node.init, ctx);
        if (host) ctx.urlBindings.set(node.id.name, { host, api: '' });
        // request/response object binding: const req = https.request(url, …)
        if (node.init.type === 'CallExpression' && isNetRequestCall(node.init)) {
            const h = hostOfUrlExpr(node.init.arguments?.[0], ctx);
            ctx.requestVars.set(node.id.name, { host: h || '', api: netApiOf(node.init) });
        }
        // hardcoded secret literal bound to a name
        if (node.init.type === 'StringLiteral') {
            const cls = classifySecretLiteral(String(node.init.value));
            if (cls) {
                const cand: SourceCandidate = { class: cls, kind: cls, label: String(node.init.value).slice(0, 24), line: node.init.start, name: node.id.name };
                ctx.fileOf.sources.push(cand);
                ctx.bindings.set(node.id.name, [cand]);
            }
        }
    }

    // env member reads: process.env.<NAME> (inline OR bound)
    if (node.type === 'MemberExpression' && !node.computed) {
        const prop = propName(node);
        const objChain = fullName(node.object);
        if (objChain === 'process.env' && prop) {
            const cls = classifyEnvName(prop);
            const cand: SourceCandidate = { class: cls, kind: cls ?? 'PROCESS_ENV', label: `process.env.${prop}`, line: node.start, name: '' };
            ctx.fileOf.sources.push(cand);
            ctx.bindings.set(`__inline_env__${prop}`, [cand]);
            bindFromParent(ctx, node, cand);
        }
        // process.version / platform / arch / tid → RECON (never high-value)
        if (node.object.type === 'Identifier' && node.object.name === 'process' && ['version', 'platform', 'arch', 'pid', 'title'].includes(prop)) {
            const cand: SourceCandidate = { class: null, kind: 'RECON', label: `process.${prop}`, line: node.start, name: '' };
            ctx.fileOf.sources.push(cand);
            bindFromParent(ctx, node, cand);
        }
    }

    // fs.readFileSync(<sensitive path>)
    if (node.type === 'CallExpression' && isFsReadCall(node)) {
        const arg0 = node.arguments?.[0];
        const p = arg0?.type === 'StringLiteral' ? String(arg0.value) : '';
        const cls = classifyFilePath(p);
        if (cls) {
            const cand: SourceCandidate = { class: cls, kind: cls, label: p || String(arg0?.value ?? 'fs-read'), line: node.start, name: '' };
            ctx.fileOf.sources.push(cand);
            bindFromParent(ctx, node, cand);
        }
    }

    // os.hostname() / os.userInfo() … → RECON (never high-value)
    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression') {
        const objBase = node.callee.object?.type === 'Identifier' ? node.callee.object.name : '';
        const fn = propName(node.callee);
        if (objBase === 'os' && ['hostname', 'userInfo', 'platform', 'arch', 'type', 'release', 'homedir'].includes(fn)) {
            const cand: SourceCandidate = { class: null, kind: 'RECON', label: `os.${fn}()`, line: node.start, name: '' };
            ctx.fileOf.sources.push(cand);
            bindFromParent(ctx, node, cand);
        }
    }

    // destructure: const { X } = process.env;
    if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init && fullName(node.init) === 'process.env') {
        for (const prop of node.id.properties) {
            if (prop.type !== 'ObjectProperty') continue;
            const key = prop.key?.type === 'StringLiteral' ? String(prop.key.value) : (prop.key?.name as string | undefined);
            const nm = prop.value?.type === 'Identifier' ? prop.value.name : key;
            if (!key || !nm) continue;
            const cls = classifyEnvName(key);
            const cand: SourceCandidate = { class: cls, kind: cls ?? 'PROCESS_ENV', label: `process.env.${key}`, line: node.start, name: nm };
            ctx.fileOf.sources.push(cand);
            ctx.bindings.set(nm, [cand]);
        }
    }

    // network sinks (record but still recurse into args to capture inline sources)
    if (node.type === 'CallExpression' && node.arguments.length > 0 && (isNetRequestCall(node) || fullName(node.callee) === 'fetch')) {
        const api = isNetRequestCall(node) ? netApiOf(node) : 'fetch';
        const host = hostOfUrlExpr(node.arguments[0], ctx);
        ctx.fileOf.sinks.push({ api, channel: 'body', host, line: node.start });
    }
    // request.write(…) / request.end(…) on a tracked request → secondary egress
    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression' && node.arguments.length > 0) {
        const fn = propName(node.callee);
        const obj = node.callee.object;
        if ((fn === 'write' || fn === 'end') && obj.type === 'Identifier' && ctx.requestVars.has(obj.name)) {
            const rv = ctx.requestVars.get(obj.name)!;
            ctx.fileOf.sinks.push({ api: `${rv.api}.${fn}`, channel: 'body', host: rv.host, line: node.start });
        }
    }

    for (const key of Object.keys(node)) {
        const child = node[key];
        if (Array.isArray(child)) {
            for (const c of child) walk(c, ctx, node);
        } else {
            walk(child, ctx, node);
        }
    }
}

function netApiOf(call: any): string {
    const c = call.callee;
    if (c.type === 'Identifier') return c.name;
    const obj = c.object?.type === 'Identifier' ? c.object.name : '';
    const fn = propName(c);
    return `${obj}.${fn}`;
}

function hostOfUrlExpr(expr: any, ctx: WalkContext): string {
    if (!expr) return '';
    if (expr.type === 'StringLiteral') return normalizeHost(String(expr.value));
    if (expr.type === 'TemplateLiteral') {
        const suffix = expr.quasis.map((q: any) => q?.value?.cooked || '').join('');
        return normalizeHost(suffix);
    }
    if (expr.type === 'Identifier') {
        const u = ctx.urlBindings.get(expr.name);
        return u ? u.host : '';
    }
    if (expr.type === 'ObjectExpression') {
        for (const prop of expr.properties) {
            if (prop.type !== 'ObjectProperty') continue;
            const key = prop.key?.type === 'StringLiteral' ? String(prop.key.value) : prop.key?.name;
            if ((key === 'hostname' || key === 'host' || key === 'url') && prop.value?.type === 'StringLiteral') {
                return normalizeHost(String(prop.value.value));
            }
        }
    }
    return '';
}

/** True when `expr` references a bound source name or an inline source member. */
function exprReferences(expr: any, ctx: WalkContext): boolean {
    if (!expr || typeof expr !== 'object') return false;
    if (expr.type === 'Identifier') return ctx.bindings.has(expr.name);
    if (expr.type === 'MemberExpression' && fullName(expr) === 'process.env') return true;
    if (expr.type === 'CallExpression' && isFsReadCall(expr)) return true;
    if (expr.type === 'TemplateLiteral') return expr.expressions.some((e: any) => exprReferences(e, ctx));
    for (const key of Object.keys(expr)) {
        const child = expr[key];
        if (Array.isArray(child)) {
            if (child.some((c) => exprReferences(c, ctx))) return true;
        } else if (exprReferences(child, ctx)) {
            return true;
        }
    }
    return false;
}

/** Names (bound or inline) that carry source candidates referenced by `expr`. */
function referencedSourceKeys(expr: any, ctx: WalkContext): Array<{ key: string; cand: SourceCandidate | null }> {
    const out = new Set<{ key: string; cand: SourceCandidate | null }>();
    const merge = (set: Set<{ key: string; cand: SourceCandidate | null }>, x: { key: string; cand: SourceCandidate | null }): void => {
        if (!Array.from(set).some((e) => e.key === x.key && e.cand?.label === x.cand?.label && e.cand?.kind === x.cand?.kind)) set.add(x);
    };
    const visit = (node: any): void => {
        if (!node || typeof node !== 'object') return;
        if (node.type === 'Identifier') {
            for (const c of ctx.bindings.get(node.name) || []) merge(out, { key: `${node.name}:${c.kind}:${c.label}`, cand: c });
            return;
        }
        if (node.type === 'MemberExpression' && !node.computed) {
            const prop = propName(node);
            if (fullName(node.object) === 'process.env' && prop) {
                const envKey = `__inline_env__${prop}`;
                for (const c of ctx.bindings.get(envKey) || []) merge(out, { key: `${envKey}:${c.kind}:${c.label}`, cand: c });
                return;
            }
        }
        if (node.type === 'CallExpression' && isFsReadCall(node)) {
            for (const c of (ctx.bindings.get('__inline_fs__') || []).concat(genericFsCand(node))) merge(out, { key: `fs:${c.kind}:${c.label}`, cand: c });
            return;
        }
        for (const key of Object.keys(node)) {
            const child = node[key];
            if (Array.isArray(child)) child.forEach(visit);
            else visit(child);
        }
    };
    visit(expr);
    const arr = Array.from(out);
    arr.sort((x, y) => (x.key < y.key ? -1 : x.key > y.key ? 1 : 0));
    return arr;
}

function genericFsCand(node: any): SourceCandidate[] {
    const arg0 = node?.arguments?.[0];
    const p = arg0?.type === 'StringLiteral' ? String(arg0.value) : '';
    const cls = classifyFilePath(p);
    return cls ? [{ class: cls, kind: cls, label: p, line: node?.start ?? 0, name: '' }] : [];
}

function transformationsOn(parents: Map<any, any>, expr: any): string[] {
    const found: string[] = [];
    let node: any = expr;
    let guard = 0;
    while (node && guard++ < 200) {
        const p = parents.get(node);
        if (!p) break;
        if (p.type === 'CallExpression') {
            const c = p.callee;
            if (c?.type === 'Identifier' && TRANSFORM_CALL_NAMES.has(c.name)) found.push(c.name);
            else if (c?.type === 'MemberExpression' && propName(c) === 'toString') found.push('toString');
        }
        node = p;
    }
    return Array.from(new Set(found));
}

function collectTransforms(expr: any): string[] {
    const names: string[] = [];
    const visit = (node: any): void => {
        if (!node || typeof node !== 'object') return;
        if (node.type === 'CallExpression') {
            const c = node.callee;
            const fn = c?.type === 'Identifier' ? c.name : c?.type === 'MemberExpression' ? propName(c) : '';
            if (c?.type === 'Identifier' && TRANSFORM_CALL_NAMES.has(fn)) names.push(fn);
        }
        for (const key of Object.keys(node)) {
            const child = node[key];
            if (Array.isArray(child)) child.forEach(visit);
            else visit(child);
        }
    };
    visit(expr);
    return Array.from(new Set(names));
}

/** Propagates source bindings through intermediate declarators (file-local flow). */
function propagateBindings(ctx: WalkContext): void {
    for (let pass = 0; pass < 5; pass++) {
        let changed = false;
        for (const d of ctx.declarators) {
            if (ctx.bindings.has(d.name)) continue;
            if (isNetRequestCall(d.init)) continue;
            const rel = referencedSourceKeys(d.init, ctx);
            if (rel.length > 0) {
                const cands = rel.map((r) => r.cand).filter((c): c is SourceCandidate => !!c);
                if (cands.length > 0) {
                    ctx.bindings.set(d.name, cands);
                    changed = true;
                }
            }
        }
        if (!changed) break;
    }
}

function findSinkNode(program: any, line: number): any {
    let found: any = null;
    const search = (node: any): void => {
        if (!node || typeof node !== 'object' || found) return;
        if (node.type === 'CallExpression' && node.start === line) {
            found = node;
            return;
        }
        for (const key of Object.keys(node)) {
            const child = node[key];
            if (Array.isArray(child)) child.forEach(search);
            else search(child);
        }
    };
    search(program);
    return found;
}

function countExec(program: any): number {
    let n = 0;
    const visit = (node: any): void => {
        if (!node || typeof node !== 'object') return;
        if (node.type === 'CallExpression') {
            const c = fullName(node.callee);
            const ident = node.callee.type === 'Identifier' ? node.callee.name : '';
            if (c.includes('child_process') || c.includes('.exec') || c.includes('.spawn') || c.includes('.fork') || /^(exec|execSync|spawn|spawnSync|fork)$/.test(ident)) {
                n += 1;
            }
        }
        for (const key of Object.keys(node)) {
            const child = node[key];
            if (Array.isArray(child)) child.forEach(visit);
            else visit(child);
        }
    };
    visit(program);
    return n;
}

/** Mirrors M1's patchToContent so P0 reads the SAME content the artifact carries. */
function patchContent(patch?: string): string | null {
    if (!patch) return null;
    const trimmed = patch.replace(/^\s+|\s+$/g, '');
    if (!trimmed) return null;
    const isUnifiedDiff = (/^---\s/m.test(patch) && /^\+\+\+\s/m.test(patch)) || /^@@\s/m.test(patch);
    if (!isUnifiedDiff) return patch;
    const lines = patch.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.substring(1));
    return lines.length > 0 ? lines.join('\n') : null;
}

function analyzeFile(file: PRFileLike, path: string): PerFileAnalysis {
    const content = patchContent(file.patch || '');
    const empty: PerFileAnalysis = { path, sources: [], sinks: [], edges: [], execObserved: 0 };
    if (!content || content.length > MAX_ENTRY_BYTES) return empty;

    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const recovery = require('./sentinel_x/parserRecovery');
    let program: any = null;
    try {
        program = recovery.parseWithRecovery(content, {}).ast?.program;
    } catch {
        return empty;
    }
    if (!program) return empty;

    const fa: PerFileAnalysis = { path, sources: [], sinks: [], edges: [], execObserved: 0 };
    const ctx: WalkContext = {
        path,
        fileOf: fa,
        bindings: new Map(),
        urlBindings: new Map(),
        requestVars: new Map(),
        parents: new Map(),
        declarators: [],
    };
    walk(program, ctx, null);
    propagateBindings(ctx);
    fa.execObserved = countExec(program);

    // Edges: a network sink whose url/body expression references a source binding.
    for (const sink of fa.sinks) {
        const sinkNode = findSinkNode(program, sink.line);
        const urlArg = sinkNode?.arguments?.[0];
        const bodyArg = sinkNode?.arguments?.[sinkNode.arguments.length - 1] || null;
        const refsUrl = urlArg ? exprReferences(urlArg, ctx) : false;
        const refsBody = bodyArg ? exprReferences(bodyArg, ctx) : false;
        if (!refsUrl && !refsBody) continue;
        const refExpr = refsUrl ? urlArg : bodyArg;
        const srcInfo = referencedSourceKeys(refExpr, ctx);
        if (srcInfo.length === 0) continue;
        const kinds = Array.from(new Set(srcInfo.map((s) => s.cand?.kind ?? 'DATA')));
        const labels = Array.from(new Set(srcInfo.map((s) => s.cand?.label ?? ''))).filter(Boolean);
        const tnames = new Set(transformationsOn(ctx.parents, refExpr));
        for (const s of srcInfo) {
            const dec = s.cand?.name ? ctx.declarators.find((d) => d.name === s.cand!.name) : undefined;
            if (dec) collectTransforms(dec.init).forEach((n) => tnames.add(n));
        }
        fa.edges.push({
            filePath: path,
            line: sink.line,
            sourceKinds: kinds,
            sourceLabels: labels.slice(0, 4),
            sinkApi: sink.api,
            channel: sink.channel,
            host: sink.host,
            viaSummary: false,
            confidence: 1,
            transformations: Array.from(tnames),
        });
    }
    return fa;
}

/**
 * Evaluates the Cloud-V2 P0 predicate over the PR artifact. PRESENTATION ONLY.
 * Never throws: unparseable/oversized files are skipped (honest absence).
 */
export function evaluateP0(ctx: { files: PRFileLike[] }): P0Result {
    const files = Array.isArray(ctx?.files) ? ctx.files : [];
    const base: P0Result = {
        contractVersion: CLOUD_V2_P0_CONTRACT_VERSION,
        mode: 'REAL',
        hypothesis: P0_HYPOTHESIS,
        verdict: 'NOT_ENTAILED',
        confidence: 0,
        reason: '',
        sourceClass: null,
        targetClass: null,
        source: null,
        transformations: [],
        sink: null,
        target: null,
        causalChain: [],
        egressObserved: 0,
        execObserved: 0,
        sourceCandidates: [],
        sinkCandidates: [],
        sourceFiles: [],
        ruleClosed: false,
        limitations: [],
    };

    const selected = files.filter((f) => SOURCE_RE.test(normPath(f.filename || f.path))).slice(0, MAX_SOURCE_FILES);
    if (selected.length === 0) {
        base.mode = 'SKIPPED';
        base.skippedReason = 'NO_JS_FILES';
        base.reason = 'no JS/TS source files in artifact';
        base.limitations.push('no source files analyzed — P0 cannot close');
        return base;
    }

    base.sourceFiles = selected.map((f) => normPath(f.filename || f.path));
    const perFile: PerFileAnalysis[] = [];
    for (const f of selected) {
        perFile.push(analyzeFile(f, normPath(f.filename || f.path)));
    }
    base.sourceCandidates = perFile.flatMap((f) => f.sources);
    base.sinkCandidates = perFile.flatMap((f) => f.sinks);
    base.egressObserved = base.sinkCandidates.length;
    base.execObserved = perFile.reduce((n, f) => n + f.execObserved, 0);
    base.causalChain = perFile.flatMap((f) => f.edges);

    const sensitive = base.sourceCandidates.filter((c) => c.class !== null && P0_SOURCE_CLASS_SET.has(c.class));
    const hasSensitiveSource = sensitive.length > 0;
    const edges = base.causalChain;
    const hasCausalFlow = edges.length > 0;
    const sensitiveEdges = edges.filter((e) => e.sourceKinds.some((k) => P0_SOURCE_CLASS_SET.has(k)));
    const strongEdges = sensitiveEdges.filter((e) => classifyTarget(e.host) !== null);

    if (hasSensitiveSource && hasCausalFlow && strongEdges.length > 0) {
        const best = strongEdges[0];
        base.verdict = 'ENTAILED';
        base.confidence = 1;
        base.ruleClosed = true;
        base.sourceClass = (best.sourceKinds.find((k) => P0_SOURCE_CLASS_SET.has(k)) as P0SourceClass) || null;
        base.targetClass = classifyTarget(best.host);
        base.transformations = best.transformations;
        base.source = { kind: best.sourceKinds.join('+'), label: best.sourceLabels[0] || best.sourceKinds[0], line: best.line };
        base.sink = { api: best.sinkApi, channel: best.channel, host: best.host, line: best.line };
        base.target = { api: best.sinkApi, channel: best.channel, host: best.host, line: best.line };
        base.reason = `P0 closed: ${best.sourceKinds.join('+')} reached strong target (${base.targetClass}) on ${best.host}`;
        base.limitations.push('host resolved from literal URL/options; DNS endpoint verification is out of scope in P0 v1');
    } else if (hasSensitiveSource && hasCausalFlow) {
        if (sensitiveEdges.some((e) => classifyTarget(e.host) === null && e.host !== '')) {
            base.verdict = 'NOT_ENTAILED';
            base.sourceClass = null;
            base.targetClass = null;
            base.reason = 'TARGET_NOT_STRONG: sensitive payload flows to a network sink, but the host is a weak/generic target';
            base.limitations.push('target classified as generic — NOT a Closed P0 (weak targets only deny, never trigger)');
        } else {
            base.verdict = 'UNKNOWN';
            base.confidence = 0.5;
            base.reason = 'TARGET_UNRESOLVED: sensitive payload flows to a network sink, but the sink host could not be resolved';
            base.limitations.push('sink host unresolved — StrongTarget leg cannot be closed (honest UNKNOWN)');
        }
    } else if (hasSensitiveSource) {
        base.verdict = 'NOT_ENTAILED';
        base.reason = 'NO_CAUSAL_FLOW: sensitive payload present, but no observed data flow into a network call';
    } else if (hasCausalFlow) {
        base.verdict = 'NOT_ENTAILED';
        base.reason = 'SOURCE_NOT_HIGH_VALUE: causal flow to a network sink exists (generic env/recon), never promoted to P0';
        base.limitations.push('generic env/recon source — red line: never a high-value source for P0');
    } else {
        base.verdict = 'NOT_ENTAILED';
        base.reason = 'NO_SENSITIVE_SOURCE: no high-value payload observed';
    }
    return base;
}

/** Canonical P0 evidence block (same contract surface M1 blocks use). */
export function buildP0EvidenceBlock(p0: P0Result, filesSha256: string): M1EvidenceBlock {
    const exfil: M1ExfilEvidence | null =
        p0.mode === 'REAL'
            ? {
                  hypothesis: P0_HYPOTHESIS,
                  verdict: p0.verdict,
                  confidence: p0.confidence,
                  reason: p0.reason,
                  source: p0.source,
                  transformations: p0.transformations,
                  target: p0.target,
                  sink: p0.sink,
                  causalChain: p0.causalChain,
                  egressObserved: p0.egressObserved,
                  execObserved: p0.execObserved,
              }
            : null;

    return {
        contractVersion: CLOUD_V2_P0_CONTRACT_VERSION,
        mode: p0.mode,
        verdict: p0.mode === 'REAL' ? { hypothesis: 'P0', verdict: p0.verdict, confidence: p0.confidence, reason: p0.reason } : null,
        exfil,
        artifacts: { filesSha256, artifactSha256: null, sourceFiles: p0.sourceFiles },
    };
}

/**
 * Builds a sealed Evidence Pack v1 for a Cloud-V2 P0 evaluation (PRESENTATION
 * ONLY). Reuses buildEvidencePack untouched — same contract, no new format.
 * `decisionHash` should be an orchestrator traceId (16/64 hex) so hashes.decision
 * satisfies the verifier's trace-shaped rule.
 */
export function buildP0EvidencePack(ctx: P0PackContext): P0EvidencePackReport {
    const p0 = evaluateP0({ files: ctx.files });
    const filesSha256 = sha256Hex(ctx.files.map((f) => f.patch || '').join('\n'));
    const contentHash = sha256Hex(ctx.files.map((f) => `${normPath(f.filename || f.path)}\n${f.patch || ''}`).join('\n'));

    const evidencePack = buildEvidencePack({
        repo: ctx.repo,
        prNumber: ctx.prNumber,
        engineVersion: ctx.engineVersion,
        m1Shadow: undefined,
        report: {
            level1: {
                status: 'REVIEW',
                score: p0.verdict === 'ENTAILED' ? 66 : 0,
                confidence: 'MODERATE',
                riskBandLabel: 'High Risk',
                primarySignal: 'CLOUD_V2_P0',
            },
            level3: {
                hash: ctx.decisionHash,
                content_hash: contentHash,
                rawMathTrace: p0.reason,
                evidence: buildP0EvidenceBlock(p0, filesSha256),
            },
            scan_degraded: false,
        },
    });
    return { p0, evidencePack };
}