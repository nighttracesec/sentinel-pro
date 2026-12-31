'use strict';
/**
 * M1.4-B: H-EXFIL-DATA — Exec-Recon → Data → Network Egress Causality.
 *
 * Demonstrates a causal chain SOURCE → DATA → TRANSFORM/PROPAGATION → NETWORK SINK
 * WITHOUT inferring causality from syntactic proximity. Proximity is not causality:
 * an exec call next to a fetch call yields NOT_ENTAILED unless data actually flows
 * into the sink expression.
 *
 * Scope lock: observation/provenance only. Does NOT touch M0, scoring/risk/
 * arbitration, H6a, thresholds, UNKNOWN semantics, D2, parserRecovery, C2.
 * Verdicts: ENTAILED when at least one verified data-flow edge reaches a network
 * sink; UNKNOWN when a sink references an unresolvable expression; NOT_ENTAILED
 * otherwise. Never manufactures an edge from proximity.
 *
 * Sources (SEED):
 *   execSync/execFileSync/spawnSync result, async exec callback stdout/stderr,
 *   process.env reads, recon (os.*, process.cwd, process.platform/arch/version...).
 * Sinks (NETWORK EGRESS):
 *   http(s).request/get (options.url | options.body/data/json), fetch (url|body),
 *   req.write()/req.end(arg) on tracked request objects.
 * Transforms (PROPAGATION): toString, trim*, replace, toLowerCase/UpperCase,
 *   split, join, slice, substring, concat, encode/decodeURIComponent, atob/btoa,
 *   JSON.stringify, querystring.stringify/encode, Buffer.from, String(...),
 *   template literals, string concatenation (+), object/array wrapping,
 *   Promise.all/Promise.resolve/await.
 */
const { parseWithRecovery } = require('./parserRecovery');

const JS_TARGET = /\.(js|cjs|mjs)$/i;

const EXEC_SYNC = /(?:^|\.)(?:execSync|execFileSync|spawnSync)$/;
const EXEC_ASYNC = /(?:^|\.)(?:exec|spawn|execFile|fork)$/;
const RECON_CALL = /^(?:os|process)\.(?:hostname|userInfo|platform|arch|uptime|homedir|cpus|networkInterfaces|tmpdir|cwd)$/;
const ENV_MEMBER = /^(?:platform|arch|version|title|pid)$/;
const TRANSFORM_METHODS = new Set([
  'toString', 'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase',
  'replace', 'split', 'join', 'concat', 'substring', 'slice', 'normalize',
  'encodeURIComponent', 'decodeURIComponent', 'atob', 'btoa',
]);
const TRANSFORM_FUNCS = new Set([
  'JSON.stringify', 'querystring.stringify', 'querystring.encode',
  'Buffer.from', 'Buffer.byteLength', 'String',
  'encodeURIComponent', 'decodeURIComponent', 'atob', 'btoa',
]);
const SINK_NET = /(?:^|\.)(?:https?|http)\.(?:request|get)$/;
const SINK_FETCH = /^(?:fetch|globalThis\.fetch|window\.fetch)$/;
const WRITE_END = /^(?:write|end)$/;
const RESOLVE_NAMES = new Set(['resolve', 'resolves', 'callback', 'cb', 'done']);

const MAX_COMPOSE_ITERS = 8;
const MAX_CHAIN_FNS = 6;

function nameOf(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const o = nameOf(node.object);
    const p = nameOf(node.property);
    if (o !== null && o !== undefined && p !== null && p !== undefined) return String(o) + '.' + String(p);
    return null;
  }
  return null;
}

function lineOf(node) {
  return node && node.loc && node.loc.start ? node.loc.start.line : 0;
}

function mkTaint(sources, transforms) {
  return { kind: 'taint', sources: sources || [], transforms: transforms || [], kindVal: 'scalar' };
}

function mkArray(elements) {
  const t = mkTaint([], []);
  t.kindVal = 'array';
  t.elements = elements;
  return t;
}

const CONST = { kind: 'const' };
const NONE = { kind: 'none' };
function mkUnresolved(name) { return { kind: 'unresolved', name }; }

function isTaint(p) { return p && p.kind === 'taint'; }
function isConst(p) { return p && p.kind === 'const'; }
function isUnres(p) { return p && p.kind === 'unresolved'; }

function unionSources(sources) {
  const seen = new Set();
  const out = [];
  for (const s of sources) {
    const k = s.sourceKind + '|' + s.sourceLabel + '|' + (s.line || 0);
    if (!seen.has(k)) { seen.add(k); out.push(s); }
  }
  return out;
}

function carryTaint(ts, name) {
  const sources = unionSources(ts.flatMap((p) => p.t.sources));
  const transforms = unionTransforms(ts.map((p) => p.t.transforms || []));
  if (transforms.length) {
    const last = transforms[transforms.length - 1];
    if (last !== name) transforms.push(name);
  } else {
    transforms.push(name);
  }
  return mkTaint(sources, transforms);
}

function unionTransforms(lists) {
  const out = [];
  for (const list of lists || []) for (const t of list) if (!out.includes(t)) out.push(t);
  return out;
}

function scopeGet(scope, mapKind, name) {
  let s = scope;
  while (s) {
    if (mapKind === 'taint' && s.taint.has(name)) return s.taint.get(name);
    if (mapKind === 'const' && s.constLit.has(name)) return s.constLit.get(name);
    if (mapKind === 'netReq' && s.netReq.has(name)) return s.netReq.get(name);
    s = s.parent;
  }
  return undefined;
}

function scopeBind(scope, mapKind, name, val) {
  if (mapKind === 'taint') scope.taint.set(name, val);
  else if (mapKind === 'const') scope.constLit.set(name, val);
  else scope.netReq.set(name, val);
}

function makeScope(parent) {
  return { parent: parent || null, taint: new Map(), constLit: new Map(), netReq: new Map() };
}

function describeCall(route, node) {
  const args = (node.arguments || []).length;
  return route + (args ? '(' + args + ' args)' : '()');
}

function hostOf(objExpr) {
  for (const prop of objExpr.properties) {
    if (prop.type === 'ObjectProperty' && /^(hostname|host)$/.test(prop.key.name) && prop.value.type === 'StringLiteral') {
      return prop.value.value;
    }
  }
  return null;
}

function probe(node, scope, ctx) {
  if (!node) return NONE;
  const line = lineOf(node);
  switch (node.type) {
    case 'Identifier': {
      const t = scopeGet(scope, 'taint', node.name);
      if (t) return { kind: 'taint', t };
      if (scopeGet(scope, 'const', node.name) !== undefined) return CONST;
      return mkUnresolved(node.name);
    }
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
    case 'NullLiteral':
    case 'RegExpLiteral':
    case 'BigIntLiteral':
      return CONST;
    case 'TemplateLiteral': {
      const results = node.expressions.map((e) => probe(e, scope, ctx));
      const ts = results.filter(isTaint);
      if (ts.length) return { kind: 'taint', t: carryTaint(ts, 'template') };
      if (results.length && results.every(isConst)) return CONST;
      if (results.some(isUnres)) return mkUnresolved('template');
      return NONE;
    }
    case 'BinaryExpression': {
      const a = probe(node.left, scope, ctx);
      const b = probe(node.right, scope, ctx);
      const ts = [a, b].filter(isTaint);
      if (ts.length) return { kind: 'taint', t: carryTaint(ts, 'concat') };
      if (isConst(a) && isConst(b)) return CONST;
      if (isUnres(a) || isUnres(b)) return mkUnresolved('bin+' + (isUnres(a) ? a.name : b.name));
      return NONE;
    }
    case 'MemberExpression': {
      const objName = nameOf(node.object);
      const propName = nameOf(node.property);
      const fullName = nameOf(node);
      if (fullName === 'process.env') {
        return { kind: 'taint', t: mkTaint([{ sourceKind: 'PROCESS_ENV', sourceLabel: 'process.env', line }], []) };
      }
      if (objName === 'process' && propName && ENV_MEMBER.test(propName)) {
        return { kind: 'taint', t: mkTaint([{ sourceKind: 'RECON', sourceLabel: 'process.' + propName, line }], []) };
      }
      const base = probe(node.object, scope, ctx);
      if (isTaint(base)) {
        const t = { ...base.t };
        t.sources = [...t.sources];
        return { kind: 'taint', t };
      }
      return NONE;
    }
    case 'CallExpression':
      return probeCall(node, scope, ctx);
    case 'NewExpression': {
      const callee = nameOf(node.callee);
      if (callee === 'String' && node.arguments[0]) return probe(node.arguments[0], scope, ctx);
      return NONE;
    }
    case 'ObjectExpression': {
      const props = [];
      for (const prop of node.properties) {
        if (prop.type === 'SpreadElement') props.push(probe(prop.argument, scope, ctx));
        else props.push(probe(prop.value, scope, ctx));
      }
      const ts = props.filter(isTaint);
      if (ts.length) return { kind: 'taint', t: carryTaint(ts, 'object-field') };
      if (props.some(isUnres)) return mkUnresolved('object');
      if (props.length && props.every(isConst)) return CONST;
      return CONST;
    }
    case 'ArrayExpression': {
      const elements = node.elements.map((e) => (e ? probe(e, scope, ctx) : NONE));
      const ts = elements.filter(isTaint);
      if (ts.length) return { kind: 'taint', t: mkArray(elements) };
      if (elements.some(isUnres)) return mkUnresolved('array');
      return CONST;
    }
    case 'AwaitExpression':
      return probe(node.argument, scope, ctx);
    case 'ConditionalExpression': {
      const ts = [probe(node.consequent, scope, ctx), probe(node.alternate, scope, ctx)].filter(isTaint);
      if (ts.length) return { kind: 'taint', t: carryTaint(ts, 'cond') };
      if (isUnres(node.consequent) || isUnres(node.alternate)) return mkUnresolved('cond');
      return NONE;
    }
    default:
      return NONE;
  }
}

function probeCall(node, scope, ctx) {
  const route = nameOf(node.callee) || '';
  const line = lineOf(node);
  const tail = node.callee && node.callee.type === 'MemberExpression' ? nameOf(node.callee.property) : route.split('.').pop();

  if (EXEC_SYNC.test(route)) {
    return { kind: 'taint', t: mkTaint([{ sourceKind: 'EXEC_RESULT', sourceLabel: describeCall(route, node), line }], []) };
  }
  if (RECON_CALL.test(route)) {
    return { kind: 'taint', t: mkTaint([{ sourceKind: 'RECON', sourceLabel: describeCall(route, node), line }], []) };
  }
  if (tail && TRANSFORM_METHODS.has(tail) && node.callee && node.callee.type === 'MemberExpression') {
    const recv = probe(node.callee.object, scope, ctx);
    const argTs = node.arguments.map((a) => probe(a, scope, ctx)).filter(isTaint);
    const ts = [recv, ...argTs].filter(isTaint);
    if (ts.length) return { kind: 'taint', t: carryTaint(ts, tail) };
  }
  if (TRANSFORM_FUNCS.has(route)) {
    const ts = node.arguments.map((a) => probe(a, scope, ctx)).filter(isTaint);
    if (ts.length) return { kind: 'taint', t: carryTaint(ts, route.split('.').pop()) };
  }
  if (route === 'Promise.all' || route === 'Promise.resolve') {
    const ts = node.arguments.map((a) => probe(a, scope, ctx)).filter(isTaint);
    if (ts.length) return ts[0];
    if (node.arguments.some(isUnres)) return mkUnresolved('Promise.all');
    return NONE;
  }
  const sum = ctx.funcSummaries.get(route) || (tail ? ctx.funcSummaries.get(tail) : undefined);
  if (sum && sum.sourceFactory) {
    return { kind: 'taint', t: mkTaint([{ sourceKind: sum.sourceFactory, sourceLabel: route + '(...)', line }], ['via:' + sum.name]) };
  }
  return NONE;
}

function findExecCallback(node) {
  const callee = nameOf(node.callee) || '';
  if (!EXEC_ASYNC.test(callee)) return null;
  const args = node.arguments || [];
  const cb = args[args.length - 1];
  if (cb && (cb.type === 'ArrowFunctionExpression' || cb.type === 'FunctionExpression')) return cb;
  return null;
}

function bindPattern(scope, pattern, probeVal, ctx) {
  if (!pattern) return;
  if (pattern.type === 'Identifier') {
    if (isTaint(probeVal)) scopeBind(scope, 'taint', pattern.name, probeVal.t);
    else if (isConst(probeVal)) scopeBind(scope, 'const', pattern.name, '');
  } else if (pattern.type === 'ArrayPattern' && isTaint(probeVal) && probeVal.t.kindVal === 'array') {
    pattern.elements.forEach((el, i) => {
      if (el) bindPattern(scope, el, probeVal.t.elements[i] || NONE, ctx);
    });
  } else if (pattern.type === 'ObjectPattern' && isTaint(probeVal)) {
    for (const prop of pattern.properties) {
      if (prop.type === 'ObjectProperty') bindPattern(scope, prop.value, probeVal.t.labels ? probeVal.t.labels[prop.key.name] : NONE, ctx);
    }
  }
}

function detectSink(node, scope, ctx, filePath) {
  const route = nameOf(node.callee) || '';
  const line = lineOf(node);
  const args = node.arguments || [];
  const recordEgress = (channel, probeVal, hostHint) => {
    if (isTaint(probeVal)) {
      ctx.edges.push({
        source: probeVal.t,
        sink: { api: route, channel, host: hostHint || null, line },
        confidence: 1.0,
        viaSummary: false,
        filePath,
        sinkLine: line,
      });
    } else if (isUnres(probeVal)) {
      ctx.unresolved.push({ expr: probeVal.name, api: route, channel, line, filePath });
    } else if (isConst(probeVal)) {
      ctx.egressOnly.push({ api: route, channel, line, filePath, reason: 'literal' });
    }
  };

  if (SINK_NET.test(route)) {
    ctx.egressCount++;
    const target = args[0];
    if (target) {
      const tp = probe(target, scope, ctx);
      recordEgress('url', tp);
      if (target.type === 'ObjectExpression') {
        for (const prop of target.properties) {
          if (prop.type === 'ObjectProperty' && /^(body|data|json|params|query)$/.test(prop.key.name)) {
            recordEgress('options.' + prop.key.name, probe(prop.value, scope, ctx), hostOf(target));
          }
        }
      }
    }
    return;
  }
  if (SINK_FETCH.test(route)) {
    ctx.egressCount++;
    if (args[0]) recordEgress('url', probe(args[0], scope, ctx));
    const opts = args[1];
    if (opts && opts.type === 'ObjectExpression') {
      for (const prop of opts.properties) {
        if (prop.type === 'ObjectProperty' && /^(body|data|json)$/.test(prop.key.name)) {
          recordEgress('options.' + prop.key.name, probe(prop.value, scope, ctx));
        }
      }
    }
    return;
  }
  if (node.callee && node.callee.type === 'MemberExpression') {
    const prop = nameOf(node.callee.property);
    if (prop && WRITE_END.test(prop)) {
      const obj = node.callee.object;
      let netReq = null;
      if (obj.type === 'Identifier') netReq = scopeGet(scope, 'netReq', obj.name);
      else if (obj.type === 'CallExpression' && SINK_NET.test(nameOf(obj.callee) || '')) netReq = { api: nameOf(obj.callee) };
      if (netReq) {
        if (args.length && args[0]) {
          ctx.egressCount++;
          recordEgress('req.' + prop + ' body', probe(args[0], scope, ctx));
        }
      }
    }
  }
}

function applySummary(node, scope, ctx) {
  if (!ctx.funcSummaries) return;
  const route = nameOf(node.callee) || '';
  const tail = route.split('.').pop();
  const sum = ctx.funcSummaries.get(route) || (tail ? ctx.funcSummaries.get(tail) : undefined);
  if (!sum) return;
  for (const sp of sum.sinkParams) {
    const argProbe = node.arguments[sp.index] ? probe(node.arguments[sp.index], scope, ctx) : NONE;
    if (isTaint(argProbe)) {
      const edge = {
        source: argProbe.t,
        sink: { api: sp.sinkApi, channel: sp.channel, host: sp.host || null, line: sp.line },
        confidence: 0.9,
        viaSummary: true,
        via: sum.name,
        filePath: ctx.filePath,
        sinkLine: sp.line,
      };
      if (ctx.wrapperMode) edge.hops = [sum.name].concat(sp.hops || []);
      ctx.edges.push(edge);
    }
  }
}

function walkFnTree(node, scope, ctx, opts) {
  if (!node || typeof node.type !== 'string') return;
  switch (node.type) {
    case 'CallExpression': {
      const route = nameOf(node.callee) || '';
      if (EXEC_SYNC.test(route) || EXEC_ASYNC.test(route)) {
        ctx.execObserved.push({ route, arg: node.arguments[0] && node.arguments[0].type === 'StringLiteral' ? node.arguments[0].value : '<expr>', line: lineOf(node), filePath: ctx.filePath });
      }
      const cb = findExecCallback(node);
      if (cb) {
        const inner = makeScope(scope);
        (cb.params || []).forEach((p, i) => {
          if (p.type === 'Identifier') {
            if (i === 1 || i === 2) {
              scopeBind(inner, 'taint', p.name, mkTaint([{ sourceKind: 'EXEC_RESULT', sourceLabel: nameOf(node.callee) + ' stdout', line: lineOf(node) }], []));
            } else {
              scopeBind(inner, 'const', p.name, '');
            }
          }
        });
        walkFnTree(cb.body, inner, ctx, opts);
        return;
      }
      if (opts.sinks) detectSink(node, scope, ctx, ctx.filePath);
      if (opts.applySummaries) applySummary(node, scope, ctx);
      const calleeName = nameOf(node.callee);
      if (RESOLVE_NAMES.has(calleeName || '') && node.arguments[0]) {
        const pv = probe(node.arguments[0], scope, ctx);
        if (isTaint(pv)) ctx.directReturn.push(pv.t);
      }
      for (const a of node.arguments || []) walkFnTree(a, scope, ctx, opts);
      if (node.callee) walkFnTree(node.callee, scope, ctx, opts);
      return;
    }
    case 'NewExpression':
      for (const a of node.arguments || []) walkFnTree(a, scope, ctx, opts);
      return;
    case 'ArrowFunctionExpression':
    case 'FunctionExpression':
    case 'FunctionDeclaration': {
      const inner = makeScope(scope);
      (node.params || []).forEach((p) => { if (p.type === 'Identifier') scopeBind(inner, 'const', p.name, ''); });
      walkFnTree(node.body, inner, ctx, opts);
      return;
    }
    case 'VariableDeclaration': {
      for (const d of node.declarations) {
        if (d.init) {
          const initRoute = d.init.type === 'CallExpression' ? nameOf(d.init.callee) || '' : '';
          if (d.id.type === 'Identifier' && SINK_NET.test(initRoute)) {
            scopeBind(scope, 'netReq', d.id.name, { api: initRoute, line: lineOf(d.init) });
          }
          const pv = probe(d.init, scope, ctx);
          bindPattern(scope, d.id, pv, ctx);
          walkFnTree(d.init, scope, ctx, opts);
        }
      }
      return;
    }
    case 'AssignmentExpression': {
      if (node.right) {
        const pv = probe(node.right, scope, ctx);
        if (node.left.type === 'Identifier') {
          if (isTaint(pv)) {
            scope.constLit.delete(node.left.name);
            scopeBind(scope, 'taint', node.left.name, pv.t);
          } else if (isConst(pv)) {
            scope.taint.delete(node.left.name);
            scopeBind(scope, 'const', node.left.name, '');
          }
        }
        walkFnTree(node.right, scope, ctx, opts);
      }
      return;
    }
    case 'ExpressionStatement':
      walkFnTree(node.expression, scope, ctx, opts);
      return;
    case 'AwaitExpression':
      walkFnTree(node.argument, scope, ctx, opts);
      return;
    case 'ReturnStatement': {
      if (node.argument) {
        const pv = probe(node.argument, scope, ctx);
        if (isTaint(pv)) ctx.directReturn.push(pv.t);
        walkFnTree(node.argument, scope, ctx, opts);
      }
      return;
    }
    case 'BlockStatement':
      for (const s of node.body) walkFnTree(s, scope, ctx, opts);
      return;
    case 'TryStatement': {
      walkFnTree(node.block, scope, ctx, opts);
      const taintedAfterBlock = new Map(scope.taint);
      if (node.handler && node.handler.body) {
        walkFnTree(node.handler.body, scope, ctx, opts);
        for (const [k, val] of taintedAfterBlock) {
          if (!scope.taint.has(k)) {
            scope.taint.set(k, val);
            scope.constLit.delete(k);
          }
        }
      }
      if (node.finalizer) walkFnTree(node.finalizer, scope, ctx, opts);
      return;
    }
    case 'IfStatement': {
      walkFnTree(node.consequent, scope, ctx, opts);
      const taintedAfterConsequent = new Map(scope.taint);
      if (node.alternate) {
        walkFnTree(node.alternate, scope, ctx, opts);
        for (const [k, val] of taintedAfterConsequent) {
          if (!scope.taint.has(k)) {
            scope.taint.set(k, val);
            scope.constLit.delete(k);
          }
        }
      }
      return;
    }
    case 'WhileStatement':
      if (node.body) walkFnTree(node.body, scope, ctx, opts);
      return;
    case 'ForStatement':
      if (node.body) walkFnTree(node.body, scope, ctx, opts);
      if (node.update) walkFnTree(node.update, scope, ctx, opts);
      return;
    case 'ForOfStatement':
    case 'ForInStatement':
      if (node.body) walkFnTree(node.body, scope, ctx, opts);
      return;
    case 'SwitchStatement':
      for (const c of node.cases) for (const s of c.consequent) walkFnTree(s, scope, ctx, opts);
      return;
    default:
      for (const k of Object.keys(node)) {
        if (k === 'loc' || k === 'start' || k === 'end' || k === 'comments' || k === 'extra') continue;
        const v = node[k];
        if (Array.isArray(v)) for (const x of v) walkFnTree(x, scope, ctx, opts);
        else if (v && typeof v.type === 'string') walkFnTree(v, scope, ctx, opts);
      }
      return;
  }
}

function summarizeFunction(name, fnNode, opts) {
  opts = opts || {};
  const funcSummaries = opts.funcSummaries || new Map();
  const applySummaries = !!(opts.applySummaries && funcSummaries.size);
  const params = [];
  (fnNode.params || []).forEach((p) => { if (p.type === 'Identifier') params.push(p.name); });
  const bodyStmts = fnNode.body && fnNode.body.type === 'BlockStatement' ? fnNode.body.body : [fnNode.body];
  const fakeBlock = { type: 'BlockStatement', body: bodyStmts };

  const baseCtx = {
    funcSummaries, summaryDepth: opts.summaryDepth || 1, edges: [], unresolved: [], egressOnly: [],
    egressCount: 0, execObserved: [], directReturn: [], lastReqApi: null, filePath: name,
    wrapperMode: applySummaries,
  };
  walkFnTree(fakeBlock, makeScope(null), baseCtx, { sinks: false, applySummaries });

  let sourceFactory = null;
  const kinds = unionSources(baseCtx.directReturn.flatMap((t) => t.sources));
  if (kinds.length && ['EXEC_RESULT', 'PROCESS_ENV', 'RECON'].includes(kinds[0].sourceKind)) {
    sourceFactory = kinds[0].sourceKind;
  }

  const sinkParams = [];
  params.forEach((p, idx) => {
    const sc = makeScope(null);
    scopeBind(sc, 'taint', p, mkTaint([{ sourceKind: 'PARAM_SEED', sourceLabel: 'param:' + p, line: 0 }], []));
    const ctx = {
      funcSummaries, summaryDepth: opts.summaryDepth || 1, edges: [], unresolved: [], egressOnly: [],
      egressCount: 0, execObserved: [], directReturn: [], lastReqApi: null, filePath: name,
      wrapperMode: applySummaries,
    };
    walkFnTree(fakeBlock, sc, ctx, { sinks: true, applySummaries });
    for (const e of ctx.edges) {
      const usesParamSeed = e.source.sources.some((s) => s.sourceKind === 'PARAM_SEED');
      if (usesParamSeed) {
        sinkParams.push({
          index: idx, param: p,
          sinkApi: e.sink.api, channel: e.sink.channel, host: e.sink.host,
          line: e.sink.line,
          hops: (e.hops || []).slice(),
        });
      }
    }
  });

  return { name, params, sourceFactory, sinkParams };
}

function collectFunctionSummaries(body) {
  const summaries = new Map();
  const add = (fname, fnNode) => { if (fname && !summaries.has(fname)) summaries.set(fname, summarizeFunction(fname, fnNode)); };
  const walk = (n) => {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'FunctionDeclaration' && n.id) add(n.id.name, n);
    else if (n.type === 'VariableDeclaration') {
      for (const d of n.declarations) {
        if (d.id && d.id.type === 'Identifier' && d.init && (d.init.type === 'ArrowFunctionExpression' || d.init.type === 'FunctionExpression')) {
          add(d.id.name, d.init);
        }
      }
    }
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'start' || k === 'end' || k === 'comments' || k === 'extra') continue;
      const v = n[k];
      if (Array.isArray(v)) { for (const x of v) walk(x); }
      else if (v && typeof v.type === 'string') walk(v);
    }
  };
  for (const st of body) walk(st);
  return summaries;
}

function collectFunctionNodes(body) {
  const nodes = new Map();
  const add = (fname, fnNode) => { if (fname && !nodes.has(fname)) nodes.set(fname, fnNode); };
  const walk = (n) => {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'FunctionDeclaration' && n.id) add(n.id.name, n);
    else if (n.type === 'VariableDeclaration') {
      for (const d of n.declarations) {
        if (d.id && d.id.type === 'Identifier' && d.init && (d.init.type === 'ArrowFunctionExpression' || d.init.type === 'FunctionExpression')) {
          add(d.id.name, d.init);
        }
      }
    }
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'start' || k === 'end' || k === 'comments' || k === 'extra') continue;
      const v = n[k];
      if (Array.isArray(v)) { for (const x of v) walk(x); }
      else if (v && typeof v.type === 'string') walk(v);
    }
  };
  for (const st of body) walk(st);
  return nodes;
}

function capHops(hops) {
  const out = [];
  for (const h of hops || []) {
    if (out[out.length - 1] === h) continue;
    if (out.length >= MAX_CHAIN_FNS) break;
    out.push(h);
  }
  return out;
}

function summariesEqual(a, b) {
  if (a.size !== b.size) return false;
  for (const [name, sa] of a) {
    const sb = b.get(name);
    if (!sb) return false;
    if (sa.sourceFactory !== sb.sourceFactory) return false;
    if (JSON.stringify(sa.sinkParams) !== JSON.stringify(sb.sinkParams)) return false;
  }
  return true;
}

function composeSummaries(nodes) {
  const names = Array.from(nodes.keys());
  let summaries = new Map();
  for (const n of names) summaries.set(n, summarizeFunction(n, nodes.get(n), { funcSummaries: new Map(), applySummaries: false }));
  for (let i = 1; i <= MAX_COMPOSE_ITERS; i++) {
    const next = new Map();
    for (const n of names) {
      next.set(n, summarizeFunction(n, nodes.get(n), { funcSummaries: summaries, applySummaries: true, summaryDepth: i + 1 }));
    }
    if (summariesEqual(next, summaries)) { summaries = next; break; }
    summaries = next;
  }
  return summaries;
}

const PRODUCER_LABEL = /^([\w$]+)\(\.\.\.\)$/;

function analyzeWrapperTaintFile(filePath, src) {
  const res = parseWithRecovery(src, {});
  const prog = res.ast && res.ast.program;
  const body = prog && Array.isArray(prog.body) ? prog.body : [];
  const nodes = collectFunctionNodes(body);
  const composed = composeSummaries(nodes);

  const scope = makeScope(null);
  const ctx = {
    funcSummaries: composed,
    summaryDepth: MAX_COMPOSE_ITERS + 1,
    edges: [], unresolved: [], egressOnly: [],
    egressCount: 0, execObserved: [], directReturn: [], lastReqApi: null,
    filePath, wrapperMode: true,
  };
  walkFnTree({ type: 'BlockStatement', body }, scope, ctx, { sinks: true, applySummaries: true });

  const chains = [];
  for (const e of ctx.edges) {
    if (!e.viaSummary) continue;
    const hops = capHops(e.hops || []);
    const source = e.source.sources[0];
    if (!source) continue;
    if (!hops.length) continue;
    let producer = null;
    const m = PRODUCER_LABEL.exec(source.sourceLabel || '');
    if (m && nodes.has(m[1]) && m[1] !== hops[0]) producer = m[1];
    const fnChain = (producer ? [producer] : []).concat(hops);
    chains.push({
      filePath,
      chain: fnChain,
      sink: e.sink,
      sinkCall: e.sink.api,
      source: { sourceKind: source.sourceKind, sourceLabel: source.sourceLabel },
      producer,
      confidence: e.confidence,
      hops,
    });
  }

  const dedup = new Map();
  for (const c of chains) {
    const key = c.filePath + '|' + c.chain.join('>') + '|' + c.sinkCall + '|' + (c.sink.channel || '');
    if (!dedup.has(key)) dedup.set(key, c);
  }

  return { filePath, chains: Array.from(dedup.values()) };
}

function renderWrapperChain(c) {
  return c.chain.map((f) => f + '()').concat([c.sinkCall + '()']).join(' → ');
}

function analyzeWrapperTaint(pkg) {
  const files = [];
  for (const f of pkg.files || []) {
    if (!JS_TARGET.test(f.path) || typeof f.content !== 'string') continue;
    files.push(analyzeWrapperTaintFile(f.path, f.content));
  }
  const chains = files.flatMap((f) => f.chains);
  return {
    hypothesis: 'H6A.2',
    verdict: chains.length ? 'ENTAILED' : 'NOT_ENTAILED',
    confidence: chains.length ? 0.9 : 0,
    why: chains.length
      ? 'WRAPPER_CHAIN: ' + renderWrapperChain(chains[0])
      : 'No wrapper function chain composes a source into a network sink',
    files,
    chains,
  };
}

function analyzeFile(filePath, src) {
  const res = parseWithRecovery(src, {});
  const prog = res.ast && res.ast.program;
  const body = prog && Array.isArray(prog.body) ? prog.body : [];

  const scope = makeScope(null);
  const ctx = {
    funcSummaries: collectFunctionSummaries(body),
    summaryDepth: 0,
    edges: [], unresolved: [], egressOnly: [],
    egressCount: 0, execObserved: [], directReturn: [], lastReqApi: null,
    filePath,
  };

  walkFnTree({ type: 'BlockStatement', body }, scope, ctx, { sinks: true, applySummaries: true });

  return {
    filePath,
    parseMode: res.mode,
    execObserved: ctx.execObserved,
    edges: ctx.edges,
    unresolved: ctx.unresolved,
    egressOnly: ctx.egressOnly,
    egressCount: ctx.egressCount,
    summaries: Array.from(ctx.funcSummaries.entries()).map(([k, v]) => ({ name: k, sourceFactory: v.sourceFactory, sinkParams: v.sinkParams.map((sp) => sp.index) })),
  };
}

function verdictOf(files) {
  const edges = files.flatMap((f) => f.edges);
  const unresolved = files.flatMap((f) => f.unresolved);
  const egressOnly = files.flatMap((f) => f.egressOnly);
  const egressCount = files.reduce((a, f) => a + f.egressCount, 0);
  const execCount = files.reduce((a, f) => a + f.execObserved.length, 0);

  if (edges.length) {
    const confidence = Math.min(1, Math.max(...edges.map((e) => e.confidence || 0.9)));
    return { verdict: 'ENTAILED', confidence, edges, unresolved, egressOnly, egressCount, execCount };
  }
  if (unresolved.length) {
    return { verdict: 'UNKNOWN', confidence: 0.5, edges, unresolved, egressOnly, egressCount, execCount };
  }
  return { verdict: 'NOT_ENTAILED', confidence: 0, edges, unresolved, egressOnly, egressCount, execCount };
}

function whyOf(res) {
  if (res.verdict === 'ENTAILED') {
    const e = res.edges[0];
    const srcs = e.source.sources.map((s) => s.sourceKind + '(' + s.sourceLabel + ')').join('; ');
    return 'DATA_FLOW: ' + srcs + ' -> ' + e.sink.api + ' ' + (e.sink.host ? e.sink.host + ' ' : '') + '(' + e.sink.channel + ')' + (e.viaSummary ? ' via summary ' + e.via : '');
  }
  if (res.verdict === 'UNKNOWN') {
    const u = res.unresolved[0];
    return 'NETWORK EGRESS OBSERVED but data expression at ' + u.api + ' ' + u.channel + " is unresolved ('" + u.expr + "') - cannot prove or refute causality";
  }
  if (res.egressCount > 0) {
    return 'Egress observed (' + res.egressCount + ') but no data-flow edge from any source (exec/env/recon) to a sink - proximity only';
  }
  return 'No network egress sink observed';
}

function analyzeExfilCausality(pkg) {
  const files = [];
  for (const f of pkg.files || []) {
    if (!JS_TARGET.test(f.path) || typeof f.content !== 'string') continue;
    files.push(analyzeFile(f.path, f.content));
  }
  const res = verdictOf(files);
  const sources = unionSources(res.edges.flatMap((e) => e.source.sources));

  const wt = analyzeWrapperTaint(pkg);

  return {
    hypothesis: 'H-EXFIL-DATA',
    verdict: res.verdict,
    confidence: res.confidence,
    why: whyOf(res),
    files,
    sources,
    sinkObservations: res.edges.map((e) => ({ api: e.sink.api, channel: e.sink.channel, host: e.sink.host, line: e.sink.line })),
    egressObserved: res.egressCount,
    execObserved: res.execCount,
    causalEvidence: res,
    wrapperTaint: {
      hypothesis: wt.hypothesis,
      verdict: wt.verdict,
      confidence: wt.confidence,
      why: wt.why,
      chains: wt.chains,
    },
    provenance: {
      source: res.edges.length ? sources[0] : null,
      sourceKind: res.edges.length ? sources[0].sourceKind : null,
      transformations: res.edges.length ? res.edges[0].source.transforms : [],
      sink: res.edges.length ? res.edges[0].sink : null,
      edges: res.edges.map((e) => ({
        filePath: e.filePath,
        line: e.sinkLine || e.sink.line,
        sourceKinds: e.source.sources.map((s) => s.sourceKind),
        sourceLabels: e.source.sources.map((s) => s.sourceLabel),
        sinkApi: e.sink.api,
        channel: e.sink.channel,
        host: e.sink.host,
        viaSummary: !!e.viaSummary,
        confidence: e.confidence,
      })),
      causalEvidence: res.edges,
      verdict: res.verdict,
      confidence: res.confidence,
      why: whyOf(res),
    },
  };
}

module.exports = { analyzeExfilCausality, analyzeWrapperTaint, verdictOf, whyOf };