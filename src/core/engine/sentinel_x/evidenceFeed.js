'use strict';
/**
 * M1 EVIDENCE FEED.
 * Extracts observations (const, call, import, require, write, exec, download,
 * decode, lifecycle, string) from parsed JS ASTs. Uses @babel/parser for
 * tolerant, modern parsing. Produces the observation set the identity layer
 * and provenance graph consume.
 *
 * KEY: observations are PURE extraction. No cross-file identity, no
 * provenance, no scoring — that is downstream. This keeps "the chain exists"
 * (structural) cleanly separated from belief strength.
 */
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default || require('@babel/traverse');

const NETWRK = /http:|https:|fetch|axios|got|request|wget|curl|net\.|request\(|download|get\(/i;
const WRITE_API = ['writeFile','writeFileSync','appendFile','appendFileSync','createWriteStream','writeStream','writeSync','write','createWriteStream'];
const EXEC_API = ['exec','execSync','spawn','spawnSync','execFile','execFileSync','fork','execCommand','run'];
const REQUIRED_IMPORT = /require\(|from ["']|import\(/;

const { parseWithRecovery } = require('./parserRecovery');

function tryParse(src) {
  const res = parseWithRecovery(src);
  if (res.mode === 'FAILED') {
    return { errors: res.errors, program: { body: [] }, comments: [], tokens: [], parserMode: 'FAILED' };
  }
  return {
    errors: [],
    program: res.ast.program || { body: [] },
    comments: res.ast.comments || [],
    tokens: res.ast.tokens || [],
    parserMode: res.mode,
    recoveredFrom: res.recoveredFrom || null,
  };
}

function nameOf(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') return nameOf(node.object) + '.' + nameOf(node.property);
  if (node.type === 'ThisExpression' || node.type === 'Super') return 'this';
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const a = nameOf(node.left); const b = nameOf(node.right);
    if (a !== null && b !== null && a !== undefined && b !== undefined) return String(a) + String(b);
    return null;
  }
  return null;
}

function stringOf(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const a = stringOf(node.left); const b = stringOf(node.right);
    if (a !== null && b !== null) return a + b;
    return null;
  }
  if (node.type === 'TemplateLiteral') {
    // resolve templates whose expressions are string literals or const-resolvable
    let out = '';
    for (let i = 0; i < node.quasis.length; i++) {
      out += node.quasis[i].value.cooked;
      if (node.expressions[i]) {
        const ev = node.expressions[i];
        if (ev.type === 'StringLiteral') out += ev.value;
        else if (ev.type === 'TemplateLiteral') { const s = stringOf(ev); if (s === null) return null; out += s; }
        else return null;
      }
    }
    return out;
  }
  return null;
}

// true if value does not already contain a suspicious path (avoid dup)
/**
 * @param {string} filePath - logical path within package
 * @param {string} src
 * @returns {{filePath:string, observations:any[], unsupported:string[]}}
 */
function extractFile(filePath, src) {
  const observations = [];
  const unsupported = [];
  const full = tryParse(src);
  if (full.errors && full.errors.length) unsupported.push('parse_error:' + full.errors[0]);
  const body = full.program.body || [];
  const flow = [];
  const declMap = new Map();
  const constMap = new Map(); // name -> string literal value (simple const propagation)
  const schemaMap = new Map(); // name -> DNS host schema of a dynamic template literal (H-DNS-1)
  const fileReadMap = new Map(); // name -> path read via readFileSync/readFile (eval/require source)

  const record = (obs) => { obs.filePath = filePath; observations.push(obs); };
  // resolve an argument that may be an Identifier through constMap; also normalize
  const resolveArg = (node) => {
    let v = stringOf(node);
    if (v) return v;
    if (node && node.type === 'NewExpression' && node.callee && node.callee.type === 'Identifier' && /^(String|Boolean|Number)$/.test(node.callee.name)) {
      const inner = node.arguments[0];
      const iv = stringOf(inner) || (inner && inner.type === 'Identifier' && constMap.has(nameOf(inner)) ? constMap.get(nameOf(inner)) : null);
      if (iv) return iv;
    }
    const n = nameOf(node);
    if (n && constMap.has(n)) return constMap.get(n);
    return n;
  };
  // like resolveArg but WITHOUT the identifier-name fallback: returns only a
  // genuine literal value (string literal, +-fold, const-mapped literal), so it
  // can serve as observable artifact BYTES for content identity (C1). null when
  // the value is runtime-computed (fetch result, identifier, ...).
  const literalOf = (node) => {
    const lit = stringOf(node);
    if (lit) return lit;
    if (node && node.type === 'NewExpression' && node.callee && node.callee.type === 'Identifier' && /^(String|Boolean|Number)$/.test(node.callee.name)) {
      const inner = node.arguments[0];
      const iv = stringOf(inner) || (inner && inner.type === 'Identifier' && constMap.has(nameOf(inner)) ? constMap.get(nameOf(inner)) : null);
      if (iv) return iv;
    }
    if (node && node.type === 'Identifier' && constMap.has(nameOf(node))) return constMap.get(nameOf(node));
    return null;
  };
  // H-DNS-1: best-effort static schema of a DNS host expression. `<dyn>` marks
  // runtime-computed segments (template interpolations, identifiers, calls), so a
  // fully dynamic host keeps its static suffix, e.g. `${data}.oastify.com` ->
  // "<dyn>.oastify.com". Observation-only: no exfiltration inference here.
  const hostSchemaOf = (node) => {
    if (!node) return { host: '<dyn>', dynamic: true };
    if (node.type === 'StringLiteral') return { host: node.value, dynamic: false };
    if (node.type === 'TemplateLiteral') {
      let out = '';
      let dyn = false;
      for (let i = 0; i < node.quasis.length; i++) {
        out += node.quasis[i].value.cooked;
        if (node.expressions[i]) { out += '<dyn>'; dyn = true; }
      }
      return { host: out, dynamic: dyn };
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const a = hostSchemaOf(node.left);
      const b = hostSchemaOf(node.right);
      return { host: a.host + b.host, dynamic: a.dynamic || b.dynamic };
    }
    if (node.type === 'Identifier') {
      if (constMap.has(node.name)) return { host: constMap.get(node.name), dynamic: false };
      if (schemaMap.has(node.name)) return { host: schemaMap.get(node.name), dynamic: true };
      return { host: '<dyn>', dynamic: true, alias: node.name };
    }
    if (node.type === 'CallExpression') return { host: '<call:' + (nameOf(node.callee) || '?') + '>', dynamic: true };
    return { host: '<dyn>', dynamic: true };
  };

  // collect import/require declarations first (hoisted, file level)
  const walkTop = (node) => {
    if (!node) return;
    if (node.type === 'VariableDeclaration') for (const d of node.declarations) {
      const nm = nameOf(d.id);
      if (nm) declMap.set(nm, { decl: node.kind === 'const' || node.kind === 'let' || node.kind === 'var' });
    }
  };

  const noteString = (val) => {
    if (val && NETWRK.test(val)) record({ kind: 'string', value: val.slice(0, 120), loc: val.slice(0, 40) });
  };

  // --- real traversal ---
  for (const node of body) {
    walkTop(node);
    const stack = [node];
    while (stack.length) {
      const cur = stack.pop();
      if (!cur || typeof cur.type !== 'string') continue;
      switch (cur.type) {
        case 'ImportDeclaration': {
          const srcv = stringOf(cur.source);
          record({ kind: 'import', source: srcv, specifiers: (cur.specifiers||[]).map((s) => s.local && s.local.name) });
          break;
        }
        case 'ImportExpression':
          record({ kind: 'import', dynamic: true, source: stringOf(cur.source) || '<expr>' });
          break;
        case 'CallExpression': {
          const callee = nameOf(cur.callee);
          // direct require
          if (cur.callee.type === 'Identifier' && cur.callee.name === 'require') {
            const arg = cur.arguments[0];
            record({ kind: 'require', target: resolveArg(arg) || '<expr>', resolved: resolveArg(arg) });
          }
          // indirect require via globalThis["require"] / window["require"] / []["require"] / module.require / process.mainModule.require
          if (cur.callee.type === 'MemberExpression') {
            const cn = nameOf(cur.callee);
            const ind = /(?:globalThis|global|window|this|\[\]|module|process\.mainModule)\s*\.?\s*\[?['"]?require['"]?\]?/i.test(cn || '');
            if (ind) {
              const arg = cur.arguments[0];
              record({ kind: 'require', target: resolveArg(arg) || '<expr>', resolved: resolveArg(arg) });
            }
          }
          // dynamic import(...) parsed as CallExpression under unambiguous/CJS
          if (cur.callee.type === 'Import' || (cur.callee.type === 'Identifier' && cur.callee.name === 'import')) {
            const sp = resolveArg(cur.arguments[0]);
            if (sp) record({ kind: 'import', dynamic: true, source: sp });
          }
          if (callee && REQUIRED_IMPORT.test(callee)) record({ kind: 'require', target: callee });
          // WRITE: Match writeFile, writeFileSync, appendFile, appendFileSync, createWriteStream on any object (including require('fs'))
          // Disambiguate from in-memory stream/buffer writes (res.write, socket.write, decoder.write, this.write)
          const isFsWrite = callee && (
            /(?:^|\.)(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)$/.test(callee) ||
            /^(?:fs|fse|fs_extra|graceful_fs)\.(?:write|writeSync)$/.test(callee)
          );
          if (isFsWrite) {
            record({ kind: 'write', api: callee, arg: resolveArg(cur.arguments[0]), payloadLiteral: literalOf(cur.arguments[1]) });
          }

          // EXEC: child_process exec/spawn/fork
          // Disambiguate from RegExp.prototype.exec and animation/timeline fork
          const isRegexObj = cur.callee.type === 'MemberExpression' && (
            cur.callee.object.type === 'RegExpLiteral' ||
            (cur.callee.object.type === 'Identifier' && /^(?:re|reg|regex|regexp|pattern|matcher|rule|exp|[a-zA-Z0-9_]*exp|[a-zA-Z0-9_]*regex)$/i.test(cur.callee.object.name))
          );
          const isCpFork = callee && !/(?:timeline|tree|repo|git|history)\.fork$/i.test(callee) && (
            callee === 'fork' || /(?:^|\.)(?:child_process|cp|null)\.fork$/.test(callee) || callee.endsWith('.fork')
          );
          const isProcExec = callee && !isRegexObj && (
            /(?:^|\.)(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execCommand|runCommand)$/.test(callee) ||
            isCpFork
          );
          if (isProcExec) {
            const targets = [resolveArg(cur.arguments[0])];
            // execFile(spawn, [path, ...]) — capture path-like array args (the actual exec target)
            if (cur.arguments[1] && cur.arguments[1].type === 'ArrayExpression') {
              for (const el of cur.arguments[1].elements) {
                const v = resolveArg(el);
                if (v) targets.push(v);
              }
            }
            record({ kind: 'exec', api: callee, arg: targets[0], args: targets.filter((t) => t !== undefined && t !== null) });
            // curl -o <file> <url> / wget -O <file> <url> inside the shell string => download->write
            const first = String(targets[0] || '');
            if (first && /https?:|ftp:/i.test(first)) {
              const fm = first.match(/(?:-o|-O)\s+(\S+)\s+(https?:\/\/\S+)/i);
              if (fm) {
                record({ kind: 'download', api: 'shell:curl/wget', arg: fm[2] });
                record({ kind: 'write', api: 'shell:curl/wget', arg: fm[1] });
              }
            }
          }
          if (callee === 'eval' || callee === 'Function' || callee === 'new Function' || callee === 'constructor') {
            const a = resolveArg(cur.arguments[0]);
            const fromRead = a && fileReadMap.has(a) ? fileReadMap.get(a) : null;
            // inline evaluation of readFileSync(path) — extract path from nested call
            let inlinePath = null;
            if (!fromRead && cur.arguments[0] && cur.arguments[0].type === 'CallExpression') {
              const rc = nameOf(cur.arguments[0].callee);
              if (rc && /readFile|readFileSync/.test(rc)) {
                const p0 = resolveArg(cur.arguments[0].arguments[0]);
                if (p0) inlinePath = p0;
              }
            }
            record({ kind: 'exec', api: callee, arg: fromRead || inlinePath || a, args: (fromRead || inlinePath) ? [fromRead || inlinePath] : undefined, sink: 'eval' });
          }
          // download: fetch/axios/got/request/http.get/https.get/wget/curl/net. OR any `.get(`/`request(`/`download` with a URL-looking first arg
          const isBind = callee && (callee.endsWith('.bind') || callee === 'bind');
          const isInMemory = /(?:searchParams|headers|cookies|map|cache|config|params|dict|store|schema|registry|scope|options)\.get$/i.test(callee || '');
          const method = (callee || '').split('.').pop();
          const ARRAY_METHODS = /^(filter|map|find|findIndex|forEach|reduce|some|every|slice|push|pop|shift|unshift|join|indexOf|includes|concat|keys|values|entries|assign|split)$/;
          const isExplicitNetClient = !ARRAY_METHODS.test(method) && callee && (
            /^(?:https?|axios|fetch|got|needle|superagent|urllib|request|download|get)$/i.test(callee) ||
            /(?:^|\.)(?:https?|axios|needle|superagent|urllib|req|request|client|agent)\.(?:get|post|put|patch|delete|head|request)\b/i.test(callee) ||
            /^(?:net)\.(?:connect|createConnection)\b/i.test(callee)
          );
          const firstArg = stringOf(cur.arguments[0]) || nameOf(cur.arguments[0]);
          const isUrlArg = firstArg && /^https?:\/\//i.test(String(firstArg));

          if (!isBind && !isInMemory && !ARRAY_METHODS.test(method) && (isExplicitNetClient || isUrlArg)) {
            record({ kind: 'download', api: callee, arg: firstArg });
          }

          // H-DNS-1: DNS egress observation. dns.resolve/resolve* perform real DNS
          // wire queries -> egress network evidence. dns.lookup may be served by the
          // OS resolver without wire traffic -> recorded separately, never conflated.
          // Observation only: it must NOT flip any verdict by itself.
          if (callee && /^(?:dns(?:\.promises)?)\.(?:resolve\w*|lookup\w*)$/.test(callee)) {
            const isResolveOp = /^dns.*\.resolve/.test(callee);
            const hs = hostSchemaOf(cur.arguments[0]);
            record({
              kind: 'network_dns',
              operation: isResolveOp ? 'resolve' : 'lookup',
              api: callee,
              host: hs.host,
              hostDynamic: hs.dynamic,
              egress: isResolveOp,
              loc: cur.loc ? cur.loc.start.line : undefined,
            });
          }
          break;
        }
        case 'NewExpression': {
          const callee = nameOf(cur.callee);
          if (callee === 'Function' || callee === 'constructor') {
            const a = resolveArg(cur.arguments[0]);
            const fromRead = a && fileReadMap.has(a) ? fileReadMap.get(a) : null;
            record({ kind: 'exec', api: callee, arg: fromRead || a, args: fromRead ? [fromRead] : undefined, sink: 'eval' });
          }
          break;
        }
        case 'AssignmentExpression': {
          const left = nameOf(cur.left);
          if (left) declMap.set(left, { assigned: true });
          break;
        }
        case 'VariableDeclarator': {
          const nm = nameOf(cur.id);
          if (nm) declMap.set(nm, { assigned: true });
          const init = cur.init;
          if (nm && init) {
            const lit = stringOf(init);
            if (lit !== null && lit !== undefined) constMap.set(nm, lit);
            // H-DNS-1: fold dynamic template host schemas (e.g. `${d}.oastify.com`) so a
            // later dns.resolve(name, cb) resolves the static suffix for provenance.
            if (nm) {
              const hsch = hostSchemaOf(init);
              if (hsch.dynamic && hsch.host !== '<dyn>') schemaMap.set(nm, hsch.host);
            }
          }
          if (init && init.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require') {
            record({ kind: 'require', target: resolveArg(init.arguments[0]) || '<expr>', resolved: resolveArg(init.arguments[0]) });
          }
          // const code = fs.readFileSync("path") / readFile("path") -> track for eval/Function/require(..) of source
          if (nm && init && init.type === 'CallExpression') {
            const callee2 = nameOf(init.callee);
            if (callee2 && /readFile|readFileSync/.test(callee2)) {
              const rp = resolveArg(init.arguments[0]);
              if (rp && /\.(js|cjs|mjs|json|txt|sh|bin|bat|exe)$/i.test(String(rp))) fileReadMap.set(nm, String(rp));
            }
          }
          break;
        }
      }
      if (cur.comments) for (const c of cur.comments) observeComment(c, record);
      for (const k in cur) {
        const v = cur[k];
        if (Array.isArray(v)) { for (let i = v.length - 1; i >= 0; i--) stack.push(v[i]); }
        else if (v && typeof v.type === 'string') stack.push(v);
      }
    }
  }
  // string literal scans for urls/paths (defense vs myopic traversal)
  for (const node of body) scanStrings(node, record, noteString);
  // lifecycle presence recorded by caller via manifest
  return { filePath, observations, unsupported };
}

const KNOWN_URL_START = /(https?:\/\/|ftp:\/\/|\/tmp\/|\.\/|\.\.\/|\\\\?[a-z]:)/i;
function scanStrings(node, record, noteString) {
  if (!node) return;
  if (node.type === 'StringLiteral') { if (KNOWN_URL_START.test(node.value)) noteString(node.value); return; }
  for (const k in node) {
    if (k === 'loc' || k === 'comments') continue;
    const v = node[k];
    if (Array.isArray(v)) for (const x of v) scanStrings(x, record, noteString);
    else if (v && typeof v.type === 'string') scanStrings(v, record, noteString);
  }
}

function observeComment(c, record) {
  const t = (c && c.value) || '';
  if (!t) return;
  if (NETWRK.test(t)) record({ kind: 'string', value: t.slice(0, 120), loc: 'comment' });
}

function extractAll(pkg) {
  const filesOut = [];
  const all = { observations: [], unsupported: [] };
  for (const f of pkg.files) {
    const r = extractFile(f.path, f.content);
    filesOut.push(r);
    all.observations.push(...r.observations);
    all.unsupported.push(...r.unsupported);
  }
  if (pkg.lifecycle && pkg.lifecycle.commands.length) {
    all.observations.push({ kind: 'lifecycle', commands: pkg.lifecycle.commands });
  }
  let dependencyIdentity;
  try {
    const { buildDependencyIdentity } = require('./dependencyIdentity');
    dependencyIdentity = buildDependencyIdentity(pkg);
  } catch {
    // optional fallback
  }
  return {
    pkg,
    files: filesOut,
    observations: all.observations,
    unsupported: all.unsupported,
    ...(dependencyIdentity ? { dependencyIdentity } : {}),
  };
}

module.exports = { extractAll, extractFile, NETWRK, WRITE_API, EXEC_API };