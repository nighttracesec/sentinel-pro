'use strict';
/**
 * M1 IDENTITY LAYER.
 * Resolves artifact identity across materializations:
 * value · path · stream · buffer · field · constructor arg · return value ·
 * module reference. Two things are the same artifact iff they share the same
 * identity anchor (an abstract equivalence class ID, not string equality).
 *
 * For H6a (cross-file): we resolve identity by:
 *   1. alias resolution — same variable/field named across statements
 *   2. literal-path canonicalization — same relative path string
 *   3. field-propagation — `this.exePath` set in A, read in B (same identity)
 *   4. require/import target -> module artifact identity
 *
 * Identity anchors are structural, budget-bounded, and never a score.
 */
const pathmod = require('path');

class IdentityLayer {
  constructor(opts = {}) { this.maxAliasHops = opts.maxAliasHops || 8; this.nextId = 1; this.anchors = new Map(); }

  canonPath(p) {
    if (typeof p !== 'string') return p;
    let s = p.replace(/^["']|["']$/g, '').replace(/\\\\/g, '\\');
    return pathmod.normalize(s).replace(/\\/g, '/');
  }

  anchorOf(key) {
    if (key === null || key === undefined) return null;
    if (!this.anchors.has(key)) this.anchors.set(key, 'A' + (this.nextId++));
    return this.anchors.get(key);
  }
}

/**
 * Extract write/exec/require/download relations at the FILE level given the
 * set of observations grouped per file. Returns:
 *   writes:   [{ file, path, anchor, source, obs }]
 *   execs:    [{ file, target, anchor, sink, obs }]
 *   requires: [{ file, target, anchor, obs }]
 *   downloads:[{ file, source, obs }]
 */
function liftFacts(observations, identity) {
  const writes = [], execs = [], requires = [], downloads = [];
  const fileAliases = new Map(); // file -> map of varName -> alias path

  for (const obs of observations) {
    const file = obs.filePath || '';
    switch (obs.kind) {
      case 'write': {
        const arg = obs.arg !== undefined ? String(obs.arg) : '';
        const pathLooks = looksLikePath(arg);
        const anchor = identity.anchorOf(pathmod.normalize(file + '::write::' + (pathLooks || '<dyn>')));
        writes.push({ file, path: pathLooks || arg, pathIsResolved: !!pathLooks, anchor, source: mapSource(obs), obs, payloadLiteral: obs.payloadLiteral || null });
        if (pathLooks) setAlias(fileAliases, file, arg, pathmod.normalize(pathLooks));
        break;
      }
      case 'exec': {
        const targets = obs.args && obs.args.length ? obs.args : [obs.arg];
        const targetList = targets.filter((t) => t !== undefined && t !== null);
        const first = targetList.length ? String(targetList[0]) : '';
        const pathLooks = looksLikePath(first);
        const anchor = identity.anchorOf(pathmod.normalize(file + '::exec::' + (pathLooks || '<dyn>')));
        execs.push({ file, target: pathLooks || first, targetIsResolved: !!pathLooks, anchor, sink: obs.sink || 'exec', obs });
        // spawn/execFile(spawn, [pathArg], ...) → capture additional path-like args
        for (let i = 1; i < targetList.length; i++) {
          const extra = looksLikePath(String(targetList[i]));
          if (extra) execs.push({ file, target: extra, targetIsResolved: true, anchor: identity.anchorOf(pathmod.normalize(file + '::exec2::' + extra)), sink: obs.sink || 'exec', obs });
        }
        if (pathLooks && pathLooks.includes('.')) setAlias(fileAliases, file, first, first);
        break;
      }
      case 'require': {
        const target = obs.resolved || obs.target;
        const p = looksLikePath(String(target));
        const resolved = p || resolveBare(String(target));
        requires.push({ file, target: String(target), resolvedTarget: resolved, anchor: identity.anchorOf(pathmod.normalize(file + '::req::' + (p || resolveBare(String(target)) || String(target)))), pathIsResolved: !!p, obs });
        break;
      }
      case 'import': {
        if (obs.dynamic && obs.source) {
          const p = looksLikePath(String(obs.source));
          requires.push({ file, target: String(obs.source), resolvedTarget: p, anchor: identity.anchorOf(pathmod.normalize(file + '::dynimport::' + (p || String(obs.source)))), pathIsResolved: !!p, dynamic: true, obs });
        }
        break;
      }
      case 'download':
        downloads.push({ file, source: String(obs.arg || obs.api || ''), obs });
        break;
    }
  }
  return { writes, execs, requires, downloads, fileAliases };
}

/** map the observation source (native vs context) */
function mapSource(obs) {
  if (obs.source === 'M0_CONTEXT') return 'M0_CONTEXT';
  return 'M1_NATIVE';
}

function looksLikePath(s) {
  if (typeof s !== 'string') return null;
  const t = s.trim().replace(/^["']|["']$/g, '');
  if (/^https?:\/\//i.test(t)) return null; // URL, not a file path
  if (/^([a-zA-Z]:[\\/]|\.\/|\.\.\/|\/)/.test(t)) return t;
  if (/\.(js|cjs|mjs|json|exe|node|sh|bat|cmd|bin|out|tmp|txt|tgz|zip|wasm)$/i.test(t)) return t;
  if (/[\\/]|\.\.?/.test(t) && !/^(https?|data):/.test(t)) return t;
  return null;
}

/** resolve a bare module specifier to its node_modules file location */
function resolveBare(spec) {
  if (!spec || typeof spec !== 'string') return null;
  const t = spec.trim().replace(/^["']|["']$/g, '');
  if (!t || !/^[a-z@]/.test(t)) return null;
  if (looksLikePath(t)) return null; // already a path
  if (/^(fs|path|os|child_process|net|http|https|url|util|stream|events|buffer|crypto|dns)$/.test(t)) return null; // builtin
  if (/\.(js|cjs|mjs)$/.test(t)) return `node_modules/${t.replace(/\.(js|cjs|mjs)$/, '')}/index.js`;
  const base = t.split('/')[0];
  const rest = t.split('/').slice(1).join('/');
  return `node_modules/${base}${rest ? '/' + rest : ''}/index.js`;
}

function setAlias(fileAliases, file, varName, resolvedPath) {
  if (!fileAliases.has(file)) fileAliases.set(file, new Map());
  fileAliases.get(file).set(varName, resolvedPath);
}

/** helper used by the proof engine to render steps */
function describeObs(obs) {
  return `${obs.kind}${obs.api ? ' ' + obs.api : ''}${obs.arg !== undefined ? ' ' + obs.arg : ''}${obs.target !== undefined ? ' ' + obs.target : ''}`;
}

module.exports = { IdentityLayer, liftFacts, looksLikePath, resolveBare, describeObs };