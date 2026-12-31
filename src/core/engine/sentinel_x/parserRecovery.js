'use strict';
/**
 * SENTINEL-X M1.1-A2: BOUNDED PARSER RECOVERY
 *
 * Implements strict, observable AST recovery for known syntax edge cases
 * (e.g. CommonJS scripts using future-reserved words like "package" as identifiers).
 *
 * Guarantees:
 * 1. Primary parser always runs first without modification.
 * 2. Recovery triggers ONLY on classified, known-recoverable syntax exceptions.
 * 3. Never mutates semantics silently: explicitly tags mode as "BOUNDED_RECOVERY".
 * 4. Zero modification to M0 core.
 */

const parser = require('@babel/parser');

const DEFAULT_PLUGINS = [
  'jsx',
  'classProperties',
  'objectRestSpread',
  'optionalChaining',
  'nullishCoalescingOperator',
  'dynamicImport',
  'topLevelAwait',
];

const DEFAULT_PARSER_OPTS = {
  sourceType: 'unambiguous',
  allowReturnOutsideFunction: true,
  errorRecovery: true,
  plugins: DEFAULT_PLUGINS,
};

/**
 * Parses JavaScript source with observable, bounded recovery.
 *
 * @param {string} src - Raw JavaScript source code
 * @param {Object} [opts] - Parser options override
 * @returns {{ ast: Object|null, mode: 'PRIMARY'|'BOUNDED_RECOVERY'|'FAILED', recoveredFrom?: string, errors: string[] }}
 */
function parseWithRecovery(src, opts = {}) {
  const options = { ...DEFAULT_PARSER_OPTS, ...opts };

  // 1. Primary Parse Pass
  let primaryAst = null;
  let primaryErrors = [];

  try {
    primaryAst = parser.parse(src, options);
    if (primaryAst.errors && primaryAst.errors.length > 0) {
      primaryErrors = primaryAst.errors.map((e) => e.message || String(e));
    }
  } catch (err) {
    primaryErrors = [err.message || String(err)];
  }

  // If primary parse succeeded with zero syntax errors, accept as canonical
  if (primaryAst && primaryErrors.length === 0) {
    return {
      ast: primaryAst,
      mode: 'PRIMARY',
      errors: [],
    };
  }

  // 2. Classify Failure: Check for Recoverable Reserved Word Patterns
  const hasPackageError = primaryErrors.some(
    (e) => e.includes("reserved word 'package'") || e.includes("The keyword 'package' is reserved")
  );

  if (hasPackageError) {
    // Bounded lexical normalization: replace identifier 'package' with '__pkg_ident__'
    // Safe boundary regex: \bpackage\b only matches whole words, not 'packages', 'packageJSON', etc.
    const recoveredSrc = src.replace(/\bpackage\b/g, '__pkg_ident__');

    try {
      const recoveredAst = parser.parse(recoveredSrc, options);
      const remainingErrors = recoveredAst.errors && recoveredAst.errors.length > 0
        ? recoveredAst.errors.map((e) => e.message || String(e))
        : [];

      // If bounded recovery resolved the syntax error
      if (remainingErrors.length === 0) {
        return {
          ast: recoveredAst,
          mode: 'BOUNDED_RECOVERY',
          recoveredFrom: 'RESERVED_WORD_PACKAGE',
          errors: [],
        };
      }
    } catch (_) {
      // Recovery attempt failed; fall through to FAILED
    }
  }

  // 3. Fallback / Unrecovered Syntax Failure
  return {
    ast: primaryAst || { program: { body: [] }, comments: [], tokens: [] },
    mode: 'FAILED',
    errors: primaryErrors,
  };
}

module.exports = {
  parseWithRecovery,
  DEFAULT_PARSER_OPTS,
};
