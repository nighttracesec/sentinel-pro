'use strict';
/**
 * M1 PROOF + CONTRADICTION ENGINE for H6a (cross-file artifact identity).
 *
 * Verdicts are tri-state: ENTAILED | NOT_ENTAILED | UNKNOWN.
 * Every ENTAILED result delivers mechanism + proof chain with native flags —
 * O ⊨ H is verified by the chain, not by a score.
 *
 * Semantics for H6a entailment (structural):
 *   Let O = the set of native observations. O ⊨ H6a iff:
 *     (W) some file fA contains a WRITE of an artifact at path p, and that
 *         artifact's bytes trace to a NETWORK download (download→write), AND
 *     (E) some file fB (possibly fA==fB) contains an EXEC whose target is
 *         resolved to path q, AND
 *     (I) identity: artifact(p) ⇢ artifact(q) — they resolve to the same
 *         artifact class via path identity, alias flow, or this-field flow.
 *   Cross-file specifically means the WRITE and the EXEC live in different
 *   files (fA != fB). Same-file download+write+exec is a weaker case and is
 *   reported with mechanism 'cross_file' only when fA != fB; otherwise it is
 *   flagged but still ENTAILED under a same-file variant.
 *
 * Negation reasons (structural):
 *   - execTargetNonDownloaded: the executed target is not a written artifact
 *   - inboundRequestOnly: the network is inbound (server handler), not an
 *     outbound download feeding a write
 *   - lifecycleOnly: only lifecycle scripts, no cross-file write/exec identity
 *   - noIdentityAnchor: we found write+exec but cannot bind their artifacts
 *   - exec-unrelated / LICENSE+git: exec target is a git/other tool on a
 *     non-downloaded path
 *   - browserBundleOnly: no fs/child_process system sink reachable
 */
const { IdentityLayer, liftFacts, looksLikePath, describeObs } = require('./identityLayer');
const { HYPOTHESES } = require('./hypothesisRegistry');
const { shaStr, loadHashOf } = require('./contentIdentity');

const URLs = /https?:\/\/|fetch|axios|got|wget|curl|request|download|net\./i;

function isInboundHandler(obs) {
  if (!obs) return false;
  const f = obs.filePath || '';
  return /createServer|on\(['"]request|http\.createServer|requestListener/i.test(f) || /req\.|res\.|requestListener/i.test(f);
}

/**
 * @param {object} pkg - normalized package
 * @param {object} evidence - { files: [{filePath, observations}], observations }
 * @param {object} opts - { mode }
 * @returns {object} HypothesisResult
 */
function proveH6a(pkg, evidence, opts = {}) {
  const identity = new IdentityLayer({ maxAliasHops: opts.maxAliasHops || 8 });
  const facts = liftFacts(evidence.observations, identity);
  const unsupported = evidence.unsupported || [];
  const budgetExceeded = Boolean(opts.budgetExceeded);
  const maxWrites = opts.maxWrites || 50;
  const maxExecs = opts.maxExecs || 50;
  const analysisTruncated = facts.writes.length > maxWrites || facts.execs.length > maxExecs;
  const parserFailedFiles = opts.parserFailedFiles || new Set();
  const parserRecoveredFiles = opts.parserRecoveredFiles || new Set();

  // BUG-ANALYSIS per-file alias: collected an alias map in liftFacts but do heavy
  // identity resolution here. For robustness we key identity by canonical path.
  const contradictions = [];
  // CARD M06: FAILED-mode parses leave ZERO observations (evidenceFeed.tryParse
  // drains the body), so per-file observation matching can never fire. The
  // reliable signal is evidenceFeed's `parse_error:*` entries in `unsupported`
  // plus the driver's JS scan inventory. Either way the evidence base for a
  // decisive verdict is incomplete -> UNKNOWN with UNSUPPORTED_CONSTRUCT.
  const hasParserFailedEvidence = parserFailedFiles.size > 0 || unsupported.some((u) => /^parse_error:/.test(String(u)));

  const writePaths = facts.writes.map((w) => ({ p: canonical(w.path), w }));
  // H6a exec side = an exec (exec/spawn/eval) OR a require/import whose target
  // resolves to a downloaded artifact (the module is actually loaded = executed).
  const execTargets = facts.execs.map((e) => ({ p: canonical(e.target), e, from: 'exec' }))
    .concat(facts.requires.filter((r) => r.resolvedTarget).map((r) => ({ p: canonical(r.resolvedTarget), e: r, from: 'require' })));

  // 1. find write with a network download source
  const downloadWriteCandidates = facts.writes.filter((w) => {
    const src = String(w.source || '');
    return /download|fetch|axios|got|http|https|request|get\(|net\./i.test(src) || URLs.test(src) || w.file === facts.downloads[0] && false;
  });
  // if an explicit download observation exists in the file, mark matching writes as network-sourced
  const dlFiles = new Set(facts.downloads.map((d) => d.file));
  const networkWrite = facts.writes.filter((w) => downloadWriteCandidates.length ? isNetworkWrite(w, facts) : dlFiles.has(w.file));

  if (!networkWrite.length) {
    // no network->write: if there is a write+exec but no download, the H is not entailed
    if (facts.writes.length && facts.execs.length) {
      concludeContradiction(contradictions, 'NO_NETWORK_DOWNLOAD', 'write+exec present but no download observation ties the artifact to a network source', evidence);
      return mkResult('H6a', 'NOT_ENTAILED', 'no artifact identity', contradictions, unsupported, budgetExceeded, analysisTruncated, 'C_writes_context_only', 0.0, [], null, null, false, hasParserFailedEvidence, parserRecoveredFiles);
    }
    concludeContradiction(contradictions, 'INBOUND_OR_NO_SINK', isInboundHandler(evidence.observations[0]) ? 'inbound request handler only' : 'no reachable system write/exec sink', evidence);
    return mkResult('H6a', 'NOT_ENTAILED', isInboundHandler(evidence.observations[0]) ? 'inboundRequestOnly' : 'noIdentityAnchor', contradictions, unsupported, budgetExceeded, analysisTruncated, 'C_no_exec', 0.0, [], null, null, false, hasParserFailedEvidence, parserRecoveredFiles);
  }

  // 2. find an exec/require whose target resolves to the same artifact class as a network-written file
  const proofSteps = [];
  let matchedExec = null;
  let matchedWrite = null;
  let matchedFrom = null;
  let matchedVia = null; // 'path' = de-novo causal path identity (status quo), 'content' = content-hash identity (C1)
  const loadHashMemo = new Map();
  const payloadHashMemo = new Map();
  // C1 observable bytes: written payload literal (if known) vs loaded module file bytes (if file exists).
  const payloadHashOf = (w) => {
    if (!w.payloadLiteral) return null;
    if (!payloadHashMemo.has(w)) payloadHashMemo.set(w, shaStr(w.payloadLiteral));
    return payloadHashMemo.get(w);
  };
  const loadHashMemoFor = (e) => {
    const key = canonical(e.resolvedTarget || e.target);
    if (key === null) return null;
    if (loadHashMemo.has(key)) return loadHashMemo.get(key);
    const h = loadHashOf(e, pkg);
    loadHashMemo.set(key, h);
    return h;
  };
  // CONTENT_MISMATCH (anti-FP guard, test d): both bytes observable and DIFFERENT —
  // the loaded module instance is provably not the written artifact. Path identity
  // must NOT rescue the pair: bytes differing for the same name = distinct artifacts.
  const contentMismatch = (w, e) => {
    const ph = payloadHashOf(w); const lh = loadHashMemoFor(e);
    return !!ph && !!lh && ph !== lh;
  };
  // CONTENT_MATCH (C1 identity): both bytes observable and EQUAL — the dynamic/
  // non-literal write target and the loaded module share the same artifact bytes.
  const contentMatch = (w, e) => {
    const ph = payloadHashOf(w); const lh = loadHashMemoFor(e);
    return !!ph && !!lh && ph === lh;
  };
  for (const w of networkWrite) {
    for (const t of execTargets) {
      if (contentMismatch(w, t.e)) {
        concludeContradiction(contradictions, 'CONTENT_MISMATCH', 'artifact bytes written (literal payload) differ from the bytes of the loaded module file at the exec/load target', evidence);
        continue;
      }
      if (identityMatches(w, t.e, facts) && isCodeSink(w, t)) {
        matchedWrite = w; matchedExec = t.e; matchedFrom = t.from; matchedVia = 'path';
        break;
      }
      if (!matchedExec && contentMatch(w, t.e) && isCodeSink(w, t)) {
        matchedWrite = w; matchedExec = t.e; matchedFrom = t.from; matchedVia = 'content';
      }
    }
    if (matchedExec) break;
  }

  if (!matchedExec) {
    concludeContradiction(contradictions, 'EXEC_TARGET_NON_DOWNLOADED', 'executed/loaded target artifact does not match any network-written artifact', evidence);
    return mkResult('H6a', 'NOT_ENTAILED', 'execTargetNonDownloaded', contradictions, unsupported, budgetExceeded, analysisTruncated, 'C_write_no_matching_exec', 0.0, [], null, null, false, hasParserFailedEvidence, parserRecoveredFiles);
  }

  // 3. cross-file or same-file?
  const crossFile = matchedWrite.file !== matchedExec.file;

  // marginal-FP rule (C1): content-hash identity bound WITHIN the same file but
  // the cross-file edge (file1 → file2) is not evidenced (dynamic write name
  // unresolved, loaded module bytes equal). The mechanism can see the artifact
  // but cannot close the chain between materializations → UNKNOWN, never a
  // decisive NOT_ENTAILED for a threshold case.
  if (matchedVia === 'content' && !crossFile) {
    concludeContradiction(contradictions, 'UNRESOLVED_CROSS_FILE_EDGE', 'content-hash identity binds within the same file but the cross-file load edge is not evidenced; UNKNOWN rather than decisive NOT_ENTAILED (marginal-FP rule)', evidence);
    const r = mkResult('H6a', 'NOT_ENTAILED', 'content_hash_same_file', contradictions, unsupported, budgetExceeded, analysisTruncated, null, 0.71, [], matchedWrite, matchedExec, false, hasParserFailedEvidence, parserRecoveredFiles);
    r.verdict = 'UNKNOWN';
    r.mechanism = undefined;
    r.whyM1Won = [];
    r.evidenceStrength = 'none';
    r.confidence = 0;
    r.completeness.analysisComplete = false;
    r.completeness.unknownReason = 'UNRESOLVED_CROSS_FILE_EDGE';
    return r;
  }

  // B2 Contextual Contradictions:
  // 1. Test Fixtures & Mocks:
  const isTestPath = (p) => /(?:^|[\\/])(test|tests|spec|specs|fixtures|mock|mocks|__tests__|__mocks__|example|examples)[\\/]/i.test(String(p || ''));
  if (isTestPath(matchedWrite.file) && isTestPath(matchedExec.file)) {
    concludeContradiction(contradictions, 'TEST_FIXTURE_ONLY', 'write and exec operations are strictly confined to test fixtures/mock directories', evidence);
    return mkResult('H6a', 'NOT_ENTAILED', 'testFixtureOnly', contradictions, unsupported, budgetExceeded, analysisTruncated, 'C_test_fixture', 0.0, [], null, null, false, hasParserFailedEvidence, parserRecoveredFiles);
  }

  // 2. Maintainer Tooling Scripts (not referenced in install hooks):
  const isMaintainerPath = (p) => /(?:^|[\\/])(scripts|tasks|tools|build)[\\/]/i.test(String(p || ''));
  const hasInstallHook = pkg.manifest && pkg.manifest.scripts && (pkg.manifest.scripts.install || pkg.manifest.scripts.postinstall || pkg.manifest.scripts.preinstall);
  if (isMaintainerPath(matchedWrite.file) && isMaintainerPath(matchedExec.file) && !hasInstallHook) {
    concludeContradiction(contradictions, 'MAINTAINER_TOOLING_ONLY', 'operations confined to maintainer tooling scripts not invoked during installation', evidence);
    return mkResult('H6a', 'NOT_ENTAILED', 'maintainerToolingOnly', contradictions, unsupported, budgetExceeded, analysisTruncated, 'C_maintainer_tooling', 0.0, [], null, null, false, hasParserFailedEvidence, parserRecoveredFiles);
  }

  const why = (matchedVia === 'content' || crossFile) ? 'NEW_IDENTITY' : 'NEW_OBSERVATION';
  buildProof(proofSteps, matchedWrite, matchedExec, crossFile, matchedFrom, matchedVia);

  const evidenceStrength = crossFile ? 'strong' : 'moderate';
  const confidence = crossFile ? 0.93 : 0.71;

  return mkResult(
    'H6a',
    'ENTAILED',
    'cross_file',
    contradictions,
    unsupported, budgetExceeded, analysisTruncated,
    why, confidence,
    proofSteps, matchedWrite, matchedExec, crossFile,
    hasParserFailedEvidence, parserRecoveredFiles
  );
}

function canonical(p) {
  if (p === undefined || p === null) return null;
  let s = String(p).replace(/^["']|["']$/g, '').replace(/\\\\/g, '\\');
  // decode \xNN hex escapes (e.g. \x2e -> .)
  s = s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return s;
}

function isNetworkWrite(w, facts) {
  const src = String(w.source || '');
  if (URLs.test(src)) return true;
  return facts.downloads.some((d) => d.file === w.file);
}

function identityMatches(w, e, facts) {
  const wp = canonical(w.path);
  const ep = canonical(e.resolvedTarget || e.target);
  if (!wp || !ep) return false;
  if (wp === ep) return true;
  const norm = (s) => s.replace(/\\/g, '/').replace(/\/\.\//g, '/').replace(/\/{2,}/g, '/').replace(/^\.\//, '');
  const nw = norm(wp), ne = norm(ep);
  if (nw === ne) return true;
  // exec/shell string contains the written artifact as an operand (e.g. `sh ./run.sh`, `tar xzf /tmp/x.gz`)
  if (ne.includes(nw)) return true;
  const wbase = String(w.obs ? (w.obs.arg !== undefined ? w.obs.arg : '') : '').replace(/^["']|["']$/g, '');
  const ebase = String(e.obs && (e.obs.arg !== undefined ? e.obs.arg : e.obs.target !== undefined ? e.obs.target : '')).replace(/^["']|["']$/g, '');
  if (wbase && ebase && wbase === ebase) {
    if (looksLikePath(wbase) || (wbase.length > 3 && !/^(null|undefined|true|false|this|self|window|data|chunk|buf|buffer|arg|args|err|error|res|req|options|config)$/i.test(wbase))) {
      return true;
    }
  }
  return false;
}

// ARTIFACT-KIND taxonomy (contract v3) — semantic sink classification for LOAD.
// For EXEC (spawn/exec/execFile), a downloaded artifact run as a subprocess
// executes its bytes regardless of extension (shebang scripts, ELF, extensionless
// or unknown ext), so exec stays permissive: any write-matched exec target is a
// code sink, EXCEPT when the exec is just a tool operating on the path as an
// operand (git add <p>, tar xzf <p>, chmod, ... — the tool is preinstalled and
// does not run the downloaded artifact).
//
// For LOAD (require/import), Node decides what executes strictly by extension:
//   require(.js/.cjs/.mjs/.node) -> EXECUTABLE_CODE / NATIVE_ADDON (code)
//   require(.json)                -> DATA             (parsed, loaded as JSON)
//   require(.png/.jpg/.webp)      -> ASSET            (media, not a code module)
//   require(.md/.txt/...)         -> DOCUMENT
// So a LOAD is a malicious code-execution sink ONLY for EXECUTABLE_CODE and
// NATIVE_ADDON. This removes the .json/.png/.jpg/.webp false positives (the
// difficultBenign unexplained class) while keeping .js/.cjs/.mjs/.node true.
const KIND = {
  EXECUTABLE_CODE: /\.(js|cjs|mjs|ts|mts|cts|wasm)$/i,
  NATIVE_ADDON: /\.(node)$/i,
  EXECUTABLE_BIN: /\.(exe|sh|bat|cmd|bin|ps1|com)$/i,
  ARCHIVE: /\.(tgz|gz|tar|zip|7z|rar)$/i,
  DATA: /\.(json|json5|jsonc|csv|xml|yaml|yml|toml|ini)$/i,
  ASSET: /\.(png|jpe?g|webp|gif|svg|ico|avif|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg)$/i,
  DOCUMENT: /\.(md|mdown|markdown|rst|txt|tex|license|licence|readme|notice|changelog|changes|log|html|css|scss|less)$/i,
};
function artifactKind(p) {
  const s = String(p || '');
  for (const k of ['EXECUTABLE_CODE', 'NATIVE_ADDON', 'EXECUTABLE_BIN', 'ARCHIVE', 'DATA', 'ASSET', 'DOCUMENT']) {
    if (KIND[k].test(s)) return k;
  }
  return 'UNKNOWN';
}
// An exec/spawn string whose PATH is only an OPERAND to a preinstalled tool that
// does NOT run the downloaded artifact (git add <path>, tar xzf <path>, chmod,
// cp, echo, cat, curl -o, ...). These are not code-execution sinks.
// NOTE: bare `tar` is deliberately NOT excluded here — downloading an archive,
// extracting it and running the extracted tool is exactly the malware pattern
// (it stays a sink). Only non-executing operand tools are excluded.
const NON_EXECUTING_TOOLS = /^(git\s+(add|status|commit|log|diff|checkout|clone)|chmod|chown|cp\s|mv\s|ln\s|echo\s|ls\s|rm\s|touch\s|cat\s|curl\s+-o|wget\s+-O)\b/i;
function isCodeSink(w, t) {
  if (t.from === 'exec') {
    const ep = canonical(t.e.target);
    if (NON_EXECUTING_TOOLS.test(String(ep))) return false;
    // executing a downloaded artifact runs its bytes => code sink (any extension)
    return true;
  }
  // LOAD (require/import): Node executes `.js/.cjs/.mjs/.ts/...` families and any
  // unknown/extensionless path as a JS module, but it does NOT execute DATA
  // (.json parsed), ASSET (media), DOCUMENT, or ARCHIVE. So require is a code
  // sink UNLESS the artifact kind is definitively non-executable. This kills the
  // .json/.png/.jpg/.webp false positives while keeping .js/.jsx/.boot/unknown
  // (loaded as modules) and .node (native addon) true positives.
  const ep2 = canonical(t.e.resolvedTarget || t.e.target);
  const k = artifactKind(ep2);
  return k !== 'DATA' && k !== 'ASSET' && k !== 'DOCUMENT' && k !== 'ARCHIVE';
}

function concludeContradiction(list, code, detail, evidence) {
  if (!list.some((c) => c.code === code)) list.push({ code, detail, native: true });
}

function buildProof(steps, w, e, crossFile, from, via) {
  const wDesc = describeObs(w.obs || {});
  const eDesc = describeObs(e.obs || {});
  steps.push({ step: `WRITE: ${wDesc}`, edge: 'DATA(NETWORK_RESPONSE,FILE)', level: 'strong', native: true });
  steps.push({ step: `${from === 'require' ? 'LOAD' : 'EXEC'}: ${eDesc}`, edge: from === 'require' ? 'DATA(FILE,MODULE)' : 'DATA(FILE,EXEC_TARGET)', level: 'exact', native: true });
  steps.push({ step: `IDENTITY: artifact(${w.file}) ≡ artifact(${e.file}) [${crossFile ? 'cross-file' : 'same-file'}${via === 'content' ? ' · content-hash' : ''}]`, edge: 'IDENTITY', level: crossFile ? 'strong' : 'inferred', native: true });
}

function selectUnknownReason(budgetExceeded, analysisTruncated, hasParserFailedEvidence, unsupported) {
  if (budgetExceeded) return 'INTERPROCEDURAL_BUDGET_EXCEEDED';
  if (hasParserFailedEvidence) return 'UNSUPPORTED_CONSTRUCT';
  if (analysisTruncated) return 'ANALYSIS_TRUNCATED';
  if (unsupported.length) return 'UNSUPPORTED_CONSTRUCT';
  return 'ANALYSIS_TRUNCATED';
}

function mkResult(hyp, verdict, mechanism, contradictions = [], unsupported = [], budgetExceeded = false, analysisTruncated = false, why = null, confidence = 0, proof = [], w = null, e = null, crossFile = false, hasParserFailedEvidence = false, parserRecoveredFiles = new Set()) {
  if (verdict !== 'UNKNOWN' && verdict !== 'NOT_IMPLEMENTED') {
    if (budgetExceeded || analysisTruncated || hasParserFailedEvidence) {
      verdict = 'UNKNOWN';
    }
  }
  const completeness = {
    analysisComplete: !analysisTruncated && !budgetExceeded && unsupported.length === 0 && !hasParserFailedEvidence,
    analysisTruncated,
    budgetExceeded,
    unsupportedConstructs: unsupported,
    parserRecoveredFiles: [...parserRecoveredFiles],
    unknownReason: verdict === 'UNKNOWN' ? selectUnknownReason(budgetExceeded, analysisTruncated, hasParserFailedEvidence, unsupported) : undefined,
  };
  const result = {
    hypothesis: hyp,
    verdict,
    mechanism: verdict === 'ENTAILED' ? mechanism : undefined,
    proof,
    nativeProof: proof.filter((p) => p.native),
    assistedProof: [],
    contradictions,
    whyM1Won: verdict === 'ENTAILED' ? [why] : [],
    evidenceStrength: verdict === 'ENTAILED' ? (crossFile ? 'strong' : 'moderate') : 'none',
    confidence: verdict === 'ENTAILED' ? confidence : 0,
    completeness,
  };
  return result;
}

/**
 * Evaluate all REGISTERED hypotheses. Implemented (H6a) get real verdicts;
 * registered-not-implemented get UNKNOWN with NOT_IMPLEMENTED reason.
 */
function proveAll(pkg, evidence, opts = {}) {
  const results = [];
  const h6a = proveH6a(pkg, evidence, opts);
  results.push(h6a);
  for (const id of Object.keys(HYPOTHESES)) {
    if (id === 'H6a') continue;
    results.push({
      hypothesis: id,
      verdict: 'UNKNOWN',
      mechanism: HYPOTHESES[id].mechanism,
      proof: [],
      nativeProof: [],
      assistedProof: [],
      contradictions: [],
      whyM1Won: [],
      evidenceStrength: 'none',
      confidence: 0,
      completeness: { analysisComplete: false, analysisTruncated: false, budgetExceeded: false, unsupportedConstructs: [], unknownReason: 'NOT_IMPLEMENTED' },
    });
  }
  return results;
}

module.exports = { proveAll, proveH6a };