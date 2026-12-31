'use strict';
/**
 * M1 DRIVER — public entry point consumable by the harness.
 *
 *   driver.analyze(pkg, { m0Verdict }) -> M1Output
 *
 * M1Output carries:
 *   - per-hypothesis tri-state results (H6a real; H6b and H6c legacy registered as UNKNOWN/NOT_IMPLEMENTED)
 *   - provenance graph, contradictions, analyzer stats, completeness
 *   - m0 context (read-only) for differential reporting
 *
 * This is the ONLY surface the harness touches (validation adapter).
 */
const { ingest } = require('./inputAdapter');
const { extractAll } = require('./evidenceFeed');
const { IdentityLayer, liftFacts } = require('./identityLayer');
const { buildProvenanceGraph } = require('./provenanceGraph');
const { proveAll } = require('./proofEngine');
const { ResourceController } = require('./resourceController');
const { implementedIds } = require('./hypothesisRegistry');
const { parseWithRecovery } = require('./parserRecovery');
const { m0VerdictFor } = require('./m0ContextFeed');
const { analyzeExfilCausality } = require('./exfilCausality');

// Files the projection cares about are the same JS entry points the production
// input path ingests (.js/.cjs/.mjs). Non-JS fixture extras (ci.sh, build.yml)
// are parsing artefacts of the frozen corpus, not production scan targets.
const JS_TARGET = /\.(js|cjs|mjs)$/i;

function parserInventory(pkg) {
  const failed = new Set();
  const recovered = new Set();
  for (const f of pkg.files || []) {
    if (!JS_TARGET.test(f.path)) continue;
    const res = parseWithRecovery(String(f.content || ''));
    if (res.mode === 'FAILED') failed.add(f.path);
    else if (res.mode === 'BOUNDED_RECOVERY') recovered.add(f.path);
  }
  return { failed, recovered };
}

function analyze(pkgObjOrOpts, ctx = {}) {
  const memBefore = process.memoryUsage().heapUsed;
  const pkg = pkgObjOrOpts.__normalized ? pkgObjOrOpts : ingest(pkgObjOrOpts);
  const rc = new ResourceController(pkg.limits || {});
  const evidence = extractAll(pkg);
  const identity = new IdentityLayer({ maxAliasHops: rc.maxAliasHops });
  const facts = liftFacts(evidence.observations, identity);
  const graph = buildProvenanceGraph(facts, { maxNodes: rc.maxNodes, maxEdges: rc.maxEdges });
  const inventory = parserInventory(pkg);
  const analysisOpts = {
    ...rc.toOpts(),
    budgetExceeded: rc.budgetExceeded(),
    parserFailedFiles: inventory.failed,
    parserRecoveredFiles: inventory.recovered,
  };
  const hypothesisResults = proveAll(pkg, evidence, analysisOpts);
  const m0 = m0VerdictFor(pkg.id, ctx.verdictTable);
  const memDelta = Math.max(0, process.memoryUsage().heapUsed - memBefore);

  return {
    id: pkg.id,
    observations: evidence.observations,
    exfilCausality: analyzeExfilCausality(pkg),
    provenanceGraph: graph,
    hypothesisResults,
    contradictions: hypothesisResults.flatMap((h) => h.contradictions || []),
    confidence: Math.max(...hypothesisResults.map((h) => h.confidence)),
    latency: rc.timeUsed(),
    memory: memDelta,
    implementedHypotheses: implementedIds(),
    m0Context: m0 ? { verdict: m0.verdict } : null,
    analyzerStats: {
      graphNodes: graph.graphNodes,
      graphEdges: graph.graphEdges,
      budgetUsedMs: rc.timeUsed(),
      mode: 'STANDARD',
    },
    completeness: {
      // overall: H6a result completeness is authoritative for the implemented hypothesis
      analysisComplete: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.analysisComplete,
      analysisTruncated: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.analysisTruncated,
      budgetExceeded: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.budgetExceeded,
      unsupportedConstructs: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.unsupportedConstructs,
      parserRecoveredFiles: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.parserRecoveredFiles,
      unknownReason: hypothesisResults.find((h) => h.hypothesis === 'H6a').completeness.unknownReason,
    },
  };
}

/** harness-callable: normalize raw file sets then analyze */
function analyzeFixtures(fixture, ctx = {}) {
  const src = (fixture.files || []).map((f) => ({ name: f.path, content: f.content }));
  const pkg = ingest({ files: src, id: fixture.id });
  pkg.__normalized = true;
  const m0v = ctx.verdictTable && fixture.id in ctx.verdictTable ? ctx.verdictTable[fixture.id].verdict : null;
  const m0ctx = m0v ? { verdict: m0VerdictFor(fixture.id, ctx.verdictTable) } : null;
  const out = analyze(pkg, ctx);
  out.m0Context = m0ctx;
  return out;
}

module.exports = { analyze, analyzeFixtures, ingest, extractAll, IdentityLayer, liftFacts };