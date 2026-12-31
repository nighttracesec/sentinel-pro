'use strict';
/**
 * M1 PROVENANCE GRAPH BUILDER.
 * Builds a RELEVANT subgraph (never a whole-package mega-graph — PROGRAPHER/
 * TAPAS lesson). Nodes = URL, NETWORK_RESPONSE, FILE, MODULE, EXEC_TARGET,
 * STRING_VALUE. Edges = DATA, CONTROL, IDENTITY. Budget-bounded.
 */
function buildProvenanceGraph(facts, opts = {}) {
  const maxNodes = opts.maxNodes || 500;
  const maxEdges = opts.maxEdges || 800;
  const nodes = new Map(); // id -> {id,type,file,label}
  const edges = [];
  const addNode = (type, file, label) => {
    const id = `${type}:${file}:${label}`;
    if (!nodes.has(id) && nodes.size < maxNodes) nodes.set(id, { id, type, file, label });
    return id;
  };
  const addEdge = (from, to, type, confidence, native) => {
    if (edges.length >= maxEdges) return;
    edges.push({ from, to, type, confidence, native });
  };

  for (const w of facts.writes) {
    const nUrl = addNode('NETWORK_RESPONSE', w.file, w.source);
    const nFile = addNode('FILE', w.file, String(w.path));
    if (w.source && w.source !== '<dyn>') addEdge(nUrl, nFile, 'DATA', 'strong', true);
  }
  for (const d of facts.downloads) {
    const nUrl = addNode('URL', d.file, d.source);
    addNode('NETWORK_RESPONSE', d.file, d.source);
  }
  for (const e of facts.execs) {
    const nTarget = addNode('EXEC_TARGET', e.file, String(e.target));
    addNode('FILE', e.file, String(e.target));
  }
  for (const r of facts.requires) {
    const nModule = addNode('MODULE', r.file, String(r.target));
    addNode('FILE', r.file, String(r.target));
  }
  return { nodes: [...nodes.values()], edges, graphNodes: nodes.size, graphEdges: edges.length };
}

module.exports = { buildProvenanceGraph };