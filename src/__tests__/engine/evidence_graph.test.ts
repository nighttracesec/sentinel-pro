import { describe, it, expect } from 'vitest';
import {
  EvidenceGraph,
  buildEvidenceGraph,
} from '../../lib/scanner/evidence_graph';
import type { ForensicFinding } from '../../types';

const makeFinding = (overrides: Partial<ForensicFinding> = {}): ForensicFinding => ({
  type: 'OS_COMMAND_EXECUTION',
  severity: 'HIGH',
  riskLevel: 8,
  message: 'Test finding',
  _file: 'src/test.ts',
  ...overrides,
});

describe('EvidenceGraph', () => {
  it('adds and retrieves nodes', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'n1', type: 'file', label: 'test.ts', data: {} });
    expect(g.getNode('n1')).toBeDefined();
    expect(g.getNode('n1')!.label).toBe('test.ts');
  });

  it('adds and retrieves edges', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'n1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'n2', type: 'finding', label: 'FINDING', data: {} });
    g.addEdge({ from: 'n1', to: 'n2', relation: 'contains', confidence: 1 });
    const outgoing = g.findOutgoing('n1');
    expect(outgoing).toHaveLength(1);
    expect(outgoing[0].to).toBe('n2');
  });

  it('finds incoming edges', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'n1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'n2', type: 'finding', label: 'FINDING', data: {} });
    g.addEdge({ from: 'n1', to: 'n2', relation: 'contains', confidence: 1 });
    const incoming = g.findIncoming('n2');
    expect(incoming).toHaveLength(1);
    expect(incoming[0].from).toBe('n1');
  });

  it('traverses forward to leaf nodes', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'file1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'find1', type: 'finding', label: 'OS_CMD', data: {}, severity: 8 });
    g.addNode({ id: 'cap1', type: 'capability', label: 'RCE', data: {} });
    g.addEdge({ from: 'file1', to: 'find1', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'find1', to: 'cap1', relation: 'enables', confidence: 0.9 });
    const paths = g.traverseForward('file1');
    expect(paths.length).toBeGreaterThanOrEqual(1);
    expect(paths[0].riskScore).toBe(8);
  });

  it('returns null when no critical path exists', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'n1', type: 'file', label: 'a.ts', data: {} });
    expect(g.findCriticalPath()).toBeNull();
  });

  it('finds backward traversal paths', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'cap1', type: 'capability', label: 'RCE', data: {} });
    g.addNode({ id: 'find1', type: 'finding', label: 'OS_CMD', data: {}, severity: 8 });
    g.addNode({ id: 'file1', type: 'file', label: 'a.ts', data: {} });
    g.addEdge({ from: 'file1', to: 'find1', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'find1', to: 'cap1', relation: 'enables', confidence: 0.9 });
    const paths = g.traverseBackward('cap1');
    expect(paths.length).toBeGreaterThanOrEqual(1);
    expect(paths[0].riskScore).toBe(8);
  });

  it('finds all paths between nodes', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'file1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'find1', type: 'finding', label: 'OS_CMD', data: {}, severity: 8 });
    g.addNode({ id: 'cap1', type: 'capability', label: 'RCE', data: {} });
    g.addNode({ id: 'find2', type: 'finding', label: 'SECRET', data: {}, severity: 5 });
    g.addEdge({ from: 'file1', to: 'find1', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'find1', to: 'cap1', relation: 'enables', confidence: 0.9 });
    g.addEdge({ from: 'file1', to: 'find2', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'find2', to: 'cap1', relation: 'enables', confidence: 0.7 });
    const paths = g.findAllPaths();
    expect(paths.length).toBeGreaterThanOrEqual(1);
    expect(paths.some(p => p.crossFile)).toBe(false);
    expect(paths[0].cumulativeRisk).toBeGreaterThan(0);
  });

  it('finds cross-module paths between different files', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'file1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'file2', type: 'file', label: 'b.ts', data: {} });
    g.addNode({ id: 'find1', type: 'finding', label: 'OS_CMD', data: {}, severity: 8 });
    g.addNode({ id: 'find2', type: 'finding', label: 'SECRET', data: {}, severity: 5 });
    g.addNode({ id: 'cap1', type: 'capability', label: 'RCE', data: {} });
    g.addNode({ id: 'impact1', type: 'impact', label: 'Remote Access', data: {} });
    g.addEdge({ from: 'file1', to: 'find1', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'file2', to: 'find2', relation: 'contains', confidence: 1 });
    g.addEdge({ from: 'find1', to: 'cap1', relation: 'enables', confidence: 0.9 });
    g.addEdge({ from: 'find2', to: 'cap1', relation: 'enables', confidence: 0.7 });
    g.addEdge({ from: 'cap1', to: 'impact1', relation: 'leads_to', confidence: 0.8 });
    const paths = g.findCrossModulePaths();
    expect(paths.length).toBeGreaterThanOrEqual(1);
    expect(paths.some(p => p.crossFile)).toBe(true);
  });

  it('serializes to JSON and back', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'n1', type: 'file', label: 'a.ts', data: { path: 'a.ts' } });
    g.addEdge({ from: 'n1', to: 'n2', relation: 'contains', confidence: 0.5 });
    const json = g.toJSON();
    expect(json.nodes).toHaveLength(1);
    expect(json.edges).toHaveLength(1);
    const restored = EvidenceGraph.fromJSON(json);
    expect(restored.getNode('n1')).toBeDefined();
  });

  it('builds subgraph for a specific file', () => {
    const g = new EvidenceGraph();
    g.addNode({ id: 'file1', type: 'file', label: 'a.ts', data: {} });
    g.addNode({ id: 'find1', type: 'finding', label: 'OS_CMD', data: {}, severity: 8 });
    g.addEdge({ from: 'file1', to: 'find1', relation: 'contains', confidence: 1 });
    const sub = g.subgraphForFile('a.ts');
    expect(sub.getNode('file1')).toBeDefined();
    expect(sub.getNode('find1')).toBeDefined();
  });
});

describe('buildEvidenceGraph', () => {
  it('builds graph from findings with developer link', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/exec.ts' }),
      makeFinding({ type: 'HARDCODED_SECRET', _file: 'src/config.ts' }),
    ];
    const graph = buildEvidenceGraph(findings, ['src/exec.ts', 'src/config.ts'], 'testuser');
    expect(graph.getNode('dev:testuser')).toBeDefined();
    expect(graph.getNode('file:src/exec.ts')).toBeDefined();
    expect(graph.getNode('file:src/config.ts')).toBeDefined();
  });

  it('maps findings to capabilities and impacts', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'SHELL_PIVOT', _file: 'src/exec.ts' }),
    ];
    const graph = buildEvidenceGraph(findings, ['src/exec.ts']);
    const rceNode = graph.getNode('capability:Remote_Code_Execution');
    expect(rceNode).toBeDefined();
    expect(rceNode!.type).toBe('capability');
  });

  it('handles empty findings', () => {
    const graph = buildEvidenceGraph([], [], 'testuser');
    expect(graph.getNode('dev:testuser')).toBeDefined();
  });

  it('skips developer node when no login provided', () => {
    const graph = buildEvidenceGraph([makeFinding()], ['src/test.ts']);
    expect(Array.from(graph.nodes.values()).some(n => n.type === 'developer')).toBe(false);
  });

  it('avoids duplicate file nodes', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ _file: 'src/test.ts' }),
      makeFinding({ type: 'UNSAFE_EVAL', _file: 'src/test.ts' }),
    ];
    const graph = buildEvidenceGraph(findings, ['src/test.ts']);
    const fileNodes = Array.from(graph.nodes.values()).filter(n => n.id === 'file:src/test.ts');
    expect(fileNodes).toHaveLength(1);
  });
});
