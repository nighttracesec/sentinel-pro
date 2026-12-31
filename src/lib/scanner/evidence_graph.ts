import type { ForensicFinding } from '@/types';

export type NodeType =
  | 'developer' | 'commit' | 'file' | 'finding'
  | 'capability' | 'exploitation_path' | 'asset' | 'impact'
  | 'component';

export interface EvidenceNode {
  id: string;
  type: NodeType;
  label: string;
  data: Record<string, unknown>;
  severity?: number;
}

export interface EvidenceEdge {
  from: string;
  to: string;
  relation: string;
  confidence: number;
}

export interface PathResult {
  nodes: EvidenceNode[];
  edges: EvidenceEdge[];
  riskScore: number;
  cumulativeRisk: number;
  description: string;
  crossFile: boolean;
}

export class EvidenceGraph {
  nodes: Map<string, EvidenceNode> = new Map();
  edges: EvidenceEdge[] = [];

  addNode(node: EvidenceNode): void {
    this.nodes.set(node.id, node);
  }

  addEdge(edge: EvidenceEdge): void {
    this.edges.push(edge);
  }

  getNode(id: string): EvidenceNode | undefined {
    return this.nodes.get(id);
  }

  findOutgoing(nodeId: string): EvidenceEdge[] {
    return this.edges.filter(e => e.from === nodeId);
  }

  findIncoming(nodeId: string): EvidenceEdge[] {
    return this.edges.filter(e => e.to === nodeId);
  }

  traverseForward(fromId: string): PathResult[] {
    const paths: PathResult[] = [];
    const visit = (currentId: string, visited: Set<string>, pathNodes: EvidenceNode[], pathEdges: EvidenceEdge[], depth: number) => {
      if (visited.has(currentId) || depth > 10) return;
      visited.add(currentId);

      const node = this.nodes.get(currentId);
      if (!node) return;

      pathNodes = [...pathNodes, node];
      const outgoing = this.findOutgoing(currentId);

      if (outgoing.length === 0 || depth >= 10) {
        const fileNodes = pathNodes.filter(n => n.type === 'file');
        const uniqueFiles = new Set(fileNodes.map(n => n.label));
        paths.push({
          nodes: pathNodes,
          edges: pathEdges,
          riskScore: Math.max(...pathNodes.map(n => n.severity || 0)),
          cumulativeRisk: pathNodes.reduce((sum, n) => sum + (n.severity || 0), 0),
          description: pathNodes.map(n => n.label).join(' → '),
          crossFile: uniqueFiles.size > 1,
        });
        return;
      }

      for (const edge of outgoing) {
        const target = this.nodes.get(edge.to);
        if (target) {
          visit(edge.to, new Set(visited), pathNodes, [...pathEdges, edge], depth + 1);
        }
      }
    };

    visit(fromId, new Set(), [], [], 0);
    return paths;
  }

  traverseBackward(fromId: string): PathResult[] {
    const paths: PathResult[] = [];
    const visit = (currentId: string, visited: Set<string>, pathNodes: EvidenceNode[], pathEdges: EvidenceEdge[], depth: number) => {
      if (visited.has(currentId) || depth > 10) return;
      visited.add(currentId);

      const node = this.nodes.get(currentId);
      if (!node) return;

      pathNodes = [...pathNodes, node];
      const incoming = this.findIncoming(currentId);

      if (incoming.length === 0 || depth >= 10) {
        const fileNodes = pathNodes.filter(n => n.type === 'file');
        const uniqueFiles = new Set(fileNodes.map(n => n.label));
        paths.push({
          nodes: pathNodes.reverse(),
          edges: pathEdges.reverse(),
          riskScore: Math.max(...pathNodes.map(n => n.severity || 0)),
          cumulativeRisk: pathNodes.reduce((sum, n) => sum + (n.severity || 0), 0),
          description: pathNodes.map(n => n.label).join(' → '),
          crossFile: uniqueFiles.size > 1,
        });
        return;
      }

      for (const edge of incoming) {
        const target = this.nodes.get(edge.from);
        if (target) {
          visit(edge.from, new Set(visited), pathNodes, [...pathEdges, edge], depth + 1);
        }
      }
    };

    visit(fromId, new Set(), [], [], 0);
    return paths;
  }

  findCriticalPath(): PathResult | null {
    const allPaths: PathResult[] = [];

    for (const [id, node] of this.nodes) {
      if (node.type === 'finding') {
        const forward = this.traverseForward(id);
        allPaths.push(...forward);
        const backward = this.traverseBackward(id);
        allPaths.push(...backward);
      }
      if (node.type === 'asset') {
        const backward = this.traverseBackward(id);
        allPaths.push(...backward);
      }
    }

    if (allPaths.length === 0) return null;

    return allPaths.reduce((a, b) => {
      const aScore = a.riskScore * (a.crossFile ? 1.2 : 1.0) + a.cumulativeRisk * 0.1;
      const bScore = b.riskScore * (b.crossFile ? 1.2 : 1.0) + b.cumulativeRisk * 0.1;
      return aScore > bScore ? a : b;
    });
  }

  findCrossModulePaths(): PathResult[] {
    const capabilityNodes = Array.from(this.nodes.values())
      .filter(n => n.type === 'capability');

    const paths: PathResult[] = [];

    for (const cap of capabilityNodes) {
      const incoming = this.findIncoming(cap.id);
      const outgoing = this.findOutgoing(cap.id);

      const sourceFiles = new Set<string>();
      const targetAssets = new Set<string>();

      for (const edge of incoming) {
        const node = this.nodes.get(edge.from);
        if (node && node.type === 'file') sourceFiles.add(node.label);
        if (node && node.type === 'finding') {
          const fileEdge = this.findIncoming(node.id).find(e => {
            const n = this.nodes.get(e.from);
            return n?.type === 'file';
          });
          if (fileEdge) {
            const fileNode = this.nodes.get(fileEdge.from);
            if (fileNode) sourceFiles.add(fileNode.label);
          }
        }
      }

      for (const edge of outgoing) {
        const node = this.nodes.get(edge.to);
        if (node && (node.type === 'asset' || node.type === 'impact')) {
          targetAssets.add(node.label);
        }
      }

      if (sourceFiles.size > 1 && targetAssets.size > 0) {
        const capNode = this.nodes.get(cap.id);
        if (capNode) {
          const fileNodes = Array.from(sourceFiles).map(f => ({
            id: `file:${f}`,
            type: 'file' as NodeType,
            label: f,
            data: { path: f },
          }));
          const assetNodes = Array.from(targetAssets).map(a => ({
            id: `asset:${a.replace(/\s+/g, '_')}`,
            type: 'asset' as NodeType,
            label: a,
            data: {},
          }));
          paths.push({
            nodes: [...fileNodes, capNode, ...assetNodes],
            edges: [],
            riskScore: capNode.severity || 5,
            cumulativeRisk: (capNode.severity || 5) * sourceFiles.size,
            description: `Cross-module: ${Array.from(sourceFiles).join(', ')} → ${cap.label} → ${Array.from(targetAssets).join(', ')}`,
            crossFile: true,
          });
        }
      }
    }

    return paths.sort((a, b) => b.riskScore - a.riskScore);
  }

  findAllPaths(): PathResult[] {
    const allPaths: PathResult[] = [];

    for (const [id, node] of this.nodes) {
      if (node.type === 'finding' || node.type === 'file') {
        const forward = this.traverseForward(id);
        allPaths.push(...forward);
      }
    }

    const crossModule = this.findCrossModulePaths();
    allPaths.push(...crossModule);

    return allPaths.sort((a, b) => b.cumulativeRisk - a.cumulativeRisk);
  }

  subgraphForFile(filename: string): EvidenceGraph {
    const sub = new EvidenceGraph();
    const fileNodes = Array.from(this.nodes.values()).filter(
      n => n.type === 'file' && n.label === filename
    );

    for (const node of fileNodes) {
      sub.addNode(node);
      const related = new Set<string>();
      const outgoing = this.findOutgoing(node.id);
      const incoming = this.findIncoming(node.id);

      for (const edge of [...outgoing, ...incoming]) {
        const other = edge.from === node.id ? edge.to : edge.from;
        related.add(other);
        sub.addEdge(edge);
      }

      for (const relId of related) {
        const relNode = this.nodes.get(relId);
        if (relNode) sub.addNode(relNode);
      }
    }

    const capabilityNodes = Array.from(sub.nodes.values())
      .filter(n => n.type === 'capability');
    for (const cap of capabilityNodes) {
      const outgoing = this.findOutgoing(cap.id);
      const incoming = this.findIncoming(cap.id);
      for (const edge of [...outgoing, ...incoming]) {
        if (sub.nodes.has(edge.from) || sub.nodes.has(edge.to)) {
          sub.addEdge(edge);
          const other = sub.nodes.has(edge.from) ? edge.to : edge.from;
          const otherNode = this.nodes.get(other);
          if (otherNode) sub.addNode(otherNode);
        }
      }
    }

    return sub;
  }

  toJSON(): { nodes: EvidenceNode[]; edges: EvidenceEdge[] } {
    return {
      nodes: Array.from(this.nodes.values()),
      edges: this.edges,
    };
  }

  static fromJSON(data: { nodes: EvidenceNode[]; edges: EvidenceEdge[] }): EvidenceGraph {
    const g = new EvidenceGraph();
    for (const n of data.nodes) g.addNode(n);
    for (const e of data.edges) g.addEdge(e);
    return g;
  }
}

const CAPABILITY_MAP: Array<{
  types: string[];
  capability: string;
  parent?: string;
}> = [
  { types: ['SHELL_PIVOT', 'OS_COMMAND_EXECUTION', 'OS_COMMAND_INJECTION'], capability: 'Remote Code Execution' },
  { types: ['UNSAFE_EVAL', 'DYNAMIC_REQUIRE'], capability: 'Dynamic Code Execution' },
  { types: ['PROTOTYPE_POLLUTION'], capability: 'Prototype Pollution' },
  { types: ['ENV_SECRET_ACCESS', 'HARDCODED_SECRET', 'POTENTIAL_HARDCODED_SECRET'], capability: 'Credential Access' },
  { types: ['OUTBOUND_NETWORK', 'KNOWN_C2_DOMAIN', 'EXFILTRATION_CHANNEL'], capability: 'C2 Communication' },
  { types: ['DOM_XSS', 'DOM_XSS_INJECTION'], capability: 'Cross-Site Scripting' },
  { types: ['SQL_INJECTION_RISK', 'SQL_INJECTION'], capability: 'SQL Injection' },
  { types: ['MALICIOUS_LIFECYCLE_SCRIPT', 'MALICIOUS_DEPENDENCY'], capability: 'Supply Chain Compromise' },
  { types: ['CREDENTIAL_EXFILTRATION', 'ENV_FILE_LEAK'], capability: 'Data Exfiltration' },
  { types: ['SENSITIVE_PATH_ACCESS'], capability: 'Privilege Escalation' },
  { types: ['DESTRUCTIVE_COMMAND'], capability: 'Destructive Action' },
  { types: ['REGISTRY_POISONING'], capability: 'Registry Poisoning', parent: 'Supply Chain' },
  { types: ['TYPOSQUATTING'], capability: 'Dependency Confusion' },
  { types: ['PHANTOM_DEPENDENCY'], capability: 'Dependency Confusion' },
  { types: ['AGENT_PROMPT_INJECTION', 'AGENT_ENCODED_PAYLOAD', 'AGENT_FRAGMENTED_INSTRUCTION'], capability: 'Agent Manipulation' },
  { types: ['AGENT_MCP_MANIPULATION', 'AGENT_TOOL_MANIPULATION', 'AGENT_ROLE_CONFUSION'], capability: 'Agent Subversion' },
  { types: ['AGENT_SYSTEM_PROMPT_EXTRACTION', 'AGENT_PERMISSION_ESCALATION'], capability: 'Agent Compromise' },
  { types: ['AGENT_HOMOGLYPH_ATTACK'], capability: 'Unicode Attack' },
  { types: ['CRITICAL_COMPONENT_TARGET'], capability: 'Critical Component Targeting' },
  { types: ['EXPLOITATION_PATH', 'CUSTOM_EXPLOITATION_CHAIN'], capability: 'Coordinated Attack' },
  { types: ['DISTRIBUTED_RISK_CONCENTRATION'], capability: 'Risk Concentration' },
  { types: ['UNCERTAINTY_ASSESSMENT'], capability: 'Uncertainty Signal' },
];

const IMPACT_MAP: Record<string, { asset: string; impact: string }> = {
  'Remote Code Execution': { asset: 'Server / Compute', impact: 'Full system compromise, data breach' },
  'Dynamic Code Execution': { asset: 'Application Runtime', impact: 'Arbitrary code execution in context' },
  'Prototype Pollution': { asset: 'JavaScript Runtime', impact: 'Property injection, security bypass' },
  'Credential Access': { asset: 'Credentials / Secrets', impact: 'Account takeover, lateral movement' },
  'C2 Communication': { asset: 'Network / Data', impact: 'Data exfiltration, remote control' },
  'Cross-Site Scripting': { asset: 'End User', impact: 'Session hijacking, phishing' },
  'SQL Injection': { asset: 'Database', impact: 'Data access, modification, or deletion' },
  'Supply Chain Compromise': { asset: 'Build Pipeline', impact: 'Downstream dependency poisoning' },
  'Data Exfiltration': { asset: 'Sensitive Data', impact: 'Data theft, compliance violation' },
  'Privilege Escalation': { asset: 'Access Control', impact: 'Unauthorized privilege gain' },
  'Destructive Action': { asset: 'Infrastructure', impact: 'Service disruption, data loss' },
  'Registry Poisoning': { asset: 'Package Registry', impact: 'Malware distribution to consumers' },
  'Dependency Confusion': { asset: 'Package Resolution', impact: 'Malicious package installation' },
  'Agent Manipulation': { asset: 'AI Agent', impact: 'Agent behavior hijack, tool misuse' },
  'Agent Subversion': { asset: 'AI Agent', impact: 'Agent control compromise, data leakage' },
  'Agent Compromise': { asset: 'AI Agent', impact: 'Full agent takeover, credential theft' },
  'Unicode Attack': { asset: 'Parser / Renderer', impact: 'Visual deception, domain spoofing' },
  'Critical Component Targeting': { asset: 'Core Service', impact: 'Infrastructure breach, data compromise' },
  'Coordinated Attack': { asset: 'Multi-System', impact: 'Multi-vector coordinated compromise' },
  'Risk Concentration': { asset: 'System Architecture', impact: 'Single point of failure, cascading risk' },
  'Uncertainty Signal': { asset: 'Detection Pipeline', impact: 'Inconclusive analysis, requires review' },
};

export function buildEvidenceGraph(
  findings: ForensicFinding[],
  filenames?: string[],
  developerLogin?: string
): EvidenceGraph {
  const graph = new EvidenceGraph();
  const findingMap = new Map<string, EvidenceNode>();

  if (developerLogin) {
    graph.addNode({
      id: `dev:${developerLogin}`,
      type: 'developer',
      label: developerLogin,
      data: { login: developerLogin },
    });
  }

  const seenFiles = new Set<string>();
  const fileFindings = new Map<string, string[]>();

  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const findingId = `finding:${f.type}-${i}`;
    const findingNode: EvidenceNode = {
      id: findingId,
      type: 'finding',
      label: f.type,
      data: {
        severity: f.severity,
        riskLevel: f.riskLevel,
        description: f.description || f.message,
        snippet: f.snippet,
      },
      severity: f.riskLevel || 5,
    };
    graph.addNode(findingNode);
    findingMap.set(f.type, findingNode);

    const fileId = `file:${f._file || 'unknown'}`;
    if (!seenFiles.has(fileId)) {
      graph.addNode({
        id: fileId,
        type: 'file',
        label: f._file || 'unknown',
        data: { path: f._file },
      });
      seenFiles.add(fileId);
    }
    graph.addEdge({
      from: fileId,
      to: findingId,
      relation: 'contains',
      confidence: 1,
    });

    if (!fileFindings.has(fileId)) fileFindings.set(fileId, []);
    fileFindings.get(fileId)!.push(f.type);

    if (developerLogin) {
      graph.addEdge({
        from: `dev:${developerLogin}`,
        to: fileId,
        relation: 'modified',
        confidence: 0.8,
      });
    }

    const capEntry = CAPABILITY_MAP.find(c => c.types.includes(f.type) || c.types.some(t => f.type.includes(t)));
    if (capEntry) {
      const capId = `capability:${capEntry.capability.replace(/\s+/g, '_')}`;
      if (!graph.getNode(capId)) {
        graph.addNode({
          id: capId,
          type: 'capability',
          label: capEntry.capability,
          data: {},
          severity: f.riskLevel,
        });
      }
      graph.addEdge({
        from: findingId,
        to: capId,
        relation: 'enables',
        confidence: 0.9,
      });

      const impactInfo = IMPACT_MAP[capEntry.capability];
      if (impactInfo) {
        const assetId = `asset:${impactInfo.asset.replace(/\s+/g, '_')}`;
        if (!graph.getNode(assetId)) {
          graph.addNode({
            id: assetId,
            type: 'asset',
            label: impactInfo.asset,
            data: {},
          });
        }
        graph.addEdge({
          from: capId,
          to: assetId,
          relation: 'targets',
          confidence: 0.8,
        });

        const impactId = `impact:${impactInfo.impact.replace(/\s+/g, '_').substring(0, 40)}`;
        if (!graph.getNode(impactId)) {
          graph.addNode({
            id: impactId,
            type: 'impact',
            label: impactInfo.impact,
            data: {},
            severity: f.riskLevel,
          });
        }
        graph.addEdge({
          from: assetId,
          to: impactId,
          relation: 'results_in',
          confidence: 0.7,
        });
      }
    }
  }

  for (const [fileId, fTypes] of fileFindings) {
    const typeSet = [...new Set(fTypes)];
    if (typeSet.length >= 2) {
      for (let i = 0; i < typeSet.length; i++) {
        for (let j = i + 1; j < typeSet.length; j++) {
          const edge = graph.edges.find(e =>
            e.from === `finding:${typeSet[i]}-${findings.findIndex(f => f.type === typeSet[i] && f._file === fileId.replace('file:', ''))}` &&
            e.to === `finding:${typeSet[j]}-${findings.findIndex(f => f.type === typeSet[j] && f._file === fileId.replace('file:', ''))}`
          );
          if (!edge && i !== j) {
            const fromFinding = findingMap.get(typeSet[i]);
            const toFinding = findingMap.get(typeSet[j]);
            if (fromFinding && toFinding) {
              const findingIId = `finding:${typeSet[i]}-${findings.findIndex(f => f.type === typeSet[i] && f._file === fileId.replace('file:', ''))}`;
              const findingJId = `finding:${typeSet[j]}-${findings.findIndex(f => f.type === typeSet[j] && f._file === fileId.replace('file:', ''))}`;
              graph.addEdge({
                from: findingIId,
                to: findingJId,
                relation: 'co_occurring',
                confidence: 0.6,
              });
            }
          }
        }
      }
    }
  }

  if (filenames) {
    for (const fn of filenames) {
      const fileId = `file:${fn}`;
      if (!graph.getNode(fileId)) {
        graph.addNode({
          id: fileId,
          type: 'file',
          label: fn,
          data: { path: fn },
        });
      }
    }
  }

  return graph;
}
