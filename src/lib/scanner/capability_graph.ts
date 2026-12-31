export interface CapabilityPath {
  origin: string;
  intermediate: string[];
  destination: string;
  severity: number;
  isHeuristic?: boolean;
  heuristicReasons?: Array<{ signal: string; weight: number }>;
}

export interface TraceResult {
  sources: string[];
  transforms: string[];
  sinks: string[];
  paths: CapabilityPath[];
}

const SOURCES: Record<string, RegExp[]> = {
  SECRET: [/process\.env\.[A-Z_]+/, /require\(['"]fs['"]\)\.readFileSync\(['"].*\.env['"]\)/, /auth_token/, /api_key/i],
  SYSTEM: [/process(?!\.nextTick)/, /os\.(userInfo|homedir|hostname)/, /require\(['"](os|fs)['"]\)/, /process\.cwd\(\)/],
  PROTOTYPE: [/\[\s*['"]constructor['"]\s*\]/, /\.(filter|map|reduce|find|forEach)\.constructor/, /prototype\.pollute/],
  CREDENTIALS: [/\.pem['"]/, /\.key['"]/, /password/i],
};

const TRANSFORMS: Record<string, RegExp[]> = {
  ENCODING: [/Buffer\.from\(/, /String\.fromCharCode\(/, /\.toString\(['"]hex['"]\)/],
  OBFUSCATION: [/\.split\(['"]['"]\)\.reverse\(\)\.join\(['"]['"]\)/, /eval\(.*fromCharCode/],
  COMPRESSION: [/require\(['"]zlib['"]\)/, /\.gzip\(/],
};

const SINKS: Record<string, RegExp[]> = {
  NETWORK: [/fetch\s*\(/, /axios\s*\./, /https?\.get\(/, /new\s+WebSocket\(/, /Reflect\.get\(.*['"]fetch['"]\)/, /dns\.lookup\(/, /XMLHttpRequest/],
  EXECUTION: [/eval\s*\(/, /Function\s*\(/, /constructor\.constructor/, /child_process\.(exec|spawn)/, /vm\.runInContext/, /require\(['"](child_process|vm)['"]\)/],
  PERSISTENCE: [/fs\.(write|rm|unlink|rename|mkdir)/, /git\s+config/, /npm_config_registry/],
};

function calcChainSeverity(src: string, sink: string, hasTransform: boolean): number {
  let base = (src === 'IMPLICIT' || src === 'HEURISTIC') ? 4 : 5;
  if (src === 'SECRET' && sink === 'NETWORK') base = 10;
  if (src === 'CREDENTIALS' && sink === 'NETWORK') base = 10;
  if (src === 'SYSTEM' && (sink === 'EXECUTION' || sink === 'PERSISTENCE')) base = 9;
  if (src === 'PROTOTYPE' && sink === 'EXECUTION') base = 10;
  if (hasTransform) base += 1;
  return Math.min(10, base);
}

function scanNodes(nodes: Record<string, RegExp[]>, content: string): string[] {
  const result: string[] = [];
  for (const [name, patterns] of Object.entries(nodes)) {
    if (patterns.some(p => p.test(content))) {
      result.push(name);
    }
  }
  return result;
}

export function trace(content: string): TraceResult {
  const sources = scanNodes(SOURCES, content);
  const transforms = scanNodes(TRANSFORMS, content);
  const sinks = scanNodes(SINKS, content);
  const paths: CapabilityPath[] = [];

  if (sinks.length > 0) {
    const srcList = sources.length > 0 ? sources : ['IMPLICIT'];
    for (const src of srcList) {
      for (const sink of sinks) {
        const hasTransform = transforms.length > 0;
        paths.push({
          origin: src,
          intermediate: [...transforms],
          destination: sink,
          severity: calcChainSeverity(src, sink, hasTransform),
        });
      }
    }
  }

  if (paths.length === 0 && (sources.length > 0 || transforms.length > 0)) {
    const origin = sources[0] || 'HEURISTIC';
    let destination = 'LIKELY_EXECUTION';
    const heuristicReasons: Array<{ signal: string; weight: number }> = [];

    if (/http|fetch|dns|axios|net\./i.test(content)) {
      destination = 'LIKELY_EXFILTRATION';
      heuristicReasons.push({ signal: 'network resolution/transport patterns detected', weight: 0.85 });
    } else if (/fs\.|rm\s+-|unlink|writeFile/i.test(content)) {
      destination = 'LIKELY_SABOTAGE';
      heuristicReasons.push({ signal: 'destructive filesystem operations detected', weight: 0.95 });
    } else {
      heuristicReasons.push({ signal: 'dynamic execution/evaluation keywords detected', weight: 0.70 });
    }

    if (transforms.length > 0) {
      heuristicReasons.push({ signal: `obfuscation/encoding detected: ${transforms.join(', ')}`, weight: 0.60 });
    }

    paths.push({
      origin,
      intermediate: [...transforms],
      destination,
      severity: 3,
      isHeuristic: true,
      heuristicReasons,
    });
  }

  return { sources, transforms, sinks, paths };
}

export function getEvidenceGraph(result: TraceResult): string[] | null {
  if (result.paths.length === 0) return null;
  return result.paths.map(p => {
    const chain = [p.origin, ...p.intermediate, p.destination].join(' → ');
    return `Capability Path: ${chain} (Severity: ${p.severity})`;
  });
}
