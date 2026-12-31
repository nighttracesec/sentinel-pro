export interface IntentNode {
  DYNAMIC_EXECUTION: RegExp[];
  NETWORK_CAPABILITY: RegExp[];
  SECRET_ACCESS: RegExp[];
  SYSTEM_TAMPERING: RegExp[];
  OBFUSCATION_CHAIN: RegExp[];
}

const INTENT_MAP: Record<string, RegExp[]> = {
  DYNAMIC_EXECUTION: [
    /eval\s*\(/,
    /Function\s*\(/,
    /new\s+(Async)?Function\s*\(/,
    /constructor\.constructor\s*\(/,
    /\[\s*['"]constructor['"]\s*\]/,
    /Reflect\.construct\(\s*Function/,
    /globalThis\[.*['"]eval['"]\s*\]/,
    /globalThis\[\s*['"]\w+['"]\s*\+\s*['"]\w+['"]\s*\]/,
    /\[\s*['"]\w+['"]\s*\+\s*['"]\w+['"]\s*\]\s*\(/,
    /require\(['"]vm['"]\)\.runInContext/,
    /\.(filter|reduce|map|find)\.constructor/,
  ],
  NETWORK_CAPABILITY: [
    /fetch\s*\(/,
    /axios\s*\./,
    /require\(['"](https?|net|dns|tls)['"]\)/,
    /Reflect\.get\(.*['"]fetch['"]\)/,
    /Reflect\.get\(.*['"]\w+['"]\s*\+\s*['"]\w+['"]\)/,
    /new\s+WebSocket\(/,
  ],
  SECRET_ACCESS: [
    /process\.env\.[A-Z_]+/,
    /require\(['"]fs['"]\)\.readFileSync\(['"].*\.env['"]\)/,
    /Buffer\.from\(['"]SECRET['"]\)/,
  ],
  SYSTEM_TAMPERING: [
    /child_process\.exec\(/,
    /child_process\.spawn\(/,
    /git\s+config/,
    /npm_config_registry/,
  ],
  OBFUSCATION_CHAIN: [
    /\.split\(['"]['"]\)\.reverse\(\)\.join\(['"]['"]\)/,
    /String\.fromCharCode\(/,
    /Buffer\.from\(.*['"]base64['"]\)/,
    /['"]\\x[0-9a-fA-F]{2}['"]/,
  ],
};

export function analyze(content: string): string[] {
  const detected = new Set<string>();

  for (const [node, patterns] of Object.entries(INTENT_MAP)) {
    for (const pattern of patterns) {
      if (pattern.test(content)) {
        detected.add(node);
        break;
      }
    }
  }

  return Array.from(detected);
}
