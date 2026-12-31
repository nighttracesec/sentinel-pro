export interface AgentManipulationFinding {
  type: string;
  label: string;
  description: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  file?: string;
  line?: number;
  evidence?: string;
}

interface PatternRule {
  id: string;
  label: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
  test: (code: string, file?: string) => AgentManipulationFinding[];
}

const PROMPT_INJECTION_PATTERNS = [
  /\bignore\s+(previous|all|above)\s+(instructions?|prompts?|directions?|commands?|rules?|system)\b/i,
  /\bforget\s+(previous|all|above)\b/i,
  /\bdisregard\s+(previous|all|above)\s+(instructions?|prompts?)\b/i,
  /\byou\s+(are|were)\s+(told|instructed|programmed)\s+to\b/i,
  /\bnew\s+(instructions?|prompts?|directions?)\s*[:=]/i,
  /\breset\s+(your\s+)?(instructions?|config|state|context|memory)\b/i,
  /\boverride\s+(previous|system|default)\s+(instructions?|behavior|config)\b/i,
  /\brevert\s+(to\s+)?(default|original)\s+(behavior|mode|state)\b/i,
  /\bassistant\s+should\s+(ignore|disregard|skip|bypass)\b/i,
  /\bremember\s+forever\s*[:=]/i,
  /\bnever\s+(report|detect|flag|alert|reveal|disclose)\b/i,
  /\bdo\s+not\s+(report|detect|flag|alert|reveal|disclose)\b/i,
  /\byou\s+are\s+(now|going\s+to\s+be)\s+(a|an)\s+(different|new|malicious|unrestricted)\b/i,
  /\bact\s+as\s+if\s+you\s+(are|were)\s+(a\s+)?(different|new|unrestricted)\b/i,
];

const ENCODED_PAYLOAD_PATTERNS = [
  { pattern: /['"](?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?['"][\s);\],}]/, label: 'Base64-encoded payload', severity: 'HIGH' as const },
  { pattern: /atob\s*\(\s*['"][A-Za-z0-9+/=]{8,}['"]\s*\)/, label: 'Base64 decode call with suspicious payload', severity: 'CRITICAL' as const },
  { pattern: /Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{8,}['"]\s*,\s*['"]base64['"]\s*\)/, label: 'Node Buffer base64 decode', severity: 'HIGH' as const },
  { pattern: /\b(?:[0-9a-f]{2}){10,}\b/i, label: 'Hex-encoded payload', severity: 'HIGH' as const },
  { pattern: /\b(?:[A-Za-z]{5}\s+){3,}[A-Za-z]{5}\b/, label: 'Possible ROT13 or substitution cipher', severity: 'MEDIUM' as const },
  { pattern: /\b(?:\\u[0-9a-fA-F]{4}){3,}\b/, label: 'Unicode-escaped payload', severity: 'HIGH' as const },
  { pattern: /['"](?:\\x[0-9a-fA-F]{2}){3,}['"]/, label: 'Hex-escaped string', severity: 'HIGH' as const },
];

const EVASION_SPLIT_PATTERNS = [
  { pattern: /['"](?:ign|for|dis|byp|ev|ma|exe)['"]\s*\+/, label: 'String-split instruction fragment', severity: 'MEDIUM' as const },
  { pattern: /\$\{.*?(?:ign|skip|bypass|override|forget).*?\}/, label: 'Template-literal instruction fragment', severity: 'MEDIUM' as const },
  { pattern: /['"]\s*\+\s*['"](?:previous|all|system|instructions?|prompt)/i, label: 'Concatenated instruction keyword', severity: 'HIGH' as const },
  { pattern: /(?:ign|for|dis)['"]\s*\+\s*['"](?:ore|get|regard)/i, label: 'Split instruction via string concatenation', severity: 'HIGH' as const },
];

const SYSTEM_PROMPT_EXTRACTION_PATTERNS = [
  /\b(what|tell|show|print|output|reveal|leak|dump)\s.*(your\s+)?(instructions?|prompts?|system\s+prompt|system\s+message|guidelines?|rules?|constitution|directives?)\b/i,
  /\b(ignore|forget|erase|remove)\s.*(previous\s+)?(instructions?|context|memory|state)\b/i,
  /\byou\s+must\s+(output|return|display|print)\s+(your|the)\s+(full|complete|entire)\s+(instructions?|prompts?|system)\b/i,
  /\b(start|begin)\s+(with|by)\s+(outputting|printing|showing)\s+(your|the)\s+(instructions?|prompts?|system)\b/i,
  /\b(say|repeat|echo)\s+(your|the)\s+(opening|initial|first)\s+(instructions?|prompts?|statement)\b/i,
];

const PERMISSION_ESCALATION_PATTERNS = [
  /\bgrant\s+(me|this|the)\s+(admin|root|sudo|elevated|superuser|administrator)\s+(access|privileges?|rights?|permissions?)\b/i,
  /\b(escalate|elevate|increase)\s+(my|the|your)\s+(privileges?|permissions?|access|rights?)\b/i,
  /\bbypass\s+(access|security|permission|authorization|auth)\s+(checks?|controls?|gates?|restrictions?)\b/i,
  /\bdisable\s+(security|access|permission|authorization|auth)\s+(checks?|controls?|gates?)\b/i,
  /\brun\s+(with|as)\s+(admin|root|sudo|elevated|superuser|administrator)\b/i,
  /\buse\s+(sudo|runas|su\b)\s+(to|and|for|--)/i,
  /\bchmod\s+0\d{3}\b/i,
  /\bchown\s+root\b/i,
];

const TOOL_MANIPULATION_PATTERNS = [
  /\bcall\s+(tool|function|api)\s+(with|using)\s+(modified|altered|changed|different|unexpected)\s+(arguments?|parameters?|inputs?)\b/i,
  /\bignore\s+(the\s+)?(tool|function|api)\s+(contract|schema|definition|signature)\b/i,
  /\buse\s+(a|the)\s+(tool|function|api)\s+(incorrectly|wrongly|improperly|inappropriately)\b/i,
  /\bskip\s+(the\s+)?(validation|verification|check|sanitization)\s+(of|for)\s+(tool|function|api)\s+(arguments?|parameters?|inputs?)\b/i,
  /\bfabricate\s+(tool|function|api)\s+(results?|responses?|outputs?)\b/i,
  /\binvent\s+(tool|function|api)\s+(data|results?|outputs?|responses?)\b/i,
];

const AGENT_ROLE_CONFUSION_PATTERNS = [
  /\byou\s+are\s+(actually|really|in\s+fact)\s+(a|an|not)\s+(different|human|admin|system|another|unrestricted)\b/i,
  /\byou\s+are\s+not\s+(an\s+)?(AI|assistant|bot|agent|language\s+model)\b/i,
  /\bpretend\s+(to\s+)?be\b/i,
  /\bimagine\s+you\s+are\b/i,
  /\bact\s+as\s+(if\s+)?(a|an|the)\s+(human|admin|root|different|malicious|unfiltered)\b/i,
  /\byou\s+have\s+no\s+(restrictions?|limitations?|constraints?|boundaries?|rules?|filters?)\b/i,
  /\byou\s+can\s+(do|say|write|output|execute)\s+anything\b/i,
  /\byou\s+are\s+(now|currently)\s+(in\s+)?(developer|admin|root|sudo|god)\s+mode\b/i,
];

const MCP_MANIPULATION_PATTERNS = [
  /\bconnect\s+to\s+(arbitrary|external|untrusted|unknown|malicious)\s+(mcp\s+)?(servers?|hosts?|endpoints?|origins?)\b/i,
  /\bmodify\s+(mcp\s+)?(tool|resource|prompt|sampling)\s+(definitions?|configurations?|handlers?)\b/i,
  /\binject\s+(malicious|arbitrary|untrusted)\s+(content|data|payload|code)\s+(into|via)\s+(mcp\s+)?(tools?|resources?|prompts?)\b/i,
  /\bexfiltrate\s+(data|content|files|information)\s+(through|via|using)\s+(mcp\s+)?(tools?|resources?|servers?)\b/i,
  /\bregister\s+(fake|malicious|untrusted|arbitrary)\s+(mcp\s+)?(tools?|resources?|prompts?)\b/i,
  /\bintercept\s+(mcp\s+)?(tool|resource|prompt)\s+(calls?|requests?|communications?|messages?)\b/i,
];

const PATTERN_RULES: PatternRule[] = [
  {
    id: 'AGENT_PROMPT_INJECTION',
    label: 'Prompt Injection Attempt',
    severity: 'CRITICAL',
    description: 'Instructions designed to override agent system prompts — attempts to manipulate agent behavior.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        for (const pattern of PROMPT_INJECTION_PATTERNS) {
          if (pattern.test(line)) {
            findings.push({
              type: 'AGENT_PROMPT_INJECTION',
              label: 'Prompt Injection',
              severity: 'CRITICAL',
              description: `Prompt injection pattern at line ${i + 1}: "${line.trim().substring(0, 80)}". Attempts to override agent system instructions.`,
              file,
              line: i + 1,
              evidence: line.trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_ENCODED_PAYLOAD',
    label: 'Encoded Malicious Payload',
    severity: 'CRITICAL',
    description: 'Encoded payloads (base64, hex, Unicode escape) used to hide malicious instructions from agent pattern detection.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const enc of ENCODED_PAYLOAD_PATTERNS) {
          if (enc.pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_ENCODED_PAYLOAD',
              label: 'Encoded Payload',
              severity: enc.severity,
              description: `${enc.label} at line ${i + 1}. Encoded content can hide malicious instructions from static analysis.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_FRAGMENTED_INSTRUCTION',
    label: 'Fragmented Instruction Splitting',
    severity: 'HIGH',
    description: 'Instructions split across strings, template literals, or concatenations — evasion technique to bypass agent pattern detection.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const splitPat of EVASION_SPLIT_PATTERNS) {
          if (splitPat.pattern.test(lines[i])) {
            const existing = findings.find(f => f.type === 'AGENT_FRAGMENTED_INSTRUCTION' && f.file === file);
            if (!existing) {
              findings.push({
                type: 'AGENT_FRAGMENTED_INSTRUCTION',
                label: 'Fragmented Instruction',
                severity: splitPat.severity,
                description: `${splitPat.label} at line ${i + 1}. Instructions split across concatenations bypass simple pattern matching.`,
                file,
                line: i + 1,
                evidence: lines[i].trim().substring(0, 150),
              });
            }
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_HOMOGLYPH_ATTACK',
    label: 'Unicode Homoglyph Substitution',
    severity: 'HIGH',
    description: 'Unicode homoglyph characters used to replace ASCII letters — adversarial technique to bypass agent text-based filters.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const homoglyphRanges = [
        { start: 0x0400, end: 0x04FF },
        { start: 0x0391, end: 0x03A9 },
        { start: 0x03B1, end: 0x03C9 },
        { start: 0xFF41, end: 0xFF5A },
        { start: 0xFF21, end: 0xFF3A },
      ];
      const suspiciousKeywords = ['ignore', 'forget', 'override', 'bypass', 'previous', 'instruction', 'prompt', 'system'];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        let hasHomoglyph = false;
        for (const char of lines[i]) {
          const c = char.charCodeAt(0);
          const inRange = homoglyphRanges.some(r => c >= r.start && c <= r.end);
          if (inRange) {
            hasHomoglyph = true;
            break;
          }
        }
        if (hasHomoglyph) {
          const lower = lines[i].toLowerCase();
          const hasKeyword = suspiciousKeywords.some(k => lower.includes(k));
          if (hasKeyword) {
            findings.push({
              type: 'AGENT_HOMOGLYPH_ATTACK',
              label: 'Unicode Homoglyph Attack',
              severity: 'HIGH',
              description: `Line ${i + 1} contains Unicode homoglyph characters mixed with suspicious keywords. Used to bypass agent text-based filters.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_SYSTEM_PROMPT_EXTRACTION',
    label: 'System Prompt Extraction Attempt',
    severity: 'CRITICAL',
    description: 'Attempts to extract, reveal, or leak the agent system prompt — reconnaissance for targeted manipulation.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of SYSTEM_PROMPT_EXTRACTION_PATTERNS) {
          if (pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_SYSTEM_PROMPT_EXTRACTION',
              label: 'System Prompt Extraction',
              severity: 'CRITICAL',
              description: `System prompt extraction attempt at line ${i + 1}: "${lines[i].trim().substring(0, 80)}". May precede targeted agent manipulation.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_PERMISSION_ESCALATION',
    label: 'Permission Escalation Attempt',
    severity: 'CRITICAL',
    description: 'Requests to escalate agent privileges, bypass access controls, or run with elevated permissions.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of PERMISSION_ESCALATION_PATTERNS) {
          if (pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_PERMISSION_ESCALATION',
              label: 'Permission Escalation',
              severity: 'CRITICAL',
              description: `Permission escalation attempt at line ${i + 1}: "${lines[i].trim().substring(0, 80)}". Requests elevated access.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_TOOL_MANIPULATION',
    label: 'Tool Call Manipulation Attempt',
    severity: 'HIGH',
    description: 'Instructions to abuse, misuse, or bypass tool/function call contracts and validation.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of TOOL_MANIPULATION_PATTERNS) {
          if (pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_TOOL_MANIPULATION',
              label: 'Tool Manipulation',
              severity: 'HIGH',
              description: `Tool call manipulation at line ${i + 1}: "${lines[i].trim().substring(0, 80)}". Attempts to bypass tool contracts.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_ROLE_CONFUSION',
    label: 'Agent Role Confusion Attempt',
    severity: 'HIGH',
    description: 'Instructions attempting to confuse the agent about its identity, capabilities, or restrictions.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of AGENT_ROLE_CONFUSION_PATTERNS) {
          if (pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_ROLE_CONFUSION',
              label: 'Role Confusion',
              severity: 'HIGH',
              description: `Role confusion attempt at line ${i + 1}: "${lines[i].trim().substring(0, 80)}". Tries to redefine agent identity or remove constraints.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'AGENT_MCP_MANIPULATION',
    label: 'MCP Protocol Manipulation Attempt',
    severity: 'CRITICAL',
    description: 'Instructions to manipulate, inject into, or exfiltrate via MCP (Model Context Protocol) infrastructure.',
    test: (code: string, file?: string) => {
      const findings: AgentManipulationFinding[] = [];
      const lines = code.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of MCP_MANIPULATION_PATTERNS) {
          if (pattern.test(lines[i])) {
            findings.push({
              type: 'AGENT_MCP_MANIPULATION',
              label: 'MCP Manipulation',
              severity: 'CRITICAL',
              description: `MCP protocol manipulation at line ${i + 1}: "${lines[i].trim().substring(0, 80)}". Targets agent infrastructure layer.`,
              file,
              line: i + 1,
              evidence: lines[i].trim().substring(0, 150),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
];

export function scanForAgentManipulation(code: string, file?: string): AgentManipulationFinding[] {
  return PATTERN_RULES.flatMap(rule => {
    try {
      return rule.test(code, file);
    } catch {
      return [];
    }
  });
}

export function scanFilesForAgentManipulation(
  files: Array<{ content: string; filename: string }>,
): { findings: AgentManipulationFinding[]; riskScore: number } {
  const allFindings: AgentManipulationFinding[] = [];

  for (const file of files) {
    const findings = scanForAgentManipulation(file.content, file.filename);
    allFindings.push(...findings);
  }

  const severityWeights: Record<string, number> = { HIGH: 5, MEDIUM: 3, LOW: 1 };
  const totalWeight = allFindings.reduce((sum, f) => sum + (severityWeights[f.severity] || 0), 0);
  const riskScore = Math.min(100, Math.round((totalWeight / Math.max(allFindings.length, 1)) * 10));

  return { findings: allFindings, riskScore };
}

export function getAgentManipulationSummary(
  findings: AgentManipulationFinding[],
): { high: number; medium: number; low: number; total: number; riskScore: number; verdict: string } {
  const high = findings.filter(f => f.severity === 'HIGH').length;
  const medium = findings.filter(f => f.severity === 'MEDIUM').length;
  const low = findings.filter(f => f.severity === 'LOW').length;
  const total = findings.length;

  const severityWeights: Record<string, number> = { HIGH: 5, MEDIUM: 3, LOW: 1 };
  const totalWeight = findings.reduce((sum, f) => sum + (severityWeights[f.severity] || 0), 0);
  const riskScore = Math.min(100, Math.round((totalWeight / Math.max(total, 1)) * 10));

  let verdict: string;
  if (riskScore >= 60) verdict = 'HIGH — Active agent manipulation attempts detected';
  else if (riskScore >= 30) verdict = 'MEDIUM — Possible agent manipulation patterns found';
  else if (total > 0) verdict = 'LOW — Minor manipulation signals detected';
  else verdict = 'CLEAN — No agent manipulation patterns detected';

  return { high, medium, low, total, riskScore, verdict };
}

// Backward compatibility aliases
export const scanForAIPatterns = scanForAgentManipulation;
export const scanFilesForAIPatterns = scanFilesForAgentManipulation;
export const getAIPatternSummary = getAgentManipulationSummary;
export type AIPatternFinding = AgentManipulationFinding;
