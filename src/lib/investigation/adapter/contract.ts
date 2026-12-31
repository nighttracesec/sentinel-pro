/**
 * Sentinel: Investigation gateway — local adapter contract (INV-20).
 *
 * The adapter is deliberately boring: it exposes EXACTLY the 5 frozen gateway
 * operations as MCP tools and nothing else. No SQL, no URLs, no file I/O, no
 * execution, no write/publish capabilities. Inputs are allowlisted locally
 * (additionalProperties: false) so off-contract arguments fail before any
 * network round-trip. The cloud registry (registry.ts) is the single source of
 * truth for the operation contracts; this module mirrors it so the adapter can
 * run standalone without pulling the cloud graph. adapter_mcp.test.ts pins this
 * mirror to INVESTIGATION_CONTRACTS 1:1.
 */
export interface AdapterTool {
  name: string;
  operation: string;
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, { type: 'string' }>;
    required: string[];
    additionalProperties: false;
  };
}

export const ADAPTER_TOOLS: AdapterTool[] = [
  {
    name: 'sentinel_admin_metrics',
    operation: 'admin.get_customer_metrics',
    description:
      'Administrative customer metrics for the current period. Read-only, requires admin identity.',
    inputSchema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  },
  {
    name: 'sentinel_customer_trends',
    operation: 'admin.get_customer_trends',
    description:
      'Administrative customer trends between an ISO start and end date. Read-only, requires admin identity.',
    inputSchema: {
      type: 'object',
      properties: { start: { type: 'string' }, end: { type: 'string' }, granularity: { type: 'string' } },
      required: ['start', 'end'],
      additionalProperties: false,
    },
  },
  {
    name: 'sentinel_list_incidents',
    operation: 'security.list_incidents',
    description:
      'Lists dependency incidents as public summaries (package identity, version, severity, observation counts).',
    inputSchema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  },
  {
    name: 'sentinel_get_incident',
    operation: 'security.get_incident',
    description:
      'Gets one incident by its package identity hash (the dependency field from sentinel_list_incidents).',
    inputSchema: {
      type: 'object',
      properties: { incidentId: { type: 'string' } },
      required: ['incidentId'],
      additionalProperties: false,
    },
  },
  {
    name: 'sentinel_reputation_lookup',
    operation: 'security.reputation_lookup',
    description:
      'Looks up the version-pinned reputation of a package (package name and exact version).',
    inputSchema: {
      type: 'object',
      properties: { package: { type: 'string' }, version: { type: 'string' } },
      required: ['package', 'version'],
      additionalProperties: false,
    },
  },
];

export type ValidateArgsResult = { ok: true; args: Record<string, string> } | { ok: false; error: string };

export function validateToolArgs(tool: AdapterTool, raw: unknown): ValidateArgsResult {
  if (raw === undefined) raw = {};
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'VALIDATION: arguments must be an object' };
  }
  const record = raw as Record<string, unknown>;
  const allowed = new Set(Object.keys(tool.inputSchema.properties));

  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) return { ok: false, error: `VALIDATION: unexpected field "${key}"` };
  }
  for (const key of tool.inputSchema.required) {
    const value = record[key];
    if (value === undefined || value === null || value === '') {
      return { ok: false, error: `VALIDATION: missing required field "${key}"` };
    }
  }

  const args: Record<string, string> = {};
  for (const key of allowed) {
    if (record[key] !== undefined) args[key] = String(record[key]);
  }
  return { ok: true, args };
}
