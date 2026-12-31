/**
 * Sentinel: Investigation gateway — MCP stdio server (INV-20).
 *
 * Minimal, dependency-free implementation of the MCP protocol subset the
 * adapter needs: initialize, ping, tools/list, tools/call. Messages are
 * newline-delimited JSON-RPC 2.0 over stdio (MCP stdio transport). The server
 * holds no state, executes nothing and never touches the token: it only
 * validates tool arguments locally and forwards to the injected transport.
 *
 * Failure contract:
 *   - local validation failures -> tools/call result with isError: true
 *   - gateway 400/403/429        -> isError: true with the closed label
 *   - unknown tool               -> JSON-RPC error -32602
 *   - unknown method             -> JSON-RPC error -32601
 *   - malformed line             -> JSON-RPC error -32700
 */
import type { AdapterTransport } from './transport';
import { validateToolArgs, type AdapterTool } from './contract';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const ADAPTER_SERVER_NAME = 'sentinel-investigation';
export const ADAPTER_SERVER_VERSION = '0.1.0';

export interface McpServerDeps {
  tools: AdapterTool[];
  invoke: AdapterTransport['invoke'];
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
}

const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;

function errorReply(id: string | number | null | undefined, code: number, message: string): string {
  return `${JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message } })}\n`;
}

function resultReply(id: string | number, result: unknown): string {
  return `${JSON.stringify({ jsonrpc: '2.0', id, result })}\n`;
}

export function createMcpServer(deps: McpServerDeps): { handleLine(line: string): Promise<string | null> } {
  const toolsByName = new Map(deps.tools.map((t) => [t.name, t]));

  async function handleCall(id: string | number, name: unknown, args: unknown): Promise<string> {
    if (typeof name !== 'string' || !toolsByName.has(name)) {
      return errorReply(id, INVALID_PARAMS, `Unknown tool: ${String(name)}`);
    }
    const tool = toolsByName.get(name)!;
    const validation = validateToolArgs(tool, args);
    if (!validation.ok) {
      return resultReply(id, { content: [{ type: 'text', text: JSON.stringify({ error: validation.error }) }], isError: true });
    }

    try {
      const transport = await deps.invoke(tool.operation, validation.args);
      if (transport.status === 200) {
        return resultReply(id, { content: [{ type: 'text', text: JSON.stringify(transport.body) }] });
      }
      const label = (transport.body as { error?: unknown })?.error ?? 'REMOTE_ERROR';
      return resultReply(id, { content: [{ type: 'text', text: JSON.stringify({ error: label }) }], isError: true });
    } catch {
      return resultReply(id, { content: [{ type: 'text', text: JSON.stringify({ error: 'REMOTE_ERROR' }) }], isError: true });
    }
  }

  return {
    async handleLine(line: string): Promise<string | null> {
      let message: JsonRpcRequest;
      try {
        message = JSON.parse(line);
      } catch {
        return errorReply(null, PARSE_ERROR, 'Parse error');
      }

      if (!message || typeof message !== 'object' || Array.isArray(message) || typeof message.method !== 'string') {
        return errorReply(message?.id, INVALID_REQUEST, 'Invalid Request');
      }

      const { id, method, params } = message;
      const isNotification = id === undefined || id === null;

      switch (method) {
        case 'initialize': {
          if (isNotification) return null;
          return resultReply(id as string | number, {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: { name: ADAPTER_SERVER_NAME, version: ADAPTER_SERVER_VERSION },
          });
        }
        case 'ping': {
          if (isNotification) return null;
          return resultReply(id as string | number, {});
        }
        case 'tools/list': {
          if (isNotification) return null;
          return resultReply(id as string | number, {
            tools: deps.tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
          });
        }
        case 'tools/call': {
          if (isNotification) return null;
          const callParams = (params ?? {}) as { name?: unknown; arguments?: unknown };
          return await handleCall(id as string | number, callParams.name, callParams.arguments);
        }
        case 'notifications/initialized':
          return null;
        default:
          return errorReply(id, METHOD_NOT_FOUND, 'Method not found');
      }
    },
  };
}
