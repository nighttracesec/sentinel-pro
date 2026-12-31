/**
 * Sentinel: Investigation gateway — adapter transport (INV-20).
 *
 * The only outbound channel of the local adapter: POST {operation, input} to
 * the cloud /api/investigation/query over HTTPS. The token is injected by the
 * adapter process (from env, in main.ts) and is NEVER exposed in tool output,
 * logs or error bodies. Errors map onto the closed gateway error labels and a
 * generic REMOTE_ERROR — network failures must not leak the base URL or token.
 */

export interface AdapterTransportDeps {
  token: string;
  baseUrl: string;
  fetchImpl?: typeof fetch;
}

export type AdapterTransportResult = { status: number; body: unknown };

export interface AdapterTransport {
  invoke(operation: string, input: Record<string, unknown>): Promise<AdapterTransportResult>;
}

export function createTransport(deps: AdapterTransportDeps): AdapterTransport {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const endpoint = `${deps.baseUrl.replace(/\/+$/, '')}/api/investigation/query`;

  return {
    async invoke(operation, input) {
      let response: Response;
      try {
        response = await fetchImpl(endpoint, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${deps.token}`,
          },
          body: JSON.stringify({ operation, input }),
        });
      } catch {
        return { status: 503, body: { error: 'REMOTE_ERROR' } };
      }

      let body: unknown;
      try {
        body = await response.json();
      } catch {
        body = {};
      }

      switch (response.status) {
        case 200:
          return { status: response.status, body };
        case 400:
          return { status: 400, body: { error: 'VALIDATION' } };
        case 403:
          return { status: 403, body: { error: 'FORBIDDEN' } };
        case 429:
          return { status: 429, body: { error: 'BUDGET' } };
        default:
          return { status: response.status, body: { error: 'REMOTE_ERROR' } };
      }
    },
  };
}
