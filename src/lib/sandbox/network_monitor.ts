/**
 * Sentinel: Network Monitor — MITM proxy (mock)
 * Intercepts all outbound HTTP/HTTPS requests from sandboxed code.
 */

import { checkUrl } from '@/lib/scanner/threat_intel';

export interface NetworkCall {
  url: string;
  method: string;
  blocked: boolean;
  headers?: Record<string, string>;
  bodyPreview?: string;
}

export function isInternalIP(url: string): boolean {
  try {
    const u = new URL(url);
    const host = u.hostname;
    if (host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0' || host === '::1') return true;
    if (host === 'metadata.google.internal' || host === '169.254.169.254') return true;
    if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
    if (/^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
    if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
    if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  } catch {
    return false;
  }
  return false;
}

export interface NetworkMonitorOptions {
  mockNetwork?: boolean;
  blockInternalIPs?: boolean;
}

export class NetworkMonitor {
  public calls: NetworkCall[] = [];
  private options: NetworkMonitorOptions;

  constructor(options?: NetworkMonitorOptions) {
    this.options = { mockNetwork: true, blockInternalIPs: true, ...options };
  }

  async intercept(
    url: string,
    method: string,
    headers?: Record<string, string>,
    body?: string
  ): Promise<Response> {
    const ioc = checkUrl(url, { isLifecycleScript: false });
    const internalBlocked = this.options.blockInternalIPs && isInternalIP(url);
    const blocked = !!(ioc.blocked || internalBlocked);

    this.calls.push({
      url,
      method,
      blocked,
      headers,
      bodyPreview: body ? body.substring(0, 1024) : undefined,
    });

    if (blocked) {
      const reason = ioc.blocked ? ioc.reason : 'Blocked: internal IP range';
      return new Response(JSON.stringify({ error: reason }), {
        status: 403,
        headers: { 'content-type': 'application/json' },
      });
    }

    return new Response('ok', { status: 200 });
  }

  getCalls(): NetworkCall[] {
    return [...this.calls];
  }

  clear(): void {
    this.calls = [];
  }
}
