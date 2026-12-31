export function getPayPalApiUrl(): string {
  return process.env.PAYPAL_API_URL ||
    (process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID?.includes('sb')
      ? 'https://api-m.sandbox.paypal.com'
      : 'https://api-m.paypal.com');
}

export async function fetchWithTimeout(
  url: string,
  options: RequestInit & { timeout?: number } = {}
): Promise<Response> {
  const { timeout = 15000, ...fetchOptions } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(url, { ...fetchOptions, signal: controller.signal });
    return res;
  } finally {
    clearTimeout(timer);
  }
}
