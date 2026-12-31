import crypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const KEY_LENGTH = 32;
const PBKDF2_ITERATIONS = 100000;
const PBKDF2_DIGEST = 'sha512';
const PBKDF2_SALT = 'sentinel-encryption-v2';

function deriveKey(salt?: Buffer): Buffer {
  const key = process.env.SENTINEL_ENCRYPTION_KEY;
  if (!key) {
    throw new Error('SENTINEL_ENCRYPTION_KEY is not defined');
  }
  if (key.length === 64 && /^[0-9a-f]{64}$/i.test(key)) {
    return Buffer.from(key, 'hex');
  }
  const useSalt = salt ?? Buffer.from(PBKDF2_SALT, 'utf8');
  return crypto.pbkdf2Sync(key, useSalt, PBKDF2_ITERATIONS, KEY_LENGTH, PBKDF2_DIGEST);
}

const LEGACY_PBKDF2_SALT = 'sentinel-encryption-legacy-v1';

function getLegacyKey(usePbkdf2: boolean): Buffer {
  const key = process.env.SENTINEL_ENCRYPTION_KEY || '';
  if (usePbkdf2) {
    return crypto.pbkdf2Sync(key, LEGACY_PBKDF2_SALT, PBKDF2_ITERATIONS, KEY_LENGTH, PBKDF2_DIGEST);
  }
  return crypto.createHash('sha256').update(key).digest();
}

function tryDecrypt(cipherText: string, key: Buffer, sep: string, enc: BufferEncoding): string | null {
  try {
    const parts = cipherText.split(sep);
    if (parts.length !== 3) return null;
    const decipher = crypto.createDecipheriv(ALGORITHM, key, Buffer.from(parts[0], enc));
    decipher.setAuthTag(Buffer.from(parts[2], enc));
    let d = decipher.update(parts[1], enc, 'utf8');
    d += decipher.final('utf8');
    return d;
  } catch {
    return null;
  }
}

export function encrypt(data: unknown): string {
  const text = typeof data === 'string' ? data : JSON.stringify(data);
  const salt = crypto.randomBytes(32);
  const key = deriveKey(salt);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'base64');
  encrypted += cipher.final('base64');
  const authTag = cipher.getAuthTag().toString('base64');
  return `v2.${iv.toString('base64')}.${salt.toString('base64')}.${encrypted}.${authTag}`;
}

export function decrypt(cipherText: string): unknown {
  if (!cipherText || typeof cipherText !== 'string') return null;

  let decrypted: string | null = null;

  // 1. Try v2 format (PBKDF2, base64, dot)
  if (cipherText.startsWith('v2.')) {
    const inner = cipherText.slice(3);
    const parts = inner.split('.');
    if (parts.length === 4) {
      const salt = Buffer.from(parts[1], 'base64');
      const key = deriveKey(salt);
      const decipher = crypto.createDecipheriv(ALGORITHM, key, Buffer.from(parts[0], 'base64'));
      decipher.setAuthTag(Buffer.from(parts[3], 'base64'));
      let d = decipher.update(parts[2], 'base64', 'utf8');
      d += decipher.final('utf8');
      return parseResult(d);
    }
    decrypted = tryDecrypt(inner, deriveKey(), '.', 'base64');
    if (decrypted) return parseResult(decrypted);
  }

  // 2. Try legacy session.ts format (PBKDF2 first, then SHA-256 fallback)
  decrypted = tryDecrypt(cipherText, getLegacyKey(true), '.', 'base64');
  if (decrypted) return parseResult(decrypted);

  decrypted = tryDecrypt(cipherText, getLegacyKey(false), '.', 'base64');
  if (decrypted) return parseResult(decrypted);

  // 3. Try legacy crypto.ts format (PBKDF2 first, then SHA-256 fallback)
  decrypted = tryDecrypt(cipherText, getLegacyKey(true), ':', 'hex');
  if (decrypted) return parseResult(decrypted);

  decrypted = tryDecrypt(cipherText, getLegacyKey(false), ':', 'hex');
  if (decrypted) return parseResult(decrypted);

  return null;
}

function parseResult(text: string): unknown {
  try { return JSON.parse(text); } catch { return text; }
}

export interface PayPalSession {
  userId: string;
  email: string;
  name: string;
  provider: 'PAYPAL';
}

export function createPayPalSession(user: PayPalSession): string {
  const text = JSON.stringify(user);
  const salt = crypto.randomBytes(32);
  const key = deriveKey(salt);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'base64');
  encrypted += cipher.final('base64');
  const authTag = cipher.getAuthTag().toString('base64');
  return `v2.${iv.toString('base64')}.${salt.toString('base64')}.${encrypted}.${authTag}`;
}

const REQUIRED_PAYPAL_FIELDS = ['userId', 'email', 'name', 'provider'] as const;

export function verifyPayPalSession(token: string): PayPalSession | null {
  const result = decrypt(token);
  if (!result || typeof result !== 'object') return null;
  const obj = result as Record<string, unknown>;
  if (obj.provider !== 'PAYPAL') return null;
  if (!REQUIRED_PAYPAL_FIELDS.every(f => typeof obj[f] === 'string' && (obj[f] as string).length > 0)) {
    return null;
  }
  return result as PayPalSession;
}

export async function getPayPalSession(): Promise<PayPalSession | null> {
  try {
    const { cookies } = await import('next/headers');
    const cookieStore = await cookies();
    const isProd = process.env.NODE_ENV === 'production';
    const cookieName = isProd ? '__Host-paypal_session' : 'paypal_session';
    const token = cookieStore.get(cookieName)?.value;
    if (!token) return null;
    return verifyPayPalSession(token);
  } catch {
    return null;
  }
}
