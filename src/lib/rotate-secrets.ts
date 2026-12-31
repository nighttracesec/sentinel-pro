import crypto from 'crypto';

export function generateEncryptionKey(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function reEncryptData(
  data: string,
  oldKey: string,
  newKey: string,
): string {
  const decipherAlgo = 'aes-256-gcm';

  const oldKeyBuf = crypto.createHash('sha256').update(oldKey).digest();
  const newKeyBuf = crypto.createHash('sha256').update(newKey).digest();

  const parts = data.split('.');
  if (parts.length !== 3) throw new Error('Invalid encrypted data format');

  const [ivB64, encrypted, authTagB64] = parts;

  const decipher = crypto.createDecipheriv(decipherAlgo, oldKeyBuf, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(authTagB64, 'base64'));

  let decrypted = decipher.update(encrypted, 'base64', 'utf8');
  decrypted += decipher.final('utf8');

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(decipherAlgo, newKeyBuf, iv);
  let result = cipher.update(decrypted, 'utf8', 'base64');
  result += cipher.final('base64');
  const authTag = cipher.getAuthTag().toString('base64');

  return `${iv.toString('base64')}.${result}.${authTag}`;
}
