import { describe, it, expect } from 'vitest';
import {
  MAX_ARCHIVE_BYTES,
  buildArchiveObjectKey,
  createRepositoryScan,
  getRepositoryScan,
  getRepositoryScanResult,
  isSafeScanId,
  validateArchiveRequest,
} from '@/lib/scanner/repository_scan_service';

describe('repository scan validation', () => {
  it('rejects empty and oversized archives', () => {
    expect(validateArchiveRequest('application/gzip', 0).ok).toBe(false);
    expect(validateArchiveRequest('application/gzip', MAX_ARCHIVE_BYTES + 1)).toMatchObject({
      ok: false,
      status: 413,
    });
  });

  it('rejects unsupported or missing content types', () => {
    expect(validateArchiveRequest('application/json', 10)).toMatchObject({ ok: false, status: 415 });
    expect(validateArchiveRequest(null, 10).ok).toBe(false);
    expect(validateArchiveRequest('text/plain', 10).ok).toBe(false);
  });

  it('accepts gzip with parameters', () => {
    expect(validateArchiveRequest('application/gzip', 10)).toEqual({ ok: true });
    expect(validateArchiveRequest('application/gzip; charset=binary', 10)).toEqual({ ok: true });
  });

  it('accepts only UUID scan ids', () => {
    expect(isSafeScanId('11111111-2222-3333-4444-555555555555')).toBe(true);
    expect(isSafeScanId('not-a-uuid')).toBe(false);
    expect(isSafeScanId('../../etc/passwd')).toBe(false);
    expect(isSafeScanId(null)).toBe(false);
  });

  it('scopes archive keys by owner and scan id', () => {
    expect(buildArchiveObjectKey('owner-1', 'scan-1')).toBe('owner-1/scan-1.tar.gz');
  });
});

type WriteClient = Parameters<typeof createRepositoryScan>[1] & { __removed: string[] };

function makeWriteClient(
  opts: { uploadError?: unknown; insertError?: unknown; removed?: string[] } = {},
): WriteClient {
  const removed = opts.removed ?? [];
  return {
    storage: {
      from: () => ({
        upload: async () => ({ error: opts.uploadError ?? null }),
        remove: async (keys: string[]) => {
          removed.push(...keys);
          return { error: null };
        },
      }),
    },
    from: () => ({ insert: async () => ({ error: opts.insertError ?? null }) }),
    __removed: removed,
  } as unknown as WriteClient;
}

describe('createRepositoryScan', () => {
  it('enqueues a PENDING scan', async () => {
    const client = makeWriteClient();
    const res = await createRepositoryScan({ ownerId: 'o', scanReservationId: 'r', archive: Buffer.from('gz') }, client);
    expect(res.status).toBe('PENDING');
    expect(isSafeScanId(res.scanId)).toBe(true);
  });

  it('throws without leaking an object when the upload fails', async () => {
    const client = makeWriteClient({ uploadError: { message: 'nope' } });
    await expect(
      createRepositoryScan({ ownerId: 'o', scanReservationId: 'r', archive: Buffer.from('gz') }, client),
    ).rejects.toThrow(/upload failed/i);
    expect(client.__removed).toEqual([]);
  });

  it('removes the uploaded object when the row insert fails', async () => {
    const client = makeWriteClient({ insertError: { message: 'db down' } });
    await expect(
      createRepositoryScan({ ownerId: 'o', scanReservationId: 'r', archive: Buffer.from('gz') }, client),
    ).rejects.toThrow(/enqueue/i);
    expect(client.__removed.length).toBe(1);
  });
});

type ReadClient = Parameters<typeof getRepositoryScan>[2];

function makeReadClient(row: unknown): ReadClient {
  const chain: Record<string, unknown> = {};
  chain.eq = () => chain;
  chain.maybeSingle = async () => ({ data: row, error: null });
  return { from: () => ({ select: () => chain }) } as unknown as ReadClient;
}

describe('getRepositoryScan', () => {
  it('returns null when the row is missing', async () => {
    expect(
      await getRepositoryScan('11111111-2222-3333-4444-555555555555', 'o', makeReadClient(null)),
    ).toBeNull();
  });

  it('maps a status summary and omits an absent error', async () => {
    const row = {
      id: '11111111-2222-3333-4444-555555555555',
      status: 'PENDING',
      created_at: 'a',
      updated_at: 'b',
      error_message: null,
      result: null,
    };
    expect(await getRepositoryScan(row.id, 'o', makeReadClient(row))).toEqual({
      scanId: row.id,
      status: 'PENDING',
      createdAt: 'a',
      updatedAt: 'b',
    });
  });
});

describe('getRepositoryScanResult', () => {
  it('answers 409 while the scan is not COMPLETED', async () => {
    const row = { id: 'x', status: 'PROCESSING', result: null, error_message: null };
    expect(await getRepositoryScanResult('x', 'o', makeReadClient(row))).toMatchObject({
      ok: false,
      status: 409,
      scanStatus: 'PROCESSING',
    });
  });

  it('returns the stored envelope when COMPLETED', async () => {
    const envelope = { scanId: 'x', status: 'COMPLETED', signals: [] };
    const row = { id: 'x', status: 'COMPLETED', result: envelope, error_message: null };
    expect(await getRepositoryScanResult('x', 'o', makeReadClient(row))).toEqual({
      ok: true,
      result: envelope,
    });
  });
});
