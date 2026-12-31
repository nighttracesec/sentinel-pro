import crypto from 'crypto';
import type { SupabaseClient } from '@supabase/supabase-js';
import { getSupabaseAdmin } from '@/lib/admin';
import type { MachineIdentity } from '@/lib/machine-tracking';
import { isMissingSchemaError, recordMachineActivity } from '@/lib/machine-activity';

/**
 * Hosted repository-scan API core (P0-6).
 *
 * The API owns validation, the Storage upload and the `repository_scans` row.
 * The engine never runs here — the worker claims the row, extracts the archive
 * with `packages/worker/core/intake/secure-archive.js`, scans and writes the
 * result envelope back. This module exposes nothing about engine internals.
 */

export const REPOSITORY_SCAN_BUCKET = 'repository-scan-uploads';

/** 25 MiB. Must match the bucket file_size_limit and the extractor's compressed cap. */
export const MAX_ARCHIVE_BYTES = 26_214_400;

/** Kept in sync with the bucket's allowed_mime_types. */
export const ARCHIVE_CONTENT_TYPES = [
  'application/gzip',
  'application/x-gzip',
  'application/tar',
  'application/x-tar',
  'application/octet-stream',
] as const;

/** Short TTL: source archives are not retained by default. */
export const ARCHIVE_TTL_MS = 60 * 60 * 1000;

export const REPOSITORY_SCAN_STATUSES = [
  'PENDING',
  'PROCESSING',
  'COMPLETED',
  'FAILED',
  'CANCELLED',
] as const;

export type RepositoryScanStatus = (typeof REPOSITORY_SCAN_STATUSES)[number];

export interface RepositoryScanSummary {
  scanId: string;
  status: RepositoryScanStatus;
  createdAt: string;
  updatedAt: string;
  error?: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isSafeScanId(id: unknown): id is string {
  return typeof id === 'string' && UUID_RE.test(id);
}

export function buildArchiveObjectKey(ownerId: string, scanId: string): string {
  // ownerId is a trusted server-side subject; scanId is a generated UUID.
  return `${ownerId}/${scanId}.tar.gz`;
}

export type ArchiveValidation =
  | { ok: true }
  | { ok: false; status: number; error: string };

export function validateArchiveRequest(contentType: string | null, byteLength: number): ArchiveValidation {
  if (!Number.isFinite(byteLength) || byteLength <= 0) {
    return { ok: false, status: 400, error: 'Repository archive body is required.' };
  }
  if (byteLength > MAX_ARCHIVE_BYTES) {
    return {
      ok: false,
      status: 413,
      error: `Repository archive too large. Maximum ${MAX_ARCHIVE_BYTES} bytes.`,
    };
  }
  const type = (contentType ?? '').split(';')[0].trim().toLowerCase();
  if (!ARCHIVE_CONTENT_TYPES.includes(type as (typeof ARCHIVE_CONTENT_TYPES)[number])) {
    return {
      ok: false,
      status: 415,
      error: `Unsupported archive content type '${type}'. Send a gzip tar body.`,
    };
  }
  return { ok: true };
}

export interface CreateRepositoryScanInput {
  ownerId: string;
  scanReservationId: string;
  groupId?: string | null;
  repositoryId?: string | null;
  archive: Buffer;
  repoLabel?: string | null;
  commitSha?: string | null;
  machine?: MachineIdentity | null;
  actorUserId?: string | null;
}

export async function createRepositoryScan(
  input: CreateRepositoryScanInput,
  client: SupabaseClient = getSupabaseAdmin(),
): Promise<{ scanId: string; status: RepositoryScanStatus }> {
  const scanId = crypto.randomUUID();
  const archiveKey = buildArchiveObjectKey(input.ownerId, scanId);
  const archiveExpiresAt = new Date(Date.now() + ARCHIVE_TTL_MS).toISOString();

  const upload = await client.storage
    .from(REPOSITORY_SCAN_BUCKET)
    .upload(archiveKey, input.archive, { contentType: 'application/gzip', upsert: false });
  if (upload.error) {
    throw new Error(`Archive upload failed: ${upload.error.message}`);
  }

  const baseRow: Record<string, unknown> = {
    id: scanId,
    owner_id: input.ownerId,
    scan_reservation_id: input.scanReservationId,
    group_id: input.groupId ?? null,
    repository_id: input.repositoryId ?? null,
    source: 'upload',
    status: 'PENDING',
    repo_label: input.repoLabel ?? null,
    commit_sha: input.commitSha ?? null,
    archive_key: archiveKey,
    archive_bytes: input.archive.byteLength,
    archive_expires_at: archiveExpiresAt,
  };

  let insertResult = await client.from('repository_scans').insert(
    input.machine
      ? {
          ...baseRow,
          machine_name: input.machine.machineName,
          client_ip: input.machine.clientIp,
          module: input.machine.module,
        }
      : baseRow,
  );

  if (insertResult.error && input.machine && isMissingSchemaError(insertResult.error)) {
    insertResult = await client.from('repository_scans').insert(baseRow);
  }

  if (insertResult.error) {
    // Never leave an orphaned object behind a failed row insert.
    await client.storage.from(REPOSITORY_SCAN_BUCKET).remove([archiveKey]).catch(() => {});
    throw new Error(`Failed to enqueue repository scan: ${insertResult.error.message}`);
  }

  if (input.machine && input.actorUserId) {
    await recordMachineActivity(
      {
        userId: input.actorUserId,
        machine: input.machine,
        eventType: 'scan.repository.enqueue',
        groupId: input.groupId ?? null,
        resource: input.repoLabel ?? null,
        metadata: { scan_id: scanId, repository_id: input.repositoryId ?? null },
      },
      { client },
    );
  }

  return { scanId, status: 'PENDING' };
}

export async function getRepositoryScanGroupScope(scanId: string, client: SupabaseClient = getSupabaseAdmin()) {
  const { data, error } = await client.from("repository_scans").select("owner_id,group_id,repository_id").eq("id", scanId).maybeSingle();
  if (error) throw new Error("Unable to resolve repository scan scope");
  return data as { owner_id: string; group_id: string | null; repository_id: string | null } | null;
}

interface Row {
  id: string;
  status: RepositoryScanStatus;
  created_at: string;
  updated_at: string;
  error_message: string | null;
  result: unknown;
}

export async function getRepositoryScan(
  scanId: string,
  ownerId: string,
  client: SupabaseClient = getSupabaseAdmin(),
): Promise<RepositoryScanSummary | null> {
  const { data, error } = await client
    .from('repository_scans')
    .select('id, status, created_at, updated_at, error_message')
    .eq('id', scanId)
    .eq('owner_id', ownerId)
    .maybeSingle();
  if (error) throw new Error(error.message);
  if (!data) return null;

  const row = data as unknown as Row;
  return {
    scanId: row.id,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ...(row.error_message ? { error: row.error_message } : {}),
  };
}

export async function getRepositoryScanByReservation(
  reservationId: string,
  ownerId: string,
  client: SupabaseClient = getSupabaseAdmin(),
): Promise<{ scanId: string; status: RepositoryScanStatus } | null> {
  const { data, error } = await client.from('repository_scans')
    .select('id,status').eq('scan_reservation_id', reservationId).eq('owner_id', ownerId).maybeSingle();
  if (error) throw new Error(error.message);
  if (!data) return null;
  return { scanId: data.id, status: data.status as RepositoryScanStatus };
}

export type RepositoryScanResult =
  | { ok: true; result: unknown }
  | { ok: false; status: number; error: string; scanStatus?: RepositoryScanStatus }
  | null;

export async function getRepositoryScanResult(
  scanId: string,
  ownerId: string,
  client: SupabaseClient = getSupabaseAdmin(),
): Promise<RepositoryScanResult> {
  const { data, error } = await client
    .from('repository_scans')
    .select('id, status, result, error_message')
    .eq('id', scanId)
    .eq('owner_id', ownerId)
    .maybeSingle();
  if (error) throw new Error(error.message);
  if (!data) return null;

  const row = data as unknown as Row;
  if (row.status !== 'COMPLETED') {
    return {
      ok: false,
      status: 409,
      error: `Scan is ${row.status}; result is not available.`,
      scanStatus: row.status,
    };
  }
  return { ok: true, result: row.result };
}
