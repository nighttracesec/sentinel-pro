import { describe, it, expect, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  isMissingSchemaError,
  recordMachineActivity,
  resolveRequestMachine,
} from '@/lib/machine-activity';
import { createRepositoryScan } from '@/lib/scanner/repository_scan_service';

interface MockDbSpec {
  repositoryInsertErrors?: Array<{ message: string; code?: string } | null>;
  throwOnActivityInsert?: boolean;
}

function makeMockClient(spec: MockDbSpec = {}) {
  const repositoryInserts: Record<string, unknown>[] = [];
  const activityInserts: Record<string, unknown>[] = [];
  const usageUpdates: Record<string, unknown>[] = [];
  const removedKeys: string[][] = [];
  let repoIdx = 0;

  const client = {
    storage: {
      from: () => ({
        upload: async () => ({ error: null }),
        remove: async (keys: string[]) => {
          removedKeys.push(keys);
          return { error: null };
        },
      }),
    },
    from: (table: string) => ({
      insert: async (row: Record<string, unknown>) => {
        if (table === 'repository_scans') {
          repositoryInserts.push(row);
          const err = spec.repositoryInsertErrors?.[repoIdx++] ?? null;
          return { error: err, data: null };
        }
        if (table === 'machine_activity_events') {
          if (spec.throwOnActivityInsert) throw new Error('network boom');
          activityInserts.push(row);
          return { error: null };
        }
        return { error: null };
      },
      update: (row: Record<string, unknown>) => {
        usageUpdates.push(row);
        const chain = {
          eq: () => chain,
          then: (resolve: (v: unknown) => unknown) => Promise.resolve({ error: null }).then(resolve),
        };
        return chain;
      },
    }),
  } as unknown as SupabaseClient;

  return { client, repositoryInserts, activityInserts, usageUpdates, removedKeys };
}

describe('machine activity tracking and repository scan writes', () => {
  it('isMissingSchemaError detects Postgres/PostgREST schema codes and messages', () => {
    expect(isMissingSchemaError({ code: '42P01', message: 'relation does not exist' })).toBe(true);
    expect(isMissingSchemaError({ code: 'PGRST204', message: 'schema cache' })).toBe(true);
    expect(isMissingSchemaError({ code: '23505', message: 'duplicate key value' })).toBe(false);
  });

  it('resolveRequestMachine prefers headers, falls back to body and defaults safely', () => {
    const headers = new Headers({
      'x-sentinel-machine-name': 'vps-runner-01',
      'x-forwarded-for': '203.0.113.44, 10.0.0.1',
      'x-sentinel-module': 'oracle',
    });
    const m1 = resolveRequestMachine(headers, { machine_name: 'evil name!', module: 'cli' });
    expect(m1.machineName).toBe('vps-runner-01');
    expect(m1.module).toBe('oracle');

    const m2 = resolveRequestMachine(new Headers(), { machine_name: 'cli-box_7', module: 'audit' });
    expect(m2).toMatchObject({ machineName: 'cli-box_7', module: 'audit' });

    const m3 = resolveRequestMachine(new Headers());
    expect(m3.module).toBe('cloud');
    expect(m3.machineName.length).toBeGreaterThan(1);
  });

  it('createRepositoryScan writes machine columns and actor-scoped activity event', async () => {
    const { client, repositoryInserts, activityInserts, usageUpdates } = makeMockClient();
    const res = await createRepositoryScan(
      {
        ownerId: 'billing-owner-uuid',
        actorUserId: 'actor-member-uuid',
        scanReservationId: 'res-1',
        groupId: 'group-uuid-1',
        repositoryId: 'repo-uuid-1',
        archive: Buffer.from('gzipped-tar-bytes'),
        repoLabel: 'acme/widget',
        commitSha: 'a'.repeat(40),
        machine: { machineName: 'oracle-node-9', clientIp: '198.51.100.7', module: 'oracle' },
      },
      client,
    );

    expect(res.status).toBe('PENDING');
    expect(repositoryInserts).toHaveLength(1);
    expect(repositoryInserts[0]).toMatchObject({
      machine_name: 'oracle-node-9',
      client_ip: '198.51.100.7',
      module: 'oracle',
      owner_id: 'billing-owner-uuid',
    });
    expect(activityInserts).toHaveLength(1);
    expect(activityInserts[0]).toMatchObject({
      user_id: 'actor-member-uuid',
      group_id: 'group-uuid-1',
      machine_name: 'oracle-node-9',
      module: 'oracle',
      event_type: 'scan.repository.enqueue',
      resource: 'acme/widget',
    });
    expect(usageUpdates[0]).toMatchObject({ machine_name: 'oracle-node-9', module: 'oracle' });
  });

  it('createRepositoryScan retries without machine columns when migration is not applied yet', async () => {
    const { client, repositoryInserts, removedKeys } = makeMockClient({
      repositoryInsertErrors: [
        { code: 'PGRST204', message: "Could not find the 'machine_name' column of 'repository_scans' in the schema cache" },
        null,
      ],
    });
    const res = await createRepositoryScan(
      {
        ownerId: 'user-uuid',
        scanReservationId: 'res-2',
        archive: Buffer.from('archive'),
        machine: { machineName: 'cli-box', clientIp: '127.0.0.1', module: 'cli' },
      },
      client,
    );
    expect(res.status).toBe('PENDING');
    expect(repositoryInserts).toHaveLength(2);
    expect('machine_name' in repositoryInserts[0]).toBe(true);
    expect('machine_name' in repositoryInserts[1]).toBe(false);
    expect(removedKeys).toHaveLength(0);
  });

  it('createRepositoryScan cleans up orphaned storage and throws on non-schema insert errors', async () => {
    const { client, repositoryInserts, removedKeys } = makeMockClient({
      repositoryInsertErrors: [{ code: '23505', message: 'duplicate key value violates unique constraint' }],
    });
    await expect(
      createRepositoryScan(
        {
          ownerId: 'user-uuid',
          scanReservationId: 'res-3',
          archive: Buffer.from('archive'),
          machine: { machineName: 'cli-box', clientIp: '127.0.0.1', module: 'cli' },
        },
        client,
      ),
    ).rejects.toThrow(/Failed to enqueue repository scan/);
    expect(repositoryInserts).toHaveLength(1);
    expect(removedKeys).toHaveLength(1);
  });

  it('recordMachineActivity never throws even when remote insert throws or update chain is incomplete', async () => {
    const brokenClient = {
      from: () => ({
        insert: async () => {
          throw new Error('supabase unreachable');
        },
        update: () => ({ /* mock chain without eq */ }),
      }),
    } as unknown as SupabaseClient;

    await expect(
      recordMachineActivity(
        {
          userId: 'user-1',
          machine: { machineName: 'm1', clientIp: '1.2.3.4', module: 'cli' },
          eventType: 'scan.remote',
        },
        { client: brokenClient },
      ),
    ).resolves.toEqual({ recorded: false, backend: 'none' });
  });

  it('recordMachineActivity persists to local SQLite when no client is provided (dual mode)', async () => {
    const { getDb } = await import('@/lib/local-db');
    const machineName = `test-box-${Date.now().toString(36).slice(-6)}`;
    const res = await recordMachineActivity({
      userId: 'local-test-user',
      machine: { machineName, clientIp: '127.0.0.1', module: 'cli' },
      eventType: 'scan.local',
      metadata: { test: true },
    });

    if (!res.recorded) {
      // Remote Supabase env vars are not configured in unit tests, so SQLite backend is expected to record.
      throw new Error(`Expected activity to be recorded (got ${JSON.stringify(res)})`);
    }

    const db = getDb();
    const row = db
      .prepare('SELECT user_id, machine_name, module, event_type FROM machine_activity_events WHERE machine_name = ?')
      .get(machineName) as { user_id: string; machine_name: string; module: string; event_type: string } | undefined;

    try {
      expect(row).toBeTruthy();
      expect(row?.user_id).toBe('local-test-user');
      expect(row?.module).toBe('cli');
      expect(row?.event_type).toBe('scan.local');
    } finally {
      db.prepare('DELETE FROM machine_activity_events WHERE machine_name = ?').run(machineName);
    }
  });
});
