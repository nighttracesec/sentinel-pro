/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';
import { writeInstallationRepository, resolveInstallationOwner, removeInstallationRepositories } from '@/lib/github-app';

// P0.2 (commit 1) contract: App-created repository rows are TENANT-owned
// (owner_id = app_installations.billing_user_id) and are never keyed on
// github_id alone. github_id-only upserts/selects could cross-tenant mutate or
// reuse another tenant's repository row once repositories becomes
// UNIQUE(owner_id, github_id).

const mocks = vi.hoisted(() => ({
  billingUserId: vi.fn<(id: number) => string | null>(),
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: () => ({
      select: () => ({
        eq: () => ({ maybeSingle: async () => ({ data: { billing_user_id: mocks.billingUserId(1) } as { billing_user_id: string | null } | null, error: null }) }),
      }),
    }),
  }),
}));

type RepoOp = { kind: 'select'; table: string; cols: string[]; filters: { col: string; val: unknown; op: 'eq' | 'is' }[] }
  | { kind: 'insert'; table: string; payload: Record<string, unknown> }
  | { kind: 'update'; table: string; payload: Record<string, unknown>; id?: string }
  | { kind: 'delete'; table: string; filters: { col: string; val: unknown; op: 'eq' | 'in' }[] };

function makeSupabaseMock(rows: Record<string, unknown>[] = []) {
  const ops: RepoOp[] = [];
  const printer = {
    get ops() { return ops; },
  };
  const writeOp = (op: RepoOp) => { ops.push(op); };
  const supabase = {
    from: (table: string) => {
      const builder: any = {
        select: () => {
          const q: any = {
            filters: [] as { col: string; val: unknown }[],
            eq(col: string, val: unknown) { this.filters.push({ col, val }); return this; },
            is(col: string, val: unknown) { this.filters.push({ col, val }); return this; },
            async maybeSingle() {
              writeOp({ kind: 'select', table, cols: [], filters: q.filters.map((f: { col: string; val: unknown }) => ({ ...f, op: f.col === 'owner_id' || f.col === 'github_id' || f.col === 'installation_id' ? 'eq' as const : 'eq' as const })) });
              const match = rows.find(r => q.filters.every((f: { col: string; val: unknown }) => r[f.col] === f.val));
              return { data: match || null, error: null };
            },
          };
          return q;
        },
        insert: async (payload: any) => {
          writeOp({ kind: 'insert', table, payload });
          const conflict = rows.some(r => payload.github_id !== undefined && r.github_id === payload.github_id);
          if (conflict) return { error: { message: 'duplicate key value violates unique constraint github_id' } };
          rows.push(payload);
          return { error: null };
        },
        update: (payload: any) => {
          writeOp({ kind: 'update', table, payload });
          const q: any = {
            eq: (col: string, val: any) => {
              const idMatch = col === 'id' ? val : undefined;
              const target = rows.find(r => r[col] === val);
              if (target) Object.assign(target, payload);
              if (idMatch !== undefined) {
                const last = ops[ops.length - 1];
                if (last.kind === 'update') last.id = idMatch;
              }
              return { error: null, data: target || null };
            },
          };
          return q;
        },
        delete: () => {
          const op: any = { kind: 'delete', table, filters: [] as { col: string; val: unknown; op: 'eq' | 'in' }[] };
          ops.push(op);
          const q: any = {
            eq(col: string, val: any) { op.filters.push({ col, val, op: 'eq' }); return q; },
            in(col: string, val: any) { op.filters.push({ col, val, op: 'in' }); return q; },
          };
          return q;
        },
      };
      return builder;
    },
  };
  return { supabase: supabase as unknown as SupabaseClient, printer };
}

describe('Installation owner resolution (P0.2)', () => {
  beforeEach(() => { mocks.billingUserId.mockReset(); });

  it('resolves the tenant owner from app_installations.billing_user_id', async () => {
    mocks.billingUserId.mockReturnValue('tenant-a');
    expect(await resolveInstallationOwner(1)).toBe('tenant-a');
  });

  it('returns null (fail closed) for an unlinked installation', async () => {
    mocks.billingUserId.mockReturnValue(null);
    expect(await resolveInstallationOwner(1)).toBeNull();
  });
});

describe('writeInstallationRepository (P0.2)', () => {
  it('writes a tenant-owned row and never keys on github_id alone', async () => {
    const { supabase, printer } = makeSupabaseMock([]);
    await writeInstallationRepository(supabase, 'tenant-a', 100, { id: 5, fullName: 'owner/repo', private: false, defaultBranch: 'main' });
    const insert = printer.ops.find(o => o.kind === 'insert') as Extract<RepoOp, { kind: 'insert' }> | undefined;
    expect(insert).toBeDefined();
    expect(insert!.payload).toMatchObject({ owner_id: 'tenant-a', github_id: 5, installation_id: 100, github_full_name: 'owner/repo', visibility: 'PUBLIC' });
  });

  it('reuses the existing row id for the same (owner_id, github_id)', async () => {
    const { supabase, printer } = makeSupabaseMock([
      { id: 'row-app-1', owner_id: 'tenant-a', github_id: 5, installation_id: 100 },
    ]);
    await writeInstallationRepository(supabase, 'tenant-a', 100, { id: 5, fullName: 'owner/repo', private: false, defaultBranch: 'main' });
    expect(printer.ops.some(o => o.kind === 'update' && o.id === 'row-app-1')).toBe(true);
    expect(printer.ops.some(o => o.kind === 'insert')).toBe(false);
  });

  it('does NOT overwrite another tenant row with the same github_id', async () => {
    const { supabase, printer } = makeSupabaseMock([
      { id: 'row-tenant-b', owner_id: 'tenant-b', github_id: 5, installation_id: 999 },
    ]);
    // insert fails against the live UNIQUE(github_id) and there is no unowned row
    await writeInstallationRepository(supabase, 'tenant-a', 100, { id: 5, fullName: 'owner/repo', private: false, defaultBranch: 'main' });
    const updates = printer.ops.filter(o => o.kind === 'update') as Extract<RepoOp, { kind: 'update' }>[];
    expect(updates).toHaveLength(0);
    expect(printer.ops.some(o => o.kind === 'insert')).toBe(true); // attempted, fails closed
  });
});

describe('removeInstallationRepositories (P0.2)', () => {
  it('scopes the delete by installation_id', async () => {
    const { supabase, printer } = makeSupabaseMock([]);
    await removeInstallationRepositories(supabase, 100, [1, 2]);
    const del = printer.ops.find(o => o.kind === 'delete') as Extract<RepoOp, { kind: 'delete' }> | undefined;
    expect(del).toBeDefined();
    expect(del!.filters.some(f => f.col === 'installation_id')).toBe(true);
    expect(del!.filters.find(f => f.col === 'installation_id')!.val).toBe(100);
  });
});