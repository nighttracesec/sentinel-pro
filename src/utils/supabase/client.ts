import { createBrowserClient } from "@supabase/ssr";
import type { User } from "@supabase/supabase-js";

type SupabaseAuthSession = {
  user: User;
  provider_token?: string;
  provider_refresh_token?: string;
} | null;

type SupabaseClientLike = {
  auth: {
    getUser: () => Promise<{ data: { user: User | null }; error: unknown | null }>;
    getSession: () => Promise<{ data: { session: SupabaseAuthSession }; error: unknown | null }>;
    signInWithOAuth: (args: unknown) => Promise<{ data: unknown | null; error: unknown | null }>;
    signOut: () => Promise<{ error: unknown | null }>;
    onAuthStateChange: (
      callback: (event: string, session: SupabaseAuthSession) => void,
    ) => {
      data: { subscription: { unsubscribe: () => void } };
    };
  };
  from: (table: string) => SupabaseQueryBuilder;
  channel: (name: string) => SupabaseChannelLike;
  removeChannel: (channel: unknown) => void;
};

type QueryRow = Record<string, unknown>;
type QueryArrayResult = { data: QueryRow[] | null; error: unknown | null };
type QuerySingleResult = { data: QueryRow | null; error: unknown | null };

type SupabaseChannelLike = {
  on: (event: string, filter?: unknown, callback?: (payload: Record<string, unknown>) => void) => SupabaseChannelLike;
  subscribe: (callback?: (status: string) => void) => { unsubscribe: () => void };
  unsubscribe: () => void;
};

type SupabaseQueryBuilder = PromiseLike<QueryArrayResult> & {
  select: (columns?: string) => SupabaseQueryBuilder;
  insert: (values: unknown) => SupabaseQueryBuilder;
  update: (values: unknown) => SupabaseQueryBuilder;
  delete: () => SupabaseQueryBuilder;
  eq: (column: string, value: unknown) => SupabaseQueryBuilder;
  neq: (column: string, value: unknown) => SupabaseQueryBuilder;
  is: (column: string, value: unknown) => SupabaseQueryBuilder;
  in: (column: string, values: unknown[]) => SupabaseQueryBuilder;
  not: (column: string, operator: string, value: unknown) => SupabaseQueryBuilder;
  or: (filters: string) => SupabaseQueryBuilder;
  lt: (column: string, value: unknown) => SupabaseQueryBuilder;
  lte: (column: string, value: unknown) => SupabaseQueryBuilder;
  gt: (column: string, value: unknown) => SupabaseQueryBuilder;
  gte: (column: string, value: unknown) => SupabaseQueryBuilder;
  order: (column: string, options?: unknown) => SupabaseQueryBuilder;
  limit: (count: number) => SupabaseQueryBuilder;
  range: (from: number, to: number) => SupabaseQueryBuilder;
  ilike: (column: string, pattern: string) => SupabaseQueryBuilder;
  like: (column: string, pattern: string) => SupabaseQueryBuilder;
  contains: (column: string, value: unknown) => SupabaseQueryBuilder;
  overlaps: (column: string, value: unknown) => SupabaseQueryBuilder;
  single: () => Promise<QuerySingleResult>;
  maybeSingle: () => Promise<QuerySingleResult>;
  throwOnError: () => SupabaseQueryBuilder;
};

function createNoopQueryBuilder() {
  const builder = {} as SupabaseQueryBuilder;
  const arrayResult: QueryArrayResult = { data: [], error: null };
  const singleResult: QuerySingleResult = { data: null, error: null };

  for (const method of ['select', 'insert', 'update', 'delete', 'eq', 'neq', 'is', 'in', 'not', 'or', 'lt', 'lte', 'gt', 'gte', 'order', 'limit', 'range', 'ilike', 'like', 'contains', 'overlaps'] as const) {
    (builder as unknown as Record<string, unknown>)[method] = () => builder;
  }

  builder.then = ((onfulfilled, onrejected) => Promise.resolve(arrayResult).then(onfulfilled, onrejected)) as SupabaseQueryBuilder['then'];
  builder.single = async () => singleResult;
  builder.maybeSingle = async () => singleResult;
  builder.throwOnError = () => builder;

  return builder;
}

function createNoopChannel() {
  const channel = {} as SupabaseChannelLike;
  return channel;
}

function createNoopSupabaseClient() {
  return {
    auth: {
      getUser: async () => ({ data: { user: null }, error: null }),
      getSession: async () => ({ data: { session: null }, error: null }),
      signInWithOAuth: async () => ({ data: null, error: { message: 'Supabase is not configured' } }),
      signOut: async () => ({ error: null }),
      onAuthStateChange: () => ({
        data: { subscription: { unsubscribe: () => undefined } },
      }),
    },
    from: () => createNoopQueryBuilder(),
    channel: () => createNoopChannel(),
    removeChannel: () => undefined,
  } as SupabaseClientLike;
}

export const createClient = (): SupabaseClientLike => {
  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

  // Si no hay llaves (como en el build de CI), devolvemos un cliente dummy
  // o manejamos el error sin que la app explote.
  if (!supabaseUrl || !supabaseKey) {
    console.warn("Sentinel: Supabase credentials missing. Returning stub client for build.");
    return createNoopSupabaseClient();
  }

  return createBrowserClient(supabaseUrl, supabaseKey) as unknown as SupabaseClientLike;
};
