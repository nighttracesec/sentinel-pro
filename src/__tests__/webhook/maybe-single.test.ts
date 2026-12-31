import { describe, it, expect } from 'vitest';

// This test documents the expected shape of PostgrestSingleResponse
// returned by @supabase/supabase-js v2's .maybeSingle().
//
// It is NOT an integration test against Supabase. It proves JS semantics:
//   { data: null, error: null, ... }  → truthy
//   { data: {...}, error: null, ... } → truthy (same)
//
// The original code checked `if (result)` / `if (!result)` on the response
// object instead of destructuring `{ data }`. These tests demonstrate why
// that pattern was incorrect regardless of whether `data` contains a row
// or null. See ADR-0008: Consequence "maybeSingle destructuring fix".

describe('maybeSingle() response shape', () => {
  it('response object is truthy regardless of data content', () => {
    const nullData = { data: null };
    const rowData = { data: { id: 'abc' } };

    // The response object itself is always truthy
    expect(Boolean(nullData)).toBe(true);
    expect(Boolean(rowData)).toBe(true);

    // Only destructuring { data } distinguishes them
    expect(nullData.data).toBeNull();
    expect(rowData.data).toEqual({ id: 'abc' });
  });

  it('original `if (!existing)` never enters even when repo exists', () => {
    const response = { data: { id: 'existing-repo' }, error: null };

    // Original bug pattern: checks response, not response.data
    const existing = response;
    expect(!existing).toBe(false);     // never enters the insert branch
    expect(!response.data).toBe(false); // data exists — should skip
  });

  it('original `if (existing)` always enters even when no duplicate', () => {
    const response = { data: null, error: null };

    // Original bug pattern: checks response, not response.data
    const existing = response;
    expect(existing).toBeTruthy();       // always enters the "duplicate" branch
    expect(response.data).toBeNull();    // but there's no duplicate
  });

  it('correct pattern: { data } destructuring works properly', () => {
    const response = { data: null };

    const { data } = response;
    expect(!data).toBe(true);   // correctly identifies no data
    expect(data).toBeNull();    // correctly null
  });
});
