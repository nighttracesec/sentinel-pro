import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertServiceRoleKey } from './require-service-role.js';

function jwtWithRole(role) {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: 'worker', role })}.sig`;
}

test('accepts a service_role JWT', () => {
  const info = assertServiceRoleKey(jwtWithRole('service_role'));
  assert.equal(info.role, 'service_role');
  assert.equal(info.kind, 'jwt');
});

test('accepts a new-style Supabase secret key without inspecting it', () => {
  const info = assertServiceRoleKey('sb_secret_abcdef0123456789');
  assert.equal(info.kind, 'supabase-secret-key');
});

test('rejects a JWT whose role is not service_role', () => {
  // The misconfiguration that made the worker a silent no-op: a present key
  // that cannot bypass RLS, so no queue rows are visible and every scan is
  // dropped while the process still looks healthy.
  assert.throws(() => assertServiceRoleKey(jwtWithRole('anon')), /role "anon", not "service_role"/);
  assert.throws(() => assertServiceRoleKey(jwtWithRole('authenticated')), /not "service_role"/);
  assert.throws(() => assertServiceRoleKey(jwtWithRole('postgres')), /not "service_role"/);
});

test('rejects a publishable (anon) key', () => {
  // sb_publishable_ keys are anonymous clients: they cannot bypass RLS and the
  // queue RPCs are revoked for anon, so the worker would be a silent no-op. It
  // is not a JWT, so the role cannot be read from a claim -- the prefix is the
  // only signal, and it has to be acted on.
  assert.throws(() => assertServiceRoleKey('sb_publishable_abcdef0123456789'), /publishable \(anon\) key/);
});

test('rejects an empty key', () => {
  assert.throws(() => assertServiceRoleKey(''), /empty/);
  assert.throws(() => assertServiceRoleKey(undefined), /empty/);
});

test('tolerates an unrecognisable key so the API can reject it loudly', () => {
  // Not a JWT and not an sb_secret_ key: the role cannot be read offline, but
  // PostgREST returns an explicit 401 rather than silently filtering rows.
  assert.doesNotThrow(() => assertServiceRoleKey('not-a-jwt-at-all'));
  assert.doesNotThrow(() => assertServiceRoleKey('a.b.c'));
});

test('decodes base64url payloads', () => {
  // Role values that are not URL-safe must still round-trip.
  const info = assertServiceRoleKey(jwtWithRole('service_role'));
  assert.equal(info.role, 'service_role');
});