-- Migration: Backfill missing profiles for existing users
-- Date: 2026-07-03
-- Creates profiles for all auth.users who signed up before the
-- on_auth_user_created trigger was deployed. Idempotent — safe to re-run.

INSERT INTO public.profiles (id, email, username, tier)
SELECT
  au.id,
  au.email,
  COALESCE(
    au.raw_user_meta_data ->> 'preferred_username',
    au.raw_user_meta_data ->> 'user_name',
    split_part(au.email, '@', 1)
  ),
  'FREE'
FROM auth.users au
LEFT JOIN public.profiles p ON p.id = au.id
WHERE p.id IS NULL;
