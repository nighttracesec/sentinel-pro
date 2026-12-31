-- Migration: Remove app_installations.tier in favor of profiles.tier (single source of truth)
-- GitHub App installation billing is now resolved through billing_user_id → profiles.tier

-- 1. Add github_id to profiles for linking GitHub user IDs to Sentinel profiles
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS github_id BIGINT UNIQUE;

-- 2. Backfill existing profiles with github_id from auth.users metadata
UPDATE profiles p
SET github_id = (au.raw_user_meta_data->>'provider_id')::BIGINT
FROM auth.users au
WHERE p.id = au.id
  AND au.raw_user_meta_data->>'provider_id' IS NOT NULL
  AND p.github_id IS NULL;

-- 3. Update the handle_new_user trigger to also store github_id
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
BEGIN
  INSERT INTO public.profiles (id, email, username, github_id, tier)
  VALUES (
    NEW.id,
    NEW.email,
    COALESCE(
      NEW.raw_user_meta_data ->> 'preferred_username',
      NEW.raw_user_meta_data ->> 'user_name',
      split_part(NEW.email, '@', 1)
    ),
    (NEW.raw_user_meta_data ->> 'provider_id')::BIGINT,
    'FREE'
  )
  ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END;
$$;

-- 4. Drop tier from app_installations — billing_user_id is the link to profiles.tier
ALTER TABLE app_installations DROP COLUMN IF EXISTS tier;
