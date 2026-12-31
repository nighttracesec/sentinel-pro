BEGIN;

ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS github_login TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS github_avatar_url TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS paypal_status TEXT;
DROP POLICY IF EXISTS "Users can manage their own profile" ON public.profiles;
DROP POLICY IF EXISTS "Users can read their own profile" ON public.profiles;
CREATE POLICY "Users can read their own profile" ON public.profiles FOR SELECT TO authenticated USING (auth.uid()=id);
REVOKE INSERT,UPDATE,DELETE ON public.profiles FROM authenticated;
GRANT SELECT ON public.profiles TO authenticated;

DO $$ BEGIN
  CREATE TYPE public.group_member_role AS ENUM ('OWNER','ADMIN','MEMBER');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE TYPE public.group_permission AS ENUM
    ('VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','USE_INTEGRATIONS','VIEW_ACTIVITY','VIEW_SCAN_DETAILS','MANAGE_MEMBERS');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE TYPE public.group_access_request_state AS ENUM ('PENDING','APPROVED','REJECTED','REVOKED','EXPIRED');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE TYPE public.group_reaction AS ENUM ('GREEN','AMBER','RED');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS public.collaboration_groups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  billing_owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ARCHIVED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id, owner_id),
  CHECK (owner_id = billing_owner_id)
);
CREATE INDEX IF NOT EXISTS idx_collaboration_groups_owner ON public.collaboration_groups(owner_id,status);

CREATE TABLE IF NOT EXISTS public.collaboration_group_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  github_id BIGINT NOT NULL,
  github_login TEXT NOT NULL,
  github_avatar_url TEXT,
  role public.group_member_role NOT NULL DEFAULT 'MEMBER' CHECK (role <> 'OWNER'),
  permissions public.group_permission[] NOT NULL DEFAULT ARRAY['VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','VIEW_ACTIVITY']::public.group_permission[],
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  UNIQUE(group_id,user_id)
);
CREATE INDEX IF NOT EXISTS idx_group_members_user_active ON public.collaboration_group_members(user_id,group_id) WHERE status='ACTIVE';

CREATE TABLE IF NOT EXISTS public.collaboration_group_repositories (
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  repository_id UUID NOT NULL REFERENCES public.repositories(id) ON DELETE CASCADE,
  granted_by UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(group_id,repository_id)
);

CREATE TABLE IF NOT EXISTS public.collaboration_invitations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  token_ciphertext TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_by UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_group_invite_group ON public.collaboration_invitations(group_id,expires_at) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS public.collaboration_access_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  invitation_id UUID NOT NULL REFERENCES public.collaboration_invitations(id) ON DELETE RESTRICT,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  github_id BIGINT NOT NULL,
  github_login TEXT NOT NULL,
  github_avatar_url TEXT,
  requested_permissions public.group_permission[] NOT NULL DEFAULT ARRAY['VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','VIEW_ACTIVITY']::public.group_permission[],
  status public.group_access_request_state NOT NULL DEFAULT 'PENDING',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ,
  decided_by UUID REFERENCES auth.users(id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_group_pending_request_unique ON public.collaboration_access_requests(group_id,user_id) WHERE status='PENDING';
CREATE INDEX IF NOT EXISTS idx_group_requests_owner ON public.collaboration_access_requests(group_id,status,created_at);

CREATE TABLE IF NOT EXISTS public.collaboration_group_activity (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  actor_user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  platform TEXT NOT NULL CHECK (platform IN ('CLOUD','CLI','ORACLE','AUDIT','SYSTEM')),
  event_type TEXT NOT NULL,
  resource_type TEXT,
  resource_id TEXT,
  status TEXT NOT NULL,
  provenance TEXT NOT NULL CHECK (provenance IN ('SERVER_VERIFIED','CLIENT_REPORTED')),
  scan_id UUID,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(metadata) <= 8192),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_group_activity_timeline ON public.collaboration_group_activity(group_id,created_at DESC,id DESC);

CREATE TABLE IF NOT EXISTS public.collaboration_group_reactions (
  activity_id UUID NOT NULL REFERENCES public.collaboration_group_activity(id) ON DELETE CASCADE,
  actor_user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  reaction public.group_reaction NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(activity_id,actor_user_id)
);

CREATE TABLE IF NOT EXISTS public.collaboration_group_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE CHECK (key_hash ~ '^[0-9a-f]{64}$'),
  key_prefix TEXT NOT NULL CHECK (length(key_prefix) BETWEEN 6 AND 24),
  label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
  created_by UUID NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS public.collaboration_member_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id UUID NOT NULL REFERENCES public.collaboration_groups(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE CHECK (key_hash ~ '^[0-9a-f]{64}$'),
  key_prefix TEXT NOT NULL CHECK (length(key_prefix) BETWEEN 6 AND 24),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  UNIQUE(group_id,user_id,id)
);
CREATE INDEX IF NOT EXISTS idx_group_credentials_active ON public.collaboration_group_credentials(group_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_member_credentials_active ON public.collaboration_member_credentials(group_id,user_id) WHERE revoked_at IS NULL;

-- All table access goes through authenticated server handlers and vetted RPCs;
-- service-role is never exposed to clients. Direct browser PostgREST access is denied.
ALTER TABLE public.collaboration_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_group_repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_group_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_group_reactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_group_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collaboration_member_credentials ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.collaboration_groups,public.collaboration_group_members,public.collaboration_group_repositories,
  public.collaboration_invitations,public.collaboration_access_requests,public.collaboration_group_activity,
  public.collaboration_group_reactions,public.collaboration_group_credentials,public.collaboration_member_credentials FROM PUBLIC,anon,authenticated;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.collaboration_groups,public.collaboration_group_members,
  public.collaboration_group_repositories,public.collaboration_invitations,public.collaboration_access_requests,
  public.collaboration_group_activity,public.collaboration_group_reactions,public.collaboration_group_credentials,
  public.collaboration_member_credentials TO service_role;

CREATE OR REPLACE FUNCTION public.current_user_has_group_permission(p_group UUID,p_permission public.group_permission)
RETURNS BOOLEAN SECURITY DEFINER STABLE SET search_path='' LANGUAGE sql AS $$
  SELECT EXISTS(SELECT 1 FROM public.collaboration_groups g WHERE g.id=p_group AND g.status='ACTIVE' AND g.owner_id=auth.uid())
    OR EXISTS(SELECT 1 FROM public.collaboration_group_members m WHERE m.group_id=p_group AND m.user_id=auth.uid() AND m.status='ACTIVE' AND p_permission=ANY(m.permissions))
$$;
REVOKE ALL ON FUNCTION public.current_user_has_group_permission(UUID,public.group_permission) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.current_user_has_group_permission(UUID,public.group_permission) TO authenticated,service_role;

GRANT SELECT ON public.collaboration_groups,public.collaboration_group_members,public.collaboration_group_repositories,
  public.collaboration_access_requests,public.collaboration_group_activity,public.collaboration_group_reactions TO authenticated;
CREATE POLICY group_select_members ON public.collaboration_groups FOR SELECT TO authenticated
  USING (public.current_user_has_group_permission(id,'VIEW_GROUP'));
CREATE POLICY group_member_select_scope ON public.collaboration_group_members FOR SELECT TO authenticated
  USING (user_id=auth.uid() OR public.current_user_has_group_permission(group_id,'MANAGE_MEMBERS'));
CREATE POLICY group_repo_select_scope ON public.collaboration_group_repositories FOR SELECT TO authenticated
  USING (public.current_user_has_group_permission(group_id,'VIEW_REPOSITORIES'));
CREATE POLICY group_invitation_owner_select ON public.collaboration_invitations FOR SELECT TO authenticated
  USING (public.current_user_has_group_permission(group_id,'MANAGE_MEMBERS'));
CREATE POLICY group_request_owner_or_subject_select ON public.collaboration_access_requests FOR SELECT TO authenticated
  USING (user_id=auth.uid() OR public.current_user_has_group_permission(group_id,'MANAGE_MEMBERS'));
CREATE POLICY group_activity_select_scope ON public.collaboration_group_activity FOR SELECT TO authenticated
  USING (public.current_user_has_group_permission(group_id,'VIEW_ACTIVITY'));
CREATE POLICY group_reaction_select_scope ON public.collaboration_group_reactions FOR SELECT TO authenticated
  USING (EXISTS(SELECT 1 FROM public.collaboration_group_activity a WHERE a.id=activity_id AND public.current_user_has_group_permission(a.group_id,'VIEW_ACTIVITY')));

CREATE OR REPLACE FUNCTION public.collaboration_group_limits(p_tier TEXT)
RETURNS TABLE(max_groups INTEGER,max_members INTEGER)
LANGUAGE sql IMMUTABLE SET search_path='' AS $$
  SELECT CASE replace(upper(coalesce(p_tier,'')),' ','_')
    WHEN 'PRO' THEN 1 WHEN 'PRO_QUANTUM' THEN 10 WHEN 'ENTERPRISE' THEN 100 ELSE 0 END,
    CASE replace(upper(coalesce(p_tier,'')),' ','_')
    WHEN 'PRO' THEN 1 WHEN 'PRO_QUANTUM' THEN 10 WHEN 'ENTERPRISE' THEN 100 ELSE 0 END
$$;

CREATE OR REPLACE FUNCTION public.verified_github_identity(p_user UUID)
RETURNS JSONB SECURITY DEFINER STABLE SET search_path='' LANGUAGE sql AS $$
  SELECT jsonb_build_object(
    'github_id',(i.provider_id)::bigint,
    'login',left(coalesce(i.identity_data->>'user_name',i.identity_data->>'preferred_username',i.identity_data->>'login'),100),
    'avatar_url',CASE WHEN i.identity_data->>'avatar_url' LIKE 'https://avatars.githubusercontent.com/%' THEN left(i.identity_data->>'avatar_url',1024) ELSE NULL END
  )
  FROM auth.identities i
  -- GitHub's numeric account IDs fit safely in signed bigint; bound the
  -- textual representation before casting so malformed identity rows cannot
  -- abort access-request transactions with bigint overflow.
  WHERE i.user_id=p_user AND i.provider='github' AND i.provider_id ~ '^[0-9]{1,19}$'
    AND (length(i.provider_id)<19 OR i.provider_id<='9223372036854775807')
  ORDER BY i.created_at DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION public.verified_github_identity(UUID) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.verified_github_identity(UUID) TO service_role;

CREATE OR REPLACE FUNCTION public.create_collaboration_group(p_actor UUID,p_name TEXT)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_tier TEXT; v_limit INTEGER; v_count INTEGER; v_group UUID; v_end TIMESTAMPTZ; v_subscription TEXT; v_status TEXT;
BEGIN
  SELECT tier,subscription_end,paypal_subscription_id,paypal_status INTO v_tier,v_end,v_subscription,v_status FROM public.profiles WHERE id=p_actor FOR UPDATE;
  IF v_tier IS NULL OR (v_end IS NOT NULL AND v_end<=now() AND (v_subscription IS NULL OR upper(coalesce(v_status,'')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE'))) THEN
    RETURN jsonb_build_object('ok',false,'code','SUBSCRIPTION_INACTIVE');
  END IF;
  SELECT max_groups INTO v_limit FROM public.collaboration_group_limits(v_tier);
  IF v_limit IS NULL OR v_limit=0 THEN RETURN jsonb_build_object('ok',false,'code','PLAN_LIMIT'); END IF;
  SELECT count(*) INTO v_count FROM public.collaboration_groups WHERE owner_id=p_actor AND status='ACTIVE';
  IF v_count>=v_limit THEN RETURN jsonb_build_object('ok',false,'code','GROUP_LIMIT','limit',v_limit); END IF;
  INSERT INTO public.collaboration_groups(name,owner_id,billing_owner_id) VALUES (p_name,p_actor,p_actor) RETURNING id INTO v_group;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,status,provenance)
    VALUES(v_group,p_actor,'CLOUD','GROUP_CREATED','SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'group_id',v_group,'owner_id',p_actor,'billing_owner_id',p_actor);
END; $$;

CREATE OR REPLACE FUNCTION public.request_group_access(p_actor UUID,p_token_hash TEXT)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_inv public.collaboration_invitations%ROWTYPE; v_identity JSONB; v_github BIGINT; v_login TEXT; v_avatar TEXT; v_request UUID;
BEGIN
  v_identity:=public.verified_github_identity(p_actor);
  v_github:=(v_identity->>'github_id')::bigint; v_login:=v_identity->>'login'; v_avatar:=v_identity->>'avatar_url';
  IF v_github IS NULL OR v_login IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GITHUB_IDENTITY_REQUIRED'); END IF;
  SELECT * INTO v_inv FROM public.collaboration_invitations
   WHERE token_hash=p_token_hash AND revoked_at IS NULL AND expires_at>now() FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'code','INVITATION_INVALID'); END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=v_inv.group_id AND status='ACTIVE') THEN RETURN jsonb_build_object('ok',false,'code','INVITATION_INVALID'); END IF;
  IF EXISTS(SELECT 1 FROM public.collaboration_group_members WHERE group_id=v_inv.group_id AND user_id=p_actor AND status='ACTIVE')
    THEN RETURN jsonb_build_object('ok',false,'code','ALREADY_MEMBER'); END IF;
  INSERT INTO public.collaboration_access_requests(group_id,invitation_id,user_id,github_id,github_login,github_avatar_url)
    VALUES(v_inv.group_id,v_inv.id,p_actor,v_github,v_login,v_avatar) ON CONFLICT DO NOTHING RETURNING id INTO v_request;
  IF v_request IS NULL THEN
    SELECT id INTO v_request FROM public.collaboration_access_requests WHERE group_id=v_inv.group_id AND user_id=p_actor AND status='PENDING';
  ELSE
    INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
      VALUES(v_inv.group_id,p_actor,'CLOUD','ACCESS_REQUESTED','ACCESS_REQUEST',v_request::text,'PENDING','SERVER_VERIFIED');
  END IF;
  RETURN jsonb_build_object('ok',true,'request_id',v_request,'group_id',v_inv.group_id,'status','PENDING');
END; $$;

CREATE OR REPLACE FUNCTION public.decide_group_access_request(p_actor UUID,p_request UUID,p_approve BOOLEAN)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_req public.collaboration_access_requests%ROWTYPE; v_owner UUID; v_tier TEXT; v_member_limit INTEGER; v_count INTEGER; v_login TEXT;
BEGIN
  SELECT * INTO v_req FROM public.collaboration_access_requests WHERE id=p_request FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'code','REQUEST_NOT_FOUND'); END IF;
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=v_req.group_id AND status='ACTIVE';
  IF v_owner IS DISTINCT FROM p_actor AND NOT EXISTS(
    SELECT 1 FROM public.collaboration_group_members WHERE group_id=v_req.group_id AND user_id=p_actor AND status='ACTIVE'
      AND role='ADMIN' AND 'MANAGE_MEMBERS'=ANY(permissions)
  ) THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  IF v_req.status<>'PENDING' THEN RETURN jsonb_build_object('ok',false,'code','REQUEST_ALREADY_DECIDED'); END IF;
  IF p_approve THEN
    PERFORM 1 FROM public.collaboration_groups WHERE id=v_req.group_id AND status='ACTIVE' FOR UPDATE;
    IF NOT EXISTS(SELECT 1 FROM public.collaboration_invitations WHERE id=v_req.invitation_id AND group_id=v_req.group_id AND revoked_at IS NULL AND expires_at>now()) THEN
      UPDATE public.collaboration_access_requests SET status='EXPIRED',decided_at=now(),decided_by=p_actor WHERE id=p_request;
      RETURN jsonb_build_object('ok',false,'code','INVITATION_EXPIRED');
    END IF;
    SELECT tier INTO v_tier FROM public.profiles WHERE id=v_owner;
    SELECT max_members INTO v_member_limit FROM public.collaboration_group_limits(v_tier);
    SELECT count(*) INTO v_count FROM public.collaboration_group_members WHERE group_id=v_req.group_id AND status='ACTIVE';
    IF v_count>=coalesce(v_member_limit,0) THEN RETURN jsonb_build_object('ok',false,'code','MEMBER_LIMIT','limit',v_member_limit); END IF;
    INSERT INTO public.collaboration_group_members(group_id,user_id,github_id,github_login,github_avatar_url,permissions)
      VALUES(v_req.group_id,v_req.user_id,v_req.github_id,v_req.github_login,v_req.github_avatar_url,v_req.requested_permissions)
      ON CONFLICT(group_id,user_id) DO UPDATE SET github_id=excluded.github_id,github_login=excluded.github_login,github_avatar_url=excluded.github_avatar_url,permissions=excluded.permissions,status='ACTIVE',revoked_at=NULL;
    UPDATE public.collaboration_access_requests SET status='APPROVED',decided_at=now(),decided_by=p_actor WHERE id=p_request;
  ELSE
    UPDATE public.collaboration_access_requests SET status='REJECTED',decided_at=now(),decided_by=p_actor WHERE id=p_request;
  END IF;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(v_req.group_id,p_actor,'CLOUD',CASE WHEN p_approve THEN 'ACCESS_APPROVED' ELSE 'ACCESS_REJECTED' END,'ACCESS_REQUEST',p_request::text,CASE WHEN p_approve THEN 'SUCCESS' ELSE 'REJECTED' END,'SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'request_id',p_request,'status',CASE WHEN p_approve THEN 'APPROVED' ELSE 'REJECTED' END);
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_scan_context(p_actor UUID,p_group UUID,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_permissions public.group_permission[]; v_tier TEXT; v_end TIMESTAMPTZ; v_paypal TEXT; v_status TEXT;
BEGIN
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE';
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GROUP_NOT_FOUND'); END IF;
  IF p_actor=v_owner THEN
    v_permissions:=ARRAY['VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','USE_INTEGRATIONS','VIEW_ACTIVITY','VIEW_SCAN_DETAILS','MANAGE_MEMBERS']::public.group_permission[];
  ELSE
    SELECT permissions INTO v_permissions FROM public.collaboration_group_members WHERE group_id=p_group AND user_id=p_actor AND status='ACTIVE';
  END IF;
  IF v_permissions IS NULL THEN RETURN jsonb_build_object('ok',false,'code','MEMBERSHIP_REQUIRED'); END IF;
  IF NOT ('START_SCANS'=ANY(v_permissions)) THEN RETURN jsonb_build_object('ok',false,'code','PERMISSION_DENIED'); END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_group_repositories gr JOIN public.repositories r ON r.id=gr.repository_id WHERE gr.group_id=p_group AND gr.repository_id=p_repository AND r.owner_id=v_owner)
    THEN RETURN jsonb_build_object('ok',false,'code','REPOSITORY_NOT_SHARED'); END IF;
  SELECT tier,subscription_end,paypal_subscription_id,paypal_status INTO v_tier,v_end,v_paypal,v_status FROM public.profiles WHERE id=v_owner;
  IF v_tier IS NULL OR upper(v_tier)='FREE' OR (v_end IS NOT NULL AND v_end<=now() AND (v_paypal IS NULL OR upper(coalesce(v_status,'')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE'))) THEN
    RETURN jsonb_build_object('ok',false,'code','SUBSCRIPTION_INACTIVE');
  END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',p_actor,'group_id',p_group,'repository_id',p_repository,'plan',replace(upper(v_tier),' ','_'));
END; $$;

CREATE OR REPLACE FUNCTION public.revoke_group_member(p_actor UUID,p_group UUID,p_member UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE' AND (owner_id=p_actor OR EXISTS(
    SELECT 1 FROM public.collaboration_group_members WHERE group_id=p_group AND user_id=p_actor AND status='ACTIVE' AND role='ADMIN' AND 'MANAGE_MEMBERS'=ANY(permissions)
  ))) THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  UPDATE public.collaboration_group_members SET status='REVOKED',revoked_at=now() WHERE group_id=p_group AND user_id=p_member AND status='ACTIVE';
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'code','MEMBER_NOT_FOUND'); END IF;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(p_group,p_actor,'CLOUD','MEMBER_REVOKED','MEMBER',p_member::text,'SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'member_id',p_member,'status','REVOKED');
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_integration_context(p_group_key_hash TEXT,p_member_key_hash TEXT,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_group UUID; v_actor UUID; v_owner UUID; v_permissions public.group_permission[]; v_tier TEXT; v_end TIMESTAMPTZ; v_subscription UUID; v_status TEXT;
BEGIN
  SELECT c.group_id,m.user_id INTO v_group,v_actor
    FROM public.collaboration_group_credentials c
    JOIN public.collaboration_member_credentials m ON m.group_id=c.group_id
    WHERE c.key_hash=p_group_key_hash AND c.revoked_at IS NULL AND m.key_hash=p_member_key_hash AND m.revoked_at IS NULL;
  IF v_group IS NULL OR v_actor IS NULL THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=v_group AND status='ACTIVE';
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GROUP_REVOKED'); END IF;
  IF v_actor<>v_owner THEN
    SELECT permissions INTO v_permissions FROM public.collaboration_group_members WHERE group_id=v_group AND user_id=v_actor AND status='ACTIVE';
    IF v_permissions IS NULL THEN RETURN jsonb_build_object('ok',false,'code','MEMBERSHIP_REVOKED'); END IF;
  ELSE
    v_permissions:=ARRAY['VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','USE_INTEGRATIONS','VIEW_ACTIVITY','VIEW_SCAN_DETAILS','MANAGE_MEMBERS']::public.group_permission[];
  END IF;
  IF NOT ('START_SCANS'=ANY(v_permissions) AND 'USE_INTEGRATIONS'=ANY(v_permissions)) THEN RETURN jsonb_build_object('ok',false,'code','PERMISSION_DENIED'); END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_group_repositories gr JOIN public.repositories r ON r.id=gr.repository_id WHERE gr.group_id=v_group AND gr.repository_id=p_repository AND r.owner_id=v_owner) THEN
    RETURN jsonb_build_object('ok',false,'code','REPOSITORY_NOT_SHARED');
  END IF;
  SELECT tier,subscription_end,paypal_subscription_id,paypal_status INTO v_tier,v_end,v_subscription,v_status FROM public.profiles WHERE id=v_owner;
  IF v_tier IS NULL OR upper(v_tier)='FREE' OR (v_end IS NOT NULL AND v_end<=now() AND (v_subscription IS NULL OR upper(coalesce(v_status,'')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE'))) THEN
    RETURN jsonb_build_object('ok',false,'code','SUBSCRIPTION_INACTIVE');
  END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',v_actor,'group_id',v_group,'repository_id',p_repository,'plan',replace(upper(v_tier),' ','_'));
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_scan_read_context(p_group_key_hash TEXT,p_member_key_hash TEXT,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_group UUID; v_actor UUID; v_owner UUID; v_permissions public.group_permission[];
BEGIN
  SELECT c.group_id,m.user_id INTO v_group,v_actor FROM public.collaboration_group_credentials c
    JOIN public.collaboration_member_credentials m ON m.group_id=c.group_id
    WHERE c.key_hash=p_group_key_hash AND c.revoked_at IS NULL AND m.key_hash=p_member_key_hash AND m.revoked_at IS NULL;
  IF v_group IS NULL OR v_actor IS NULL THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=v_group AND status='ACTIVE';
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GROUP_REVOKED'); END IF;
  IF v_actor<>v_owner THEN
    SELECT permissions INTO v_permissions FROM public.collaboration_group_members WHERE group_id=v_group AND user_id=v_actor AND status='ACTIVE';
    IF v_permissions IS NULL OR NOT ('VIEW_RESULTS'=ANY(v_permissions)) THEN RETURN jsonb_build_object('ok',false,'code','MEMBERSHIP_OR_PERMISSION_REVOKED'); END IF;
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_group_repositories gr JOIN public.repositories r ON r.id=gr.repository_id WHERE gr.group_id=v_group AND gr.repository_id=p_repository AND r.owner_id=v_owner) THEN RETURN jsonb_build_object('ok',false,'code','REPOSITORY_NOT_SHARED'); END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',v_actor,'group_id',v_group,'repository_id',p_repository);
END; $$;

CREATE OR REPLACE FUNCTION public.set_group_member_permissions(p_actor UUID,p_group UUID,p_member UUID,p_permissions TEXT[])
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_permissions public.group_permission[];
BEGIN
  IF p_permissions IS NULL OR cardinality(p_permissions)=0 OR cardinality(p_permissions)>8 OR
    EXISTS(SELECT 1 FROM unnest(p_permissions) AS requested(permission) WHERE permission NOT IN
      ('VIEW_GROUP','VIEW_REPOSITORIES','VIEW_RESULTS','START_SCANS','USE_INTEGRATIONS','VIEW_ACTIVITY','VIEW_SCAN_DETAILS','MANAGE_MEMBERS')) THEN
    RETURN jsonb_build_object('ok',false,'code','INVALID_PERMISSIONS');
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE' AND (owner_id=p_actor OR EXISTS(
    SELECT 1 FROM public.collaboration_group_members WHERE group_id=p_group AND user_id=p_actor AND status='ACTIVE' AND role='ADMIN' AND 'MANAGE_MEMBERS'=ANY(permissions)
  ))) THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  SELECT array_agg(permission::public.group_permission) INTO v_permissions FROM unnest(p_permissions) AS requested(permission);
  UPDATE public.collaboration_group_members SET permissions=v_permissions WHERE group_id=p_group AND user_id=p_member AND status='ACTIVE';
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'code','MEMBER_NOT_FOUND'); END IF;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,metadata)
    VALUES(p_group,p_actor,'CLOUD','MEMBER_PERMISSIONS_CHANGED','MEMBER',p_member::text,'SUCCESS','SERVER_VERIFIED',jsonb_build_object('permissions',p_permissions));
  RETURN jsonb_build_object('ok',true,'member_id',p_member,'permissions',p_permissions);
END; $$;

CREATE OR REPLACE FUNCTION public.set_group_repositories(p_actor UUID,p_group UUID,p_repositories UUID[])
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_count INTEGER; v_tier TEXT; v_repo_limit INTEGER;
BEGIN
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE' FOR UPDATE;
  IF v_owner IS DISTINCT FROM p_actor THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  SELECT tier INTO v_tier FROM public.profiles WHERE id=v_owner;
  v_repo_limit:=CASE replace(upper(coalesce(v_tier,'')),' ','_') WHEN 'PRO' THEN 1 WHEN 'PRO_QUANTUM' THEN 10 WHEN 'ENTERPRISE' THEN 100 ELSE 0 END;
  IF p_repositories IS NULL OR cardinality(p_repositories)>100 OR
    (SELECT count(DISTINCT repository_id) FROM unnest(p_repositories) AS ids(repository_id))<>cardinality(p_repositories) THEN
    RETURN jsonb_build_object('ok',false,'code','INVALID_REPOSITORIES');
  END IF;
  IF cardinality(p_repositories)>v_repo_limit THEN RETURN jsonb_build_object('ok',false,'code','GROUP_REPOSITORY_LIMIT','limit',v_repo_limit); END IF;
  SELECT count(*) INTO v_count FROM public.repositories WHERE owner_id=v_owner AND id=ANY(p_repositories);
  IF v_count<>cardinality(p_repositories) THEN RETURN jsonb_build_object('ok',false,'code','REPOSITORY_NOT_OWNED'); END IF;
  DELETE FROM public.collaboration_group_repositories WHERE group_id=p_group;
  INSERT INTO public.collaboration_group_repositories(group_id,repository_id,granted_by)
    SELECT p_group,repository_id,p_actor FROM unnest(p_repositories) AS ids(repository_id);
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,status,provenance,metadata)
    VALUES(p_group,p_actor,'CLOUD','SHARED_REPOSITORIES_CHANGED','SUCCESS','SERVER_VERIFIED',jsonb_build_object('count',cardinality(p_repositories)));
  RETURN jsonb_build_object('ok',true,'repository_ids',p_repositories);
END; $$;

CREATE OR REPLACE FUNCTION public.rotate_group_invitation(p_actor UUID,p_group UUID,p_token_hash TEXT,p_ciphertext TEXT,p_expires_at TIMESTAMPTZ)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_id UUID;
BEGIN
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=p_group AND owner_id=p_actor AND status='ACTIVE' FOR UPDATE) THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  IF p_token_hash !~ '^[0-9a-f]{64}$' OR p_expires_at<=now() OR p_expires_at>now()+interval '31 days' THEN RETURN jsonb_build_object('ok',false,'code','INVALID_INVITATION'); END IF;
  UPDATE public.collaboration_invitations SET revoked_at=now() WHERE group_id=p_group AND revoked_at IS NULL;
  INSERT INTO public.collaboration_invitations(group_id,token_hash,token_ciphertext,expires_at,created_by)
    VALUES(p_group,p_token_hash,p_ciphertext,p_expires_at,p_actor) RETURNING id INTO v_id;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(p_group,p_actor,'CLOUD','INVITATION_CREATED','INVITATION',v_id::text,'SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'invitation_id',v_id,'expires_at',p_expires_at);
END; $$;

CREATE OR REPLACE FUNCTION public.create_group_integration_credential(p_actor UUID,p_group UUID,p_key_hash TEXT,p_key_prefix TEXT,p_label TEXT)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_tier TEXT; v_limit INTEGER; v_count INTEGER; v_id UUID;
BEGIN
  SELECT g.owner_id INTO v_owner FROM public.collaboration_groups g WHERE g.id=p_group AND g.status='ACTIVE' AND g.owner_id=p_actor FOR UPDATE;
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  SELECT tier INTO v_tier FROM public.profiles WHERE id=p_actor;
  v_limit:=CASE replace(upper(coalesce(v_tier,'')),' ','_') WHEN 'PRO' THEN 1 WHEN 'PRO_QUANTUM' THEN 10 WHEN 'ENTERPRISE' THEN 100 ELSE 0 END;
  SELECT count(*) INTO v_count FROM public.collaboration_group_credentials WHERE group_id=p_group AND revoked_at IS NULL;
  IF v_count>=v_limit THEN RETURN jsonb_build_object('ok',false,'code','GROUP_KEY_LIMIT','limit',v_limit); END IF;
  IF p_key_hash !~ '^[0-9a-f]{64}$' OR length(p_key_prefix) NOT BETWEEN 6 AND 24 OR length(p_label) NOT BETWEEN 1 AND 80 THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  INSERT INTO public.collaboration_group_credentials(group_id,key_hash,key_prefix,label,created_by)
    VALUES(p_group,p_key_hash,p_key_prefix,p_label,p_actor) RETURNING id INTO v_id;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(p_group,p_actor,'CLOUD','GROUP_KEY_CREATED','GROUP_CREDENTIAL',v_id::text,'SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'credential_id',v_id);
END; $$;

CREATE OR REPLACE FUNCTION public.rotate_member_integration_credential(p_actor UUID,p_group UUID,p_key_hash TEXT,p_key_prefix TEXT)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_id UUID;
BEGIN
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE' FOR UPDATE;
  IF v_owner IS NULL OR (p_actor<>v_owner AND NOT EXISTS(SELECT 1 FROM public.collaboration_group_members WHERE group_id=p_group AND user_id=p_actor AND status='ACTIVE' AND 'USE_INTEGRATIONS'=ANY(permissions))) THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  IF p_key_hash !~ '^[0-9a-f]{64}$' OR length(p_key_prefix) NOT BETWEEN 6 AND 24 THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  UPDATE public.collaboration_member_credentials SET revoked_at=now() WHERE group_id=p_group AND user_id=p_actor AND revoked_at IS NULL;
  INSERT INTO public.collaboration_member_credentials(group_id,user_id,key_hash,key_prefix) VALUES(p_group,p_actor,p_key_hash,p_key_prefix) RETURNING id INTO v_id;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(p_group,p_actor,'CLOUD','MEMBER_KEY_ROTATED','MEMBER_CREDENTIAL',v_id::text,'SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'credential_id',v_id);
END; $$;

CREATE OR REPLACE FUNCTION public.revoke_group_integration_credential(p_actor UUID,p_group UUID,p_credential UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=p_group AND owner_id=p_actor AND status='ACTIVE') THEN RETURN jsonb_build_object('ok',false,'code','FORBIDDEN'); END IF;
  UPDATE public.collaboration_group_credentials SET revoked_at=now() WHERE id=p_credential AND group_id=p_group AND revoked_at IS NULL;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'code','CREDENTIAL_NOT_FOUND'); END IF;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance)
    VALUES(p_group,p_actor,'CLOUD','GROUP_KEY_REVOKED','GROUP_CREDENTIAL',p_credential::text,'SUCCESS','SERVER_VERIFIED');
  RETURN jsonb_build_object('ok',true,'credential_id',p_credential);
END; $$;

CREATE OR REPLACE FUNCTION public.purge_collaboration_activity(p_batch_size INTEGER DEFAULT 1000)
RETURNS INTEGER SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_deleted INTEGER;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 10000 THEN RAISE EXCEPTION 'invalid batch size'; END IF;
  WITH expired AS (
    SELECT a.id FROM public.collaboration_group_activity a
    JOIN public.collaboration_groups g ON g.id=a.group_id
    JOIN public.profiles p ON p.id=g.billing_owner_id
    WHERE a.created_at < now() - CASE replace(upper(p.tier),' ','_')
      WHEN 'PRO' THEN interval '30 days' WHEN 'PRO_QUANTUM' THEN interval '90 days'
      WHEN 'ENTERPRISE' THEN interval '365 days' ELSE interval '0 days' END
    ORDER BY a.created_at LIMIT p_batch_size FOR UPDATE OF a SKIP LOCKED
  )
  DELETE FROM public.collaboration_group_activity a USING expired e WHERE a.id=e.id;
  GET DIAGNOSTICS v_deleted=ROW_COUNT;
  RETURN v_deleted;
END; $$;

REVOKE ALL ON FUNCTION public.collaboration_group_limits(TEXT),public.create_collaboration_group(UUID,TEXT),
  public.request_group_access(UUID,TEXT),public.decide_group_access_request(UUID,UUID,BOOLEAN),
  public.resolve_group_scan_context(UUID,UUID,UUID),public.revoke_group_member(UUID,UUID,UUID)
  ,public.resolve_group_integration_context(TEXT,TEXT,UUID)
  ,public.resolve_group_scan_read_context(TEXT,TEXT,UUID)
  ,public.set_group_member_permissions(UUID,UUID,UUID,TEXT[])
  ,public.set_group_repositories(UUID,UUID,UUID[]),public.rotate_group_invitation(UUID,UUID,TEXT,TEXT,TIMESTAMPTZ)
  ,public.create_group_integration_credential(UUID,UUID,TEXT,TEXT,TEXT),public.rotate_member_integration_credential(UUID,UUID,TEXT,TEXT)
  ,public.revoke_group_integration_credential(UUID,UUID,UUID)
  ,public.purge_collaboration_activity(INTEGER)
  ,public.verified_github_identity(UUID)
  FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.collaboration_group_limits(TEXT),public.create_collaboration_group(UUID,TEXT),
  public.request_group_access(UUID,TEXT),public.decide_group_access_request(UUID,UUID,BOOLEAN),
  public.resolve_group_scan_context(UUID,UUID,UUID),public.revoke_group_member(UUID,UUID,UUID)
  ,public.resolve_group_integration_context(TEXT,TEXT,UUID)
  ,public.resolve_group_scan_read_context(TEXT,TEXT,UUID)
  ,public.set_group_member_permissions(UUID,UUID,UUID,TEXT[])
  ,public.set_group_repositories(UUID,UUID,UUID[]),public.rotate_group_invitation(UUID,UUID,TEXT,TEXT,TIMESTAMPTZ)
  ,public.create_group_integration_credential(UUID,UUID,TEXT,TEXT,TEXT),public.rotate_member_integration_credential(UUID,UUID,TEXT,TEXT)
  ,public.revoke_group_integration_credential(UUID,UUID,UUID)
  ,public.purge_collaboration_activity(INTEGER)
  ,public.verified_github_identity(UUID)
  TO service_role;

COMMIT;
