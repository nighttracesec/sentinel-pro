BEGIN;

DO $$ BEGIN
  CREATE TYPE public.group_repository_permission AS ENUM
    ('VIEW_REPOSITORY','VIEW_SCAN_RESULTS','START_SCANS','VIEW_ACTIVITY','USE_INTEGRATIONS');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- A row is an explicit allow-list for one member/repository. No row means deny.
-- The matching group-level permission remains the ceiling (intersection rule).
CREATE TABLE IF NOT EXISTS public.collaboration_group_repository_permissions (
  group_id UUID NOT NULL,
  repository_id UUID NOT NULL,
  user_id UUID NOT NULL,
  permissions public.group_repository_permission[] NOT NULL,
  updated_by UUID NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(group_id,repository_id,user_id),
  FOREIGN KEY(group_id,repository_id) REFERENCES public.collaboration_group_repositories(group_id,repository_id) ON DELETE CASCADE,
  FOREIGN KEY(group_id,user_id) REFERENCES public.collaboration_group_members(group_id,user_id) ON DELETE CASCADE,
  CHECK(cardinality(permissions) BETWEEN 1 AND 5),
  CHECK(array_position(permissions,NULL) IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_group_repo_permissions_member ON public.collaboration_group_repository_permissions(group_id,user_id,repository_id);
ALTER TABLE public.collaboration_group_repository_permissions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.collaboration_group_repository_permissions FROM PUBLIC,anon,authenticated;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.collaboration_group_repository_permissions TO service_role;

CREATE OR REPLACE FUNCTION public.trim_group_repository_permissions_after_ceiling_change()
RETURNS TRIGGER SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM public.collaboration_group_repository_permissions p
    WHERE p.group_id=NEW.group_id AND p.user_id=NEW.user_id
      AND NOT EXISTS(
        SELECT 1 FROM unnest(p.permissions) AS item(permission)
        WHERE CASE item.permission
          WHEN 'VIEW_REPOSITORY' THEN 'VIEW_REPOSITORIES'::public.group_permission
          WHEN 'VIEW_SCAN_RESULTS' THEN 'VIEW_RESULTS'::public.group_permission
          WHEN 'START_SCANS' THEN 'START_SCANS'::public.group_permission
          WHEN 'VIEW_ACTIVITY' THEN 'VIEW_ACTIVITY'::public.group_permission
          WHEN 'USE_INTEGRATIONS' THEN 'USE_INTEGRATIONS'::public.group_permission
        END=ANY(NEW.permissions)
      );
  UPDATE public.collaboration_group_repository_permissions p SET permissions=ARRAY(
    SELECT item.permission FROM unnest(p.permissions) AS item(permission)
    WHERE CASE item.permission
      WHEN 'VIEW_REPOSITORY' THEN 'VIEW_REPOSITORIES'::public.group_permission
      WHEN 'VIEW_SCAN_RESULTS' THEN 'VIEW_RESULTS'::public.group_permission
      WHEN 'START_SCANS' THEN 'START_SCANS'::public.group_permission
      WHEN 'VIEW_ACTIVITY' THEN 'VIEW_ACTIVITY'::public.group_permission
      WHEN 'USE_INTEGRATIONS' THEN 'USE_INTEGRATIONS'::public.group_permission
    END=ANY(NEW.permissions)
  ),updated_at=now()
  WHERE p.group_id=NEW.group_id AND p.user_id=NEW.user_id;
  RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS trim_group_repository_permissions_after_ceiling_change ON public.collaboration_group_members;
CREATE TRIGGER trim_group_repository_permissions_after_ceiling_change
  AFTER UPDATE OF permissions ON public.collaboration_group_members
  FOR EACH ROW WHEN (OLD.permissions IS DISTINCT FROM NEW.permissions)
  EXECUTE FUNCTION public.trim_group_repository_permissions_after_ceiling_change();

CREATE OR REPLACE FUNCTION public.group_repository_permission_allowed(p_actor UUID,p_group UUID,p_repository UUID,p_permission public.group_repository_permission)
RETURNS BOOLEAN SECURITY DEFINER STABLE SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_group_permissions public.group_permission[]; v_repo_permissions public.group_repository_permission[]; v_parent public.group_permission;
BEGIN
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE';
  IF v_owner IS NULL OR NOT EXISTS(
    SELECT 1 FROM public.collaboration_group_repositories gr JOIN public.repositories r ON r.id=gr.repository_id
    WHERE gr.group_id=p_group AND gr.repository_id=p_repository AND r.owner_id=v_owner
  ) THEN RETURN false; END IF;
  IF p_actor=v_owner THEN RETURN true; END IF;
  SELECT permissions INTO v_group_permissions FROM public.collaboration_group_members
    WHERE group_id=p_group AND user_id=p_actor AND status='ACTIVE';
  IF v_group_permissions IS NULL THEN RETURN false; END IF;
  v_parent:=CASE p_permission
    WHEN 'VIEW_REPOSITORY' THEN 'VIEW_REPOSITORIES'::public.group_permission
    WHEN 'VIEW_SCAN_RESULTS' THEN 'VIEW_RESULTS'::public.group_permission
    WHEN 'START_SCANS' THEN 'START_SCANS'::public.group_permission
    WHEN 'VIEW_ACTIVITY' THEN 'VIEW_ACTIVITY'::public.group_permission
    WHEN 'USE_INTEGRATIONS' THEN 'USE_INTEGRATIONS'::public.group_permission
  END;
  IF NOT (v_parent=ANY(v_group_permissions)) THEN RETURN false; END IF;
  SELECT permissions INTO v_repo_permissions FROM public.collaboration_group_repository_permissions
    WHERE group_id=p_group AND repository_id=p_repository AND user_id=p_actor;
  RETURN coalesce(p_permission=ANY(v_repo_permissions),false);
END; $$;

CREATE OR REPLACE FUNCTION public.set_group_member_repository_permissions(p_actor UUID,p_group UUID,p_member UUID,p_repository UUID,p_permissions TEXT[])
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_values public.group_repository_permission[]; v_ceiling public.group_permission[];
BEGIN
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_groups WHERE id=p_group AND owner_id=p_actor AND status='ACTIVE') THEN
    RETURN jsonb_build_object('ok',false,'code','FORBIDDEN');
  END IF;
  SELECT permissions INTO v_ceiling FROM public.collaboration_group_members WHERE group_id=p_group AND user_id=p_member AND status='ACTIVE';
  IF v_ceiling IS NULL THEN
    RETURN jsonb_build_object('ok',false,'code','MEMBER_NOT_FOUND');
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.collaboration_group_repositories WHERE group_id=p_group AND repository_id=p_repository) THEN
    RETURN jsonb_build_object('ok',false,'code','REPOSITORY_NOT_SHARED');
  END IF;
  IF p_permissions IS NULL OR cardinality(p_permissions)>5 OR EXISTS(
    SELECT 1 FROM unnest(p_permissions) AS item(value)
    WHERE value NOT IN ('VIEW_REPOSITORY','VIEW_SCAN_RESULTS','START_SCANS','VIEW_ACTIVITY','USE_INTEGRATIONS')
  ) OR (SELECT count(DISTINCT value) FROM unnest(p_permissions) AS item(value))<>cardinality(p_permissions) THEN
    RETURN jsonb_build_object('ok',false,'code','INVALID_PERMISSIONS');
  END IF;
  IF EXISTS(SELECT 1 FROM unnest(p_permissions) AS item(value) WHERE
    CASE item.value
      WHEN 'VIEW_REPOSITORY' THEN 'VIEW_REPOSITORIES'::public.group_permission
      WHEN 'VIEW_SCAN_RESULTS' THEN 'VIEW_RESULTS'::public.group_permission
      WHEN 'START_SCANS' THEN 'START_SCANS'::public.group_permission
      WHEN 'VIEW_ACTIVITY' THEN 'VIEW_ACTIVITY'::public.group_permission
      WHEN 'USE_INTEGRATIONS' THEN 'USE_INTEGRATIONS'::public.group_permission
    END <> ALL(v_ceiling)
  ) THEN RETURN jsonb_build_object('ok',false,'code','PERMISSION_EXCEEDS_GROUP'); END IF;
  DELETE FROM public.collaboration_group_repository_permissions
    WHERE group_id=p_group AND user_id=p_member AND repository_id=p_repository;
  IF cardinality(p_permissions)>0 THEN
    SELECT array_agg(value::public.group_repository_permission) INTO v_values FROM unnest(p_permissions) AS item(value);
    INSERT INTO public.collaboration_group_repository_permissions(group_id,repository_id,user_id,permissions,updated_by)
      VALUES(p_group,p_repository,p_member,v_values,p_actor);
  END IF;
  INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,metadata)
    VALUES(p_group,p_actor,'CLOUD','MEMBER_REPOSITORY_PERMISSIONS_CHANGED','REPOSITORY',p_repository::text,'SUCCESS','SERVER_VERIFIED',jsonb_build_object('member_id',p_member,'permissions',p_permissions));
  RETURN jsonb_build_object('ok',true,'repository_id',p_repository,'member_id',p_member,'permissions',coalesce(to_jsonb(v_values),'[]'::jsonb));
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_scan_context(p_actor UUID,p_group UUID,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_owner UUID; v_tier TEXT; v_end TIMESTAMPTZ; v_paypal TEXT; v_status TEXT;
BEGIN
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=p_group AND status='ACTIVE';
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GROUP_NOT_FOUND'); END IF;
  IF NOT public.group_repository_permission_allowed(p_actor,p_group,p_repository,'START_SCANS') THEN
    RETURN jsonb_build_object('ok',false,'code','REPOSITORY_PERMISSION_DENIED');
  END IF;
  SELECT tier,subscription_end,paypal_subscription_id,paypal_status INTO v_tier,v_end,v_paypal,v_status FROM public.profiles WHERE id=v_owner;
  IF v_tier IS NULL OR upper(v_tier)='FREE' OR (v_end IS NOT NULL AND v_end<=now() AND (v_paypal IS NULL OR upper(coalesce(v_status,'')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE'))) THEN
    RETURN jsonb_build_object('ok',false,'code','SUBSCRIPTION_INACTIVE');
  END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',p_actor,'group_id',p_group,'repository_id',p_repository,'plan',replace(upper(v_tier),' ','_'));
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_integration_context(p_group_key_hash TEXT,p_member_key_hash TEXT,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_group UUID; v_actor UUID; v_owner UUID; v_tier TEXT; v_end TIMESTAMPTZ; v_subscription UUID; v_status TEXT;
BEGIN
  SELECT c.group_id,m.user_id INTO v_group,v_actor FROM public.collaboration_group_credentials c
    JOIN public.collaboration_member_credentials m ON m.group_id=c.group_id
    WHERE c.key_hash=p_group_key_hash AND c.revoked_at IS NULL AND m.key_hash=p_member_key_hash AND m.revoked_at IS NULL;
  IF v_group IS NULL OR v_actor IS NULL THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=v_group AND status='ACTIVE';
  IF v_owner IS NULL THEN RETURN jsonb_build_object('ok',false,'code','GROUP_REVOKED'); END IF;
  IF NOT public.group_repository_permission_allowed(v_actor,v_group,p_repository,'START_SCANS') OR
     NOT public.group_repository_permission_allowed(v_actor,v_group,p_repository,'USE_INTEGRATIONS') THEN
    RETURN jsonb_build_object('ok',false,'code','REPOSITORY_PERMISSION_DENIED');
  END IF;
  SELECT tier,subscription_end,paypal_subscription_id,paypal_status INTO v_tier,v_end,v_subscription,v_status FROM public.profiles WHERE id=v_owner;
  IF v_tier IS NULL OR upper(v_tier)='FREE' OR (v_end IS NOT NULL AND v_end<=now() AND (v_subscription IS NULL OR upper(coalesce(v_status,'')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE'))) THEN
    RETURN jsonb_build_object('ok',false,'code','SUBSCRIPTION_INACTIVE');
  END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',v_actor,'group_id',v_group,'repository_id',p_repository,'plan',replace(upper(v_tier),' ','_'));
END; $$;

CREATE OR REPLACE FUNCTION public.resolve_group_scan_read_context(p_group_key_hash TEXT,p_member_key_hash TEXT,p_repository UUID)
RETURNS JSONB SECURITY DEFINER SET search_path='' LANGUAGE plpgsql AS $$
DECLARE v_group UUID; v_actor UUID; v_owner UUID;
BEGIN
  SELECT c.group_id,m.user_id INTO v_group,v_actor FROM public.collaboration_group_credentials c
    JOIN public.collaboration_member_credentials m ON m.group_id=c.group_id
    WHERE c.key_hash=p_group_key_hash AND c.revoked_at IS NULL AND m.key_hash=p_member_key_hash AND m.revoked_at IS NULL;
  IF v_group IS NULL OR v_actor IS NULL THEN RETURN jsonb_build_object('ok',false,'code','INVALID_CREDENTIAL'); END IF;
  SELECT owner_id INTO v_owner FROM public.collaboration_groups WHERE id=v_group AND status='ACTIVE';
  IF v_owner IS NULL OR NOT public.group_repository_permission_allowed(v_actor,v_group,p_repository,'VIEW_SCAN_RESULTS') THEN
    RETURN jsonb_build_object('ok',false,'code','REPOSITORY_PERMISSION_DENIED');
  END IF;
  RETURN jsonb_build_object('ok',true,'billing_owner_id',v_owner,'actor_user_id',v_actor,'group_id',v_group,'repository_id',p_repository);
END; $$;

REVOKE ALL ON FUNCTION public.group_repository_permission_allowed(UUID,UUID,UUID,public.group_repository_permission),public.set_group_member_repository_permissions(UUID,UUID,UUID,UUID,TEXT[]) FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.trim_group_repository_permissions_after_ceiling_change() FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.resolve_group_scan_context(UUID,UUID,UUID),public.resolve_group_integration_context(TEXT,TEXT,UUID),public.resolve_group_scan_read_context(TEXT,TEXT,UUID) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.group_repository_permission_allowed(UUID,UUID,UUID,public.group_repository_permission) TO service_role;
GRANT EXECUTE ON FUNCTION public.set_group_member_repository_permissions(UUID,UUID,UUID,UUID,TEXT[]) TO service_role;
GRANT EXECUTE ON FUNCTION public.resolve_group_scan_context(UUID,UUID,UUID),public.resolve_group_integration_context(TEXT,TEXT,UUID),public.resolve_group_scan_read_context(TEXT,TEXT,UUID) TO service_role;

COMMIT;
