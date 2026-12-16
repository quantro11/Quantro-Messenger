-- ============================================================================
-- Quantro Messenger v24.0 — Sovereign Post-Quantum PreKey Bundles,
-- Background Web Push Dispatch & Enterprise Organization / Billing Schema
-- 100% Parameterized · FORCE RLS · auth.uid() Bound · Zero Dynamic SQL
-- ============================================================================

-- 1. Post-Quantum PreKey Bundles (Offline X3DH / PQXDH with real ML-KEM-768 + RSA-4096)
CREATE TABLE IF NOT EXISTS public.user_prekey_bundles (
  user_id      uuid PRIMARY KEY REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  alg          text NOT NULL CHECK (char_length(alg) BETWEEN 4 AND 120),
  pq_alg       text NOT NULL DEFAULT 'ML-KEM-768' CHECK (char_length(pq_alg) BETWEEN 4 AND 64),
  fingerprint  text NOT NULL CHECK (char_length(fingerprint) BETWEEN 16 AND 128),
  bundle_json  jsonb NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.user_prekey_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_prekey_bundles FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "prekey_select_authenticated" ON public.user_prekey_bundles;
CREATE POLICY "prekey_select_authenticated" ON public.user_prekey_bundles
  FOR SELECT USING (auth.uid() IS NOT NULL);

DROP POLICY IF EXISTS "prekey_manage_self" ON public.user_prekey_bundles;
CREATE POLICY "prekey_manage_self" ON public.user_prekey_bundles
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

DROP FUNCTION IF EXISTS public.publish_my_prekey_bundle(text, text, text, jsonb);
CREATE OR REPLACE FUNCTION public.publish_my_prekey_bundle(
  p_alg         text,
  p_pq_alg      text,
  p_fingerprint text,
  p_bundle_json jsonb
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  INSERT INTO public.user_prekey_bundles (user_id, alg, pq_alg, fingerprint, bundle_json, updated_at)
  VALUES (v_me, left(trim(p_alg), 120), left(trim(coalesce(p_pq_alg, 'ML-KEM-768')), 64), left(trim(p_fingerprint), 128), p_bundle_json, now())
  ON CONFLICT (user_id) DO UPDATE SET
    alg = EXCLUDED.alg,
    pq_alg = EXCLUDED.pq_alg,
    fingerprint = EXCLUDED.fingerprint,
    bundle_json = EXCLUDED.bundle_json,
    updated_at = now();
  RETURN true;
END;
$$;

DROP FUNCTION IF EXISTS public.get_room_prekey_bundles(uuid);
CREATE OR REPLACE FUNCTION public.get_room_prekey_bundles(p_room_id uuid)
RETURNS TABLE (
  user_id     uuid,
  alg         text,
  pq_alg      text,
  fingerprint text,
  bundle_json jsonb,
  updated_at  timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'Bu odaya erişim yetkiniz yok'; END IF;
  RETURN QUERY
  SELECT b.user_id, b.alg, b.pq_alg, b.fingerprint, b.bundle_json, b.updated_at
  FROM public.room_members rm
  JOIN public.user_prekey_bundles b ON b.user_id = rm.user_id
  WHERE rm.room_id = p_room_id;
END;
$$;

-- 2. Background Web Push Lookup for Other Room Members (Strictly Room-Member Scoped)
DROP FUNCTION IF EXISTS public.list_room_push_subscriptions(uuid);
CREATE OR REPLACE FUNCTION public.list_room_push_subscriptions(p_room_id uuid)
RETURNS TABLE (
  user_id  uuid,
  endpoint text,
  p256dh   text,
  auth_key text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'Bu odaya erişim yetkiniz yok'; END IF;
  RETURN QUERY
  SELECT ps.user_id, ps.endpoint, ps.p256dh, ps.auth_key
  FROM public.room_members rm
  JOIN public.push_subscriptions ps ON ps.user_id = rm.user_id
  WHERE rm.room_id = p_room_id
    AND rm.user_id <> v_me
    AND coalesce(rm.muted, false) = false
  LIMIT 50;
END;
$$;

-- 3. Enterprise Organizations, Seat Licensing & KVKK Metadata Audit Logs
CREATE TABLE IF NOT EXISTS public.organizations (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id                 uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  name                     text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
  plan_tier                text NOT NULL DEFAULT 'teams' CHECK (plan_tier IN ('free', 'pro', 'teams', 'sovereign')),
  seat_limit               integer NOT NULL DEFAULT 15 CHECK (seat_limit BETWEEN 1 AND 100000),
  enforce_shield_mode      boolean NOT NULL DEFAULT true,
  watermark_prefix         text NOT NULL DEFAULT 'QUANTRO KURUMSAL' CHECK (char_length(watermark_prefix) <= 64),
  kvkk_retention_days      integer NOT NULL DEFAULT 365 CHECK (kvkk_retention_days BETWEEN 7 AND 3650),
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.organization_members (
  org_id       uuid NOT NULL REFERENCES public.organizations(id) ON UPDATE CASCADE ON DELETE CASCADE,
  user_id      uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  role         text NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  joined_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz,
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.organization_audit_logs (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES public.organizations(id) ON UPDATE CASCADE ON DELETE CASCADE,
  actor_id     uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  event_type   text NOT NULL CHECK (char_length(event_type) BETWEEN 2 AND 64),
  target_label text NOT NULL DEFAULT '' CHECK (char_length(target_label) <= 120),
  meta         jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_org_members_user ON public.organization_members(user_id, status);
CREATE INDEX IF NOT EXISTS idx_org_audit_org_created ON public.organization_audit_logs(org_id, created_at DESC);

ALTER TABLE public.organizations            ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations            FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.organization_members     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members     FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.organization_audit_logs  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_audit_logs  FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "org_select_member" ON public.organizations;
CREATE POLICY "org_select_member" ON public.organizations
  FOR SELECT USING (
    owner_id = auth.uid()
    OR EXISTS (
      SELECT 1 FROM public.organization_members om
      WHERE om.org_id = id AND om.user_id = auth.uid() AND om.status = 'active'
    )
  );

DROP POLICY IF EXISTS "org_manage_owner" ON public.organizations;
CREATE POLICY "org_manage_owner" ON public.organizations
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "org_members_select_same_org" ON public.organization_members;
CREATE POLICY "org_members_select_same_org" ON public.organization_members
  FOR SELECT USING (
    user_id = auth.uid()
    OR EXISTS (
      SELECT 1 FROM public.organizations o WHERE o.id = org_id AND o.owner_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "org_members_manage_owner" ON public.organization_members;
CREATE POLICY "org_members_manage_owner" ON public.organization_members
  FOR ALL USING (
    EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = org_id AND o.owner_id = auth.uid())
  ) WITH CHECK (
    EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = org_id AND o.owner_id = auth.uid())
  );

DROP POLICY IF EXISTS "org_audit_select_owner" ON public.organization_audit_logs;
CREATE POLICY "org_audit_select_owner" ON public.organization_audit_logs
  FOR SELECT USING (
    EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = org_id AND o.owner_id = auth.uid())
  );

DROP POLICY IF EXISTS "org_audit_insert_actor" ON public.organization_audit_logs;
CREATE POLICY "org_audit_insert_actor" ON public.organization_audit_logs
  FOR INSERT WITH CHECK (
    actor_id = auth.uid()
    AND EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = org_id AND o.owner_id = auth.uid())
  );

DROP FUNCTION IF EXISTS public.create_my_organization(text, text);
CREATE OR REPLACE FUNCTION public.create_my_organization(p_name text, p_plan_tier text DEFAULT 'teams')
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_org public.organizations%ROWTYPE;
  v_tier text := CASE WHEN p_plan_tier IN ('free', 'pro', 'teams', 'sovereign') THEN p_plan_tier ELSE 'teams' END;
  v_seats integer := CASE v_tier WHEN 'sovereign' THEN 500 WHEN 'teams' THEN 25 WHEN 'pro' THEN 1 ELSE 1 END;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  INSERT INTO public.organizations (owner_id, name, plan_tier, seat_limit)
  VALUES (v_me, left(trim(p_name), 80), v_tier, v_seats)
  RETURNING * INTO v_org;

  INSERT INTO public.organization_members (org_id, user_id, role, status)
  VALUES (v_org.id, v_me, 'owner', 'active')
  ON CONFLICT (org_id, user_id) DO NOTHING;

  INSERT INTO public.organization_audit_logs (org_id, actor_id, event_type, target_label, meta)
  VALUES (v_org.id, v_me, 'org_created', v_org.name, jsonb_build_object('plan_tier', v_tier, 'seat_limit', v_seats));

  RETURN to_jsonb(v_org);
END;
$$;

DROP FUNCTION IF EXISTS public.get_my_organization_overview();
CREATE OR REPLACE FUNCTION public.get_my_organization_overview()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_org public.organizations%ROWTYPE;
  v_members jsonb;
  v_audits jsonb;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  SELECT o.* INTO v_org
  FROM public.organizations o
  LEFT JOIN public.organization_members om ON om.org_id = o.id AND om.user_id = v_me AND om.status = 'active'
  WHERE o.owner_id = v_me OR om.user_id = v_me
  ORDER BY o.created_at DESC
  LIMIT 1;

  IF v_org.id IS NULL THEN
    RETURN jsonb_build_object('organization', null, 'members', '[]'::jsonb, 'audits', '[]'::jsonb);
  END IF;

  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'user_id', om.user_id,
    'display_name', u.display_name,
    'phone', u.phone,
    'role', om.role,
    'status', om.status,
    'joined_at', om.joined_at,
    'revoked_at', om.revoked_at
  ) ORDER BY om.joined_at ASC), '[]'::jsonb)
  INTO v_members
  FROM public.organization_members om
  JOIN public.chat_users u ON u.id = om.user_id
  WHERE om.org_id = v_org.id;

  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'id', al.id,
    'event_type', al.event_type,
    'target_label', al.target_label,
    'meta', al.meta,
    'created_at', al.created_at
  ) ORDER BY al.created_at DESC), '[]'::jsonb)
  INTO v_audits
  FROM (
    SELECT * FROM public.organization_audit_logs
    WHERE org_id = v_org.id
    ORDER BY created_at DESC
    LIMIT 25
  ) al;

  RETURN jsonb_build_object('organization', to_jsonb(v_org), 'members', v_members, 'audits', v_audits);
END;
$$;

DROP FUNCTION IF EXISTS public.org_manage_member_by_phone(uuid, text, text);
CREATE OR REPLACE FUNCTION public.org_manage_member_by_phone(p_org_id uuid, p_phone text, p_mode text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_org public.organizations%ROWTYPE;
  v_target public.chat_users%ROWTYPE;
  v_active_cnt integer;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  SELECT * INTO v_org FROM public.organizations WHERE id = p_org_id AND owner_id = v_me;
  IF v_org.id IS NULL THEN RAISE EXCEPTION 'Yalnızca kurum yöneticisi üye yönetebilir'; END IF;

  SELECT * INTO v_target FROM public.chat_users WHERE phone = trim(p_phone) LIMIT 1;
  IF v_target.id IS NULL THEN RAISE EXCEPTION 'Bu telefon numarasına ait Quantro hesabı bulunamadı'; END IF;

  IF p_mode = 'add' THEN
    SELECT count(*) INTO v_active_cnt FROM public.organization_members WHERE org_id = p_org_id AND status = 'active';
    IF v_active_cnt >= v_org.seat_limit THEN RAISE EXCEPTION 'Kurumsal koltuk limitine ulaşıldı'; END IF;
    INSERT INTO public.organization_members (org_id, user_id, role, status, revoked_at)
    VALUES (p_org_id, v_target.id, 'member', 'active', null)
    ON CONFLICT (org_id, user_id) DO UPDATE SET status = 'active', revoked_at = null;

    INSERT INTO public.organization_audit_logs (org_id, actor_id, event_type, target_label, meta)
    VALUES (p_org_id, v_me, 'member_added', v_target.display_name, jsonb_build_object('user_id', v_target.id));
  ELSIF p_mode = 'revoke' THEN
    IF v_target.id = v_me THEN RAISE EXCEPTION 'Kurum sahibi kendi koltuğunu iptal edemez'; END IF;
    UPDATE public.organization_members
    SET status = 'revoked', revoked_at = now()
    WHERE org_id = p_org_id AND user_id = v_target.id;

    -- Immediately bump target user's session_version so stolen/corporate sessions are revoked server-side!
    UPDATE public.chat_users
    SET session_version = coalesce(session_version, 1) + 1
    WHERE id = v_target.id;

    INSERT INTO public.organization_audit_logs (org_id, actor_id, event_type, target_label, meta)
    VALUES (p_org_id, v_me, 'member_revoked_and_sessions_wiped', v_target.display_name, jsonb_build_object('user_id', v_target.id));
  ELSE
    RAISE EXCEPTION 'Geçersiz işlem modu';
  END IF;

  RETURN jsonb_build_object('ok', true, 'user_id', v_target.id, 'display_name', v_target.display_name, 'mode', p_mode);
END;
$$;

DROP FUNCTION IF EXISTS public.org_update_policy(uuid, boolean, text, integer, text);
CREATE OR REPLACE FUNCTION public.org_update_policy(
  p_org_id uuid,
  p_enforce_shield boolean,
  p_watermark_prefix text,
  p_kvkk_days integer,
  p_plan_tier text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_org public.organizations%ROWTYPE;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'Yetkisiz erişim'; END IF;
  UPDATE public.organizations
  SET
    enforce_shield_mode = coalesce(p_enforce_shield, enforce_shield_mode),
    watermark_prefix = left(coalesce(nullif(trim(p_watermark_prefix), ''), watermark_prefix), 64),
    kvkk_retention_days = greatest(7, least(3650, coalesce(p_kvkk_days, kvkk_retention_days))),
    plan_tier = CASE WHEN p_plan_tier IN ('free', 'pro', 'teams', 'sovereign') THEN p_plan_tier ELSE plan_tier END,
    seat_limit = CASE
      WHEN p_plan_tier = 'sovereign' THEN greatest(seat_limit, 500)
      WHEN p_plan_tier = 'teams' THEN greatest(seat_limit, 25)
      ELSE seat_limit
    END,
    updated_at = now()
  WHERE id = p_org_id AND owner_id = v_me
  RETURNING * INTO v_org;

  IF v_org.id IS NULL THEN RAISE EXCEPTION 'Kurum politikası güncellenemedi'; END IF;

  INSERT INTO public.organization_audit_logs (org_id, actor_id, event_type, target_label, meta)
  VALUES (v_org.id, v_me, 'policy_updated', v_org.name, jsonb_build_object(
    'enforce_shield_mode', v_org.enforce_shield_mode,
    'kvkk_retention_days', v_org.kvkk_retention_days,
    'plan_tier', v_org.plan_tier
  ));

  RETURN to_jsonb(v_org);
END;
$$;

GRANT EXECUTE ON FUNCTION public.publish_my_prekey_bundle(text, text, text, jsonb) TO authenticated;
GRANT EXECUTE ON FUNCTION public.get_room_prekey_bundles(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.list_room_push_subscriptions(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.create_my_organization(text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.get_my_organization_overview() TO authenticated;
GRANT EXECUTE ON FUNCTION public.org_manage_member_by_phone(uuid, text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.org_update_policy(uuid, boolean, text, integer, text) TO authenticated;
