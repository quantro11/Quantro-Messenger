-- ============================================================================
-- Quantro Messenger v28.0 — Group Admin Roles, Announcement Mode & Invite Links
-- 100% Parameterized PL/pgSQL · FORCE RLS · auth.uid() bound · Zero Dynamic SQL
-- ============================================================================

-- 1. Add group role column to chat_room_members (idempotent)
ALTER TABLE public.chat_room_members
  ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'member';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'chat_room_members_role_check'
  ) THEN
    ALTER TABLE public.chat_room_members
      ADD CONSTRAINT chat_room_members_role_check
      CHECK (role IN ('owner', 'admin', 'member'));
  END IF;
END
$$;

-- Backfill earliest member of each existing group room as 'owner' if none set
WITH first_members AS (
  SELECT DISTINCT ON (m.room_id) m.room_id, m.user_id
  FROM public.chat_room_members m
  JOIN public.chat_rooms r ON r.id = m.room_id
  WHERE COALESCE(r.is_direct, FALSE) = FALSE
    AND NOT EXISTS (
      SELECT 1 FROM public.chat_room_members m2
      WHERE m2.room_id = m.room_id AND m2.role = 'owner'
    )
  ORDER BY m.room_id, m.joined_at ASC NULLS LAST, m.user_id ASC
)
UPDATE public.chat_room_members m
SET role = 'owner'
FROM first_members fm
WHERE m.room_id = fm.room_id AND m.user_id = fm.user_id;

-- 2. Add announcement mode & invite code columns to chat_rooms (idempotent)
ALTER TABLE public.chat_rooms
  ADD COLUMN IF NOT EXISTS only_admins_can_send BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS invite_code TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_rooms_invite_code
  ON public.chat_rooms (invite_code)
  WHERE invite_code IS NOT NULL;

-- 3. Read group admin metadata + member roles (members only)
CREATE OR REPLACE FUNCTION public.get_group_admin_info(p_room_id UUID)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_my_role TEXT;
  v_only_admins BOOLEAN := FALSE;
  v_invite_code TEXT;
  v_is_direct BOOLEAN := TRUE;
  v_members JSONB := '[]'::jsonb;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  SELECT m.role INTO v_my_role
  FROM public.chat_room_members m
  WHERE m.room_id = p_room_id AND m.user_id = v_uid;

  IF v_my_role IS NULL THEN
    RAISE EXCEPTION 'Bu odanın üyesi değilsiniz';
  END IF;

  SELECT COALESCE(r.is_direct, FALSE), COALESCE(r.only_admins_can_send, FALSE), r.invite_code
  INTO v_is_direct, v_only_admins, v_invite_code
  FROM public.chat_rooms r
  WHERE r.id = p_room_id;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'user_id', u.id,
      'display_name', u.display_name,
      'username', u.username,
      'phone', u.phone,
      'avatar_data', u.avatar_data,
      'role', m.role
    ) ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.display_name ASC
  ), '[]'::jsonb)
  INTO v_members
  FROM public.chat_room_members m
  JOIN public.chat_users u ON u.id = m.user_id
  WHERE m.room_id = p_room_id;

  RETURN jsonb_build_object(
    'room_id', p_room_id,
    'is_direct', v_is_direct,
    'my_role', v_my_role,
    'only_admins_can_send', v_only_admins,
    'invite_code', CASE WHEN v_my_role IN ('owner', 'admin') THEN v_invite_code ELSE NULL END,
    'members', v_members
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_group_admin_info(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_group_admin_info(UUID) TO authenticated;

-- 4. Promote or demote a group member (owner/admin only; owner cannot be demoted)
CREATE OR REPLACE FUNCTION public.set_group_member_role(
  p_room_id UUID,
  p_target_user_id UUID,
  p_role TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_my_role TEXT;
  v_target_role TEXT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_role NOT IN ('admin', 'member') THEN
    RAISE EXCEPTION 'Geçersiz rol (admin veya member olmalı)';
  END IF;

  SELECT role INTO v_my_role
  FROM public.chat_room_members
  WHERE room_id = p_room_id AND user_id = v_uid;

  IF v_my_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'Yalnızca grup yöneticileri rol değiştirebilir';
  END IF;

  SELECT role INTO v_target_role
  FROM public.chat_room_members
  WHERE room_id = p_room_id AND user_id = p_target_user_id;

  IF v_target_role IS NULL THEN
    RAISE EXCEPTION 'Hedef kullanıcı grupta değil';
  END IF;
  IF v_target_role = 'owner' THEN
    RAISE EXCEPTION 'Grup kurucusunun rolü değiştirilemez';
  END IF;

  UPDATE public.chat_room_members
  SET role = p_role
  WHERE room_id = p_room_id AND user_id = p_target_user_id;

  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.set_group_member_role(UUID, UUID, TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_group_member_role(UUID, UUID, TEXT) TO authenticated;

-- 5. Toggle "Only admins can send" announcement mode
CREATE OR REPLACE FUNCTION public.set_group_announcement_mode(
  p_room_id UUID,
  p_only_admins BOOLEAN
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_my_role TEXT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  SELECT role INTO v_my_role
  FROM public.chat_room_members
  WHERE room_id = p_room_id AND user_id = v_uid;

  IF v_my_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'Yalnızca grup yöneticileri duyuru modunu değiştirebilir';
  END IF;

  UPDATE public.chat_rooms
  SET only_admins_can_send = COALESCE(p_only_admins, FALSE)
  WHERE id = p_room_id AND COALESCE(is_direct, FALSE) = FALSE;

  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.set_group_announcement_mode(UUID, BOOLEAN) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_group_announcement_mode(UUID, BOOLEAN) TO authenticated;

-- 6. Generate or rotate group invite code (24 hex chars, owner/admin only)
CREATE OR REPLACE FUNCTION public.rotate_group_invite_code(p_room_id UUID)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_my_role TEXT;
  v_code TEXT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  SELECT role INTO v_my_role
  FROM public.chat_room_members
  WHERE room_id = p_room_id AND user_id = v_uid;

  IF v_my_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'Yalnızca grup yöneticileri davet linki oluşturabilir';
  END IF;

  v_code := encode(extensions.gen_random_bytes(12), 'hex');

  UPDATE public.chat_rooms
  SET invite_code = v_code
  WHERE id = p_room_id AND COALESCE(is_direct, FALSE) = FALSE;

  RETURN v_code;
END;
$$;

REVOKE ALL ON FUNCTION public.rotate_group_invite_code(UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.rotate_group_invite_code(UUID) TO authenticated;

-- 7. Join group via invite code
CREATE OR REPLACE FUNCTION public.join_group_by_invite_code(p_code TEXT)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_room_id UUID;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_code IS NULL OR char_length(trim(p_code)) < 12 OR char_length(trim(p_code)) > 48 THEN
    RAISE EXCEPTION 'Geçersiz davet kodu';
  END IF;

  SELECT id INTO v_room_id
  FROM public.chat_rooms
  WHERE invite_code = trim(p_code) AND COALESCE(is_direct, FALSE) = FALSE
  LIMIT 1;

  IF v_room_id IS NULL THEN
    RAISE EXCEPTION 'Davet linki geçersiz veya sıfırlanmış';
  END IF;

  INSERT INTO public.chat_room_members (room_id, user_id, role)
  VALUES (v_room_id, v_uid, 'member')
  ON CONFLICT (room_id, user_id) DO NOTHING;

  RETURN v_room_id;
END;
$$;

REVOKE ALL ON FUNCTION public.join_group_by_invite_code(TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.join_group_by_invite_code(TEXT) TO authenticated;
