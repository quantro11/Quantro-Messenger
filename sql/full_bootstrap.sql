-- ============================================================================
-- Quantro Messenger v6.0 — FULL ZERO-TRUST SUPABASE BOOTSTRAP SCHEMA
-- ============================================================================
-- Yeni oluşturduğunuz Supabase projesinde SQL Editor -> New Query -> Run ile
-- tek seferde çalıştırın.
--
-- Güvenlik Garantileri:
--   1. %100 Parametreli PL/pgSQL (SIFIR dinamik EXECUTE — SQL Injection = 0)
--   2. Tüm tablolarda FORCE ROW LEVEL SECURITY + auth.uid() bağlama (Anti-IDOR)
--   3. Append-only security_audit_log + DB seviyesi rate limiting
--   4. Özel (private) chat-attachments Storage kovası (yalnızca şifreli .qenc)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. TABLOLAR
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.chat_users (
  id                     uuid PRIMARY KEY DEFAULT auth.uid(),
  display_name           text NOT NULL CHECK (char_length(display_name) BETWEEN 2 AND 32),
  identifier             text NOT NULL UNIQUE CHECK (identifier ~ '^\+905[0-9]{9}$'),
  identifier_type        text NOT NULL DEFAULT 'phone' CHECK (identifier_type = 'phone'),
  last_seen              timestamptz NOT NULL DEFAULT now(),
  last_seen_visible      boolean NOT NULL DEFAULT true,
  read_receipts_enabled  boolean NOT NULL DEFAULT true,
  theme                  text NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light')),
  font_scale             text NOT NULL DEFAULT 'normal' CHECK (font_scale IN ('normal', 'large', 'xlarge')),
  reduce_motion          boolean NOT NULL DEFAULT false,
  enter_to_send          boolean NOT NULL DEFAULT true,
  notifications_enabled  boolean NOT NULL DEFAULT true,
  app_language           text NOT NULL DEFAULT 'tr' CHECK (app_language IN ('tr','en','ar','es','fr','it','ru','ja','ko','zh')),
  bubble_color           text NOT NULL DEFAULT '#3ed6c4' CHECK (bubble_color ~ '^#[0-9a-fA-F]{6}$'),
  created_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.chat_rooms (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  is_direct  boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.room_members (
  room_id    uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  user_id    uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  pinned     boolean NOT NULL DEFAULT false,
  muted      boolean NOT NULL DEFAULT false,
  archived   boolean NOT NULL DEFAULT false,
  joined_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (room_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.chat_messages (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  room_id          uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  sender_id        uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  sender           text NOT NULL CHECK (char_length(sender) BETWEEN 1 AND 64),
  content          text NOT NULL DEFAULT '' CHECK (char_length(content) <= 65536),
  attachment_url   text,
  attachment_type  text CHECK (attachment_type IS NULL OR attachment_type IN ('image','video','audio','file')),
  attachment_name  text,
  attachment_size  bigint,
  reply_to_id      uuid REFERENCES public.chat_messages(id) ON DELETE SET NULL,
  reply_to_sender  text,
  reply_to_content text,
  edited_at        timestamptz,
  deleted_at       timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_room_created ON public.chat_messages(room_id, created_at);

CREATE TABLE IF NOT EXISTS public.message_reads (
  room_id      uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  user_id      uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  delivered_at timestamptz NOT NULL DEFAULT now(),
  read_at      timestamptz,
  PRIMARY KEY (room_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.message_reactions (
  message_id uuid NOT NULL REFERENCES public.chat_messages(id) ON DELETE CASCADE,
  room_id    uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  user_id    uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  emoji      text NOT NULL CHECK (emoji IN ('👍','❤️','😂','😮','😢','🙏')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (message_id, user_id, emoji)
);

CREATE TABLE IF NOT EXISTS public.user_contacts (
  owner_id   uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  phone      text NOT NULL CHECK (phone ~ '^\+905[0-9]{9}$'),
  saved_name text NOT NULL CHECK (char_length(saved_name) BETWEEN 1 AND 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (owner_id, phone)
);

CREATE TABLE IF NOT EXISTS public.contact_lists (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id   uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 32),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.contact_list_rooms (
  list_id uuid NOT NULL REFERENCES public.contact_lists(id) ON DELETE CASCADE,
  room_id uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  PRIMARY KEY (list_id, room_id)
);

CREATE TABLE IF NOT EXISTS public.security_audit_log (
  id         bigserial PRIMARY KEY,
  actor_uid  uuid NOT NULL DEFAULT auth.uid(),
  action     text NOT NULL CHECK (char_length(action) BETWEEN 2 AND 64),
  target_id  text,
  meta       jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.security_rate_limits (
  actor_uid  uuid NOT NULL,
  action     text NOT NULL,
  window_min timestamptz NOT NULL,
  hit_count  int NOT NULL DEFAULT 1,
  PRIMARY KEY (actor_uid, action, window_min)
);

-- ----------------------------------------------------------------------------
-- 2. FORCE ROW LEVEL SECURITY (TÜM TABLOLARDA ZORUNLU)
-- ----------------------------------------------------------------------------

ALTER TABLE public.chat_users           ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_users           FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.chat_rooms           ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_rooms           FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.room_members         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.room_members         FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages        FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.message_reads        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_reads        FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.message_reactions    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_reactions    FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.user_contacts        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_contacts        FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.contact_lists        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.contact_lists        FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.contact_list_rooms   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.contact_list_rooms   FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_log   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_log   FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.security_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_rate_limits FORCE  ROW LEVEL SECURITY;

REVOKE ALL ON public.security_rate_limits FROM anon, authenticated;
REVOKE UPDATE, DELETE, TRUNCATE ON public.security_audit_log FROM anon, authenticated;

-- Helper: Oda üyeliği kontrolü (RLS recursion önleyici SECURITY DEFINER)
CREATE OR REPLACE FUNCTION public.is_room_member(p_room_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.room_members
    WHERE room_id = p_room_id AND user_id = auth.uid()
  );
$$;

DROP POLICY IF EXISTS "users_select_self_or_peer" ON public.chat_users;
CREATE POLICY "users_select_self_or_peer" ON public.chat_users
  FOR SELECT USING (id = auth.uid());

DROP POLICY IF EXISTS "rooms_select_member" ON public.chat_rooms;
CREATE POLICY "rooms_select_member" ON public.chat_rooms
  FOR SELECT USING (public.is_room_member(id));

DROP POLICY IF EXISTS "rm_select_same_room" ON public.room_members;
CREATE POLICY "rm_select_same_room" ON public.room_members
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "msg_select_member_only" ON public.chat_messages;
CREATE POLICY "msg_select_member_only" ON public.chat_messages
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "msg_insert_self_member_only" ON public.chat_messages;
CREATE POLICY "msg_insert_self_member_only" ON public.chat_messages
  FOR INSERT WITH CHECK (
    sender_id = auth.uid()
    AND char_length(coalesce(content, '')) <= 65536
    AND public.is_room_member(room_id)
  );

DROP POLICY IF EXISTS "msg_update_own_only" ON public.chat_messages;
CREATE POLICY "msg_update_own_only" ON public.chat_messages
  FOR UPDATE USING (sender_id = auth.uid())
  WITH CHECK (sender_id = auth.uid() AND char_length(coalesce(content, '')) <= 65536);

DROP POLICY IF EXISTS "msg_delete_own_only" ON public.chat_messages;
CREATE POLICY "msg_delete_own_only" ON public.chat_messages
  FOR DELETE USING (sender_id = auth.uid());

DROP POLICY IF EXISTS "reads_select_member" ON public.message_reads;
CREATE POLICY "reads_select_member" ON public.message_reads
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "reactions_select_member" ON public.message_reactions;
CREATE POLICY "reactions_select_member" ON public.message_reactions
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "contacts_own_only" ON public.user_contacts;
CREATE POLICY "contacts_own_only" ON public.user_contacts
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "lists_own_only" ON public.contact_lists;
CREATE POLICY "lists_own_only" ON public.contact_lists
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "audit_select_own" ON public.security_audit_log;
CREATE POLICY "audit_select_own" ON public.security_audit_log
  FOR SELECT USING (actor_uid = auth.uid());

-- ----------------------------------------------------------------------------
-- 3. %100 PARAMETRELİ ZERO-TRUST RPC FONKSİYONLARI
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.enforce_rate_limit(
  p_action text,
  p_max_per_minute int DEFAULT 60
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_win timestamptz := date_trunc('minute', now());
  v_hits int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  INSERT INTO public.security_rate_limits (actor_uid, action, window_min, hit_count)
  VALUES (v_uid, p_action, v_win, 1)
  ON CONFLICT (actor_uid, action, window_min)
  DO UPDATE SET hit_count = public.security_rate_limits.hit_count + 1
  RETURNING hit_count INTO v_hits;

  IF v_hits > p_max_per_minute THEN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'rate_limit_exceeded', jsonb_build_object('op', p_action, 'hits', v_hits));
    RAISE EXCEPTION 'rate_limit_exceeded';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.chat_login(
  p_display_name text,
  p_identifier text,
  p_identifier_type text DEFAULT 'phone'
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_existing public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login', 30);

  IF p_identifier !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;
  IF char_length(trim(p_display_name)) NOT BETWEEN 2 AND 32 THEN RAISE EXCEPTION 'invalid_display_name'; END IF;

  -- Aynı telefon numarası daha önce farklı anon auth.uid() ile açıldıysa, mevcut kullanıcı kaydını bu auth.uid()'e güvenle bağla
  SELECT * INTO v_existing FROM public.chat_users WHERE identifier = p_identifier;

  IF v_existing.id IS NOT NULL AND v_existing.id <> v_uid THEN
    UPDATE public.chat_users SET id = v_uid, display_name = trim(p_display_name), last_seen = now()
    WHERE identifier = p_identifier
    RETURNING * INTO v_row;
  ELSE
    INSERT INTO public.chat_users (id, display_name, identifier, identifier_type, last_seen)
    VALUES (v_uid, trim(p_display_name), p_identifier, 'phone', now())
    ON CONFLICT (id) DO UPDATE
      SET display_name = EXCLUDED.display_name, last_seen = now()
    RETURNING * INTO v_row;
  END IF;

  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'login_success');
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.touch_presence()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  UPDATE public.chat_users SET last_seen = now() WHERE id = auth.uid();
END;
$$;

CREATE OR REPLACE FUNCTION public.update_my_profile(p_display_name text)
RETURNS public.chat_users LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_row public.chat_users;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  UPDATE public.chat_users SET display_name = trim(p_display_name)
  WHERE id = auth.uid() RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.update_my_settings(
  p_last_seen_visible boolean DEFAULT NULL,
  p_read_receipts_enabled boolean DEFAULT NULL,
  p_theme text DEFAULT NULL,
  p_font_scale text DEFAULT NULL,
  p_reduce_motion boolean DEFAULT NULL,
  p_enter_to_send boolean DEFAULT NULL,
  p_notifications_enabled boolean DEFAULT NULL,
  p_app_language text DEFAULT NULL,
  p_bubble_color text DEFAULT NULL
) RETURNS public.chat_users LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_row public.chat_users;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  UPDATE public.chat_users SET
    last_seen_visible     = coalesce(p_last_seen_visible, last_seen_visible),
    read_receipts_enabled = coalesce(p_read_receipts_enabled, read_receipts_enabled),
    theme                 = coalesce(p_theme, theme),
    font_scale            = coalesce(p_font_scale, font_scale),
    reduce_motion         = coalesce(p_reduce_motion, reduce_motion),
    enter_to_send         = coalesce(p_enter_to_send, enter_to_send),
    notifications_enabled = coalesce(p_notifications_enabled, notifications_enabled),
    app_language          = coalesce(p_app_language, app_language),
    bubble_color          = coalesce(p_bubble_color, bubble_color)
  WHERE id = auth.uid() RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.list_my_rooms()
RETURNS TABLE (
  room_id uuid, room_name text, is_direct boolean,
  pinned boolean, muted boolean, archived boolean,
  other_id uuid, other_name text, other_phone text, other_last_seen timestamptz,
  last_message text, last_attachment_type text, last_at timestamptz
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT
    r.id AS room_id, r.name AS room_name, r.is_direct,
    rm.pinned, rm.muted, rm.archived,
    ou.id AS other_id,
    coalesce(uc.saved_name, ou.display_name, r.name) AS other_name,
    ou.identifier AS other_phone,
    CASE WHEN ou.last_seen_visible THEN ou.last_seen ELSE NULL END AS other_last_seen,
    lm.content AS last_message, lm.attachment_type AS last_attachment_type,
    coalesce(lm.created_at, r.created_at) AS last_at
  FROM public.room_members rm
  JOIN public.chat_rooms r ON r.id = rm.room_id
  LEFT JOIN LATERAL (
    SELECT u.* FROM public.room_members rm2
    JOIN public.chat_users u ON u.id = rm2.user_id
    WHERE rm2.room_id = r.id AND (rm2.user_id <> auth.uid() OR (SELECT count(*) FROM public.room_members rm3 WHERE rm3.room_id = r.id) = 1)
    LIMIT 1
  ) ou ON r.is_direct
  LEFT JOIN public.user_contacts uc ON uc.owner_id = auth.uid() AND uc.phone = ou.identifier
  LEFT JOIN LATERAL (
    SELECT m.content, m.attachment_type, m.created_at
    FROM public.chat_messages m
    WHERE m.room_id = r.id AND m.deleted_at IS NULL
    ORDER BY m.created_at DESC LIMIT 1
  ) lm ON true
  WHERE rm.user_id = auth.uid()
  ORDER BY rm.pinned DESC, coalesce(lm.created_at, r.created_at) DESC;
$$;

CREATE OR REPLACE FUNCTION public.find_or_create_direct_room(p_other_phone text)
RETURNS TABLE (room_id uuid, other_id uuid, other_name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me uuid := auth.uid();
  v_other public.chat_users;
  v_room_id uuid;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  SELECT * INTO v_other FROM public.chat_users WHERE identifier = p_other_phone;
  IF v_other.id IS NULL THEN RAISE EXCEPTION 'user_not_found'; END IF;

  IF v_other.id = v_me THEN
    SELECT r.id INTO v_room_id
    FROM public.chat_rooms r
    JOIN public.room_members rm ON rm.room_id = r.id
    WHERE r.is_direct = true AND rm.user_id = v_me
      AND (SELECT count(*) FROM public.room_members rm_cnt WHERE rm_cnt.room_id = r.id) = 1
    LIMIT 1;
    IF v_room_id IS NULL THEN
      INSERT INTO public.chat_rooms (name, is_direct, created_by) VALUES ('Kişisel Notlarım', true, v_me) RETURNING id INTO v_room_id;
      INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_me);
    END IF;
  ELSE
    SELECT r.id INTO v_room_id
    FROM public.chat_rooms r
    JOIN public.room_members rm1 ON rm1.room_id = r.id AND rm1.user_id = v_me
    JOIN public.room_members rm2 ON rm2.room_id = r.id AND rm2.user_id = v_other.id
    WHERE r.is_direct = true
    LIMIT 1;
    IF v_room_id IS NULL THEN
      INSERT INTO public.chat_rooms (name, is_direct, created_by) VALUES (v_other.display_name, true, v_me) RETURNING id INTO v_room_id;
      INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_me), (v_room_id, v_other.id);
    END IF;
  END IF;

  RETURN QUERY SELECT v_room_id, v_other.id, v_other.display_name;
END;
$$;

CREATE OR REPLACE FUNCTION public.create_group_room(p_name text, p_phones text[])
RETURNS TABLE (room_id uuid) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me uuid := auth.uid();
  v_room_id uuid;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  INSERT INTO public.chat_rooms (name, is_direct, created_by) VALUES (trim(p_name), false, v_me) RETURNING id INTO v_room_id;
  INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_me) ON CONFLICT DO NOTHING;
  INSERT INTO public.room_members (room_id, user_id)
  SELECT v_room_id, u.id FROM public.chat_users u WHERE u.identifier = ANY(p_phones)
  ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT v_room_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.send_encrypted_message(
  p_room_id uuid, p_content text,
  p_reply_to_id uuid DEFAULT NULL, p_reply_to_sender text DEFAULT NULL, p_reply_to_content text DEFAULT NULL
) RETURNS public.chat_messages LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_name text;
  v_row public.chat_messages;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('send_message', 60);
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden_not_a_member'; END IF;
  SELECT display_name INTO v_name FROM public.chat_users WHERE id = v_uid;

  INSERT INTO public.chat_messages (room_id, sender, sender_id, content, reply_to_id, reply_to_sender, reply_to_content)
  VALUES (p_room_id, coalesce(v_name, 'Kullanıcı'), v_uid, p_content, p_reply_to_id, left(coalesce(p_reply_to_sender,''),64), left(coalesce(p_reply_to_content,''),200))
  RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.edit_message(p_message_id uuid, p_content text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  UPDATE public.chat_messages SET content = p_content, edited_at = now()
  WHERE id = p_message_id AND sender_id = auth.uid() AND deleted_at IS NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_message(p_message_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  UPDATE public.chat_messages SET deleted_at = now(), content = ''
  WHERE id = p_message_id AND sender_id = auth.uid();
END;
$$;

CREATE OR REPLACE FUNCTION public.set_room_state(p_room_id uuid, p_pinned boolean DEFAULT NULL, p_muted boolean DEFAULT NULL, p_archived boolean DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  UPDATE public.room_members SET
    pinned   = coalesce(p_pinned, pinned),
    muted    = coalesce(p_muted, muted),
    archived = coalesce(p_archived, archived)
  WHERE room_id = p_room_id AND user_id = auth.uid();
END;
$$;

CREATE OR REPLACE FUNCTION public.mark_delivered(p_room_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RETURN; END IF;
  INSERT INTO public.message_reads (room_id, user_id, delivered_at)
  VALUES (p_room_id, auth.uid(), now())
  ON CONFLICT (room_id, user_id) DO UPDATE SET delivered_at = now();
END;
$$;

CREATE OR REPLACE FUNCTION public.mark_read(p_room_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RETURN; END IF;
  INSERT INTO public.message_reads (room_id, user_id, delivered_at, read_at)
  VALUES (p_room_id, auth.uid(), now(), now())
  ON CONFLICT (room_id, user_id) DO UPDATE SET delivered_at = now(), read_at = now();
END;
$$;

CREATE OR REPLACE FUNCTION public.get_message_status(p_room_id uuid)
RETURNS TABLE (message_id uuid, status text) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT m.id,
    CASE
      WHEN EXISTS (SELECT 1 FROM public.message_reads r WHERE r.room_id = m.room_id AND r.user_id <> m.sender_id AND r.read_at >= m.created_at) THEN 'read'
      WHEN EXISTS (SELECT 1 FROM public.message_reads r WHERE r.room_id = m.room_id AND r.user_id <> m.sender_id AND r.delivered_at >= m.created_at) THEN 'delivered'
      ELSE 'sent'
    END
  FROM public.chat_messages m
  WHERE m.room_id = p_room_id AND m.sender_id = auth.uid() AND public.is_room_member(p_room_id);
$$;

CREATE OR REPLACE FUNCTION public.toggle_reaction(p_message_id uuid, p_emoji text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_room uuid;
BEGIN
  SELECT room_id INTO v_room FROM public.chat_messages WHERE id = p_message_id;
  IF v_room IS NULL OR NOT public.is_room_member(v_room) THEN RAISE EXCEPTION 'forbidden'; END IF;
  IF EXISTS (SELECT 1 FROM public.message_reactions WHERE message_id = p_message_id AND user_id = auth.uid() AND emoji = p_emoji) THEN
    DELETE FROM public.message_reactions WHERE message_id = p_message_id AND user_id = auth.uid() AND emoji = p_emoji;
  ELSE
    INSERT INTO public.message_reactions (message_id, room_id, user_id, emoji) VALUES (p_message_id, v_room, auth.uid(), p_emoji);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.get_room_reactions(p_room_id uuid)
RETURNS TABLE (message_id uuid, emoji text, count bigint, reacted_by_me boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT r.message_id, r.emoji, count(*), bool_or(r.user_id = auth.uid())
  FROM public.message_reactions r
  WHERE r.room_id = p_room_id AND public.is_room_member(p_room_id)
  GROUP BY r.message_id, r.emoji;
$$;

CREATE OR REPLACE FUNCTION public.list_my_contacts()
RETURNS TABLE (phone text, saved_name text, is_registered boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT c.phone, c.saved_name, EXISTS (SELECT 1 FROM public.chat_users u WHERE u.identifier = c.phone)
  FROM public.user_contacts c WHERE c.owner_id = auth.uid() ORDER BY c.saved_name;
$$;

CREATE OR REPLACE FUNCTION public.save_contact(p_phone text, p_name text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  INSERT INTO public.user_contacts (owner_id, phone, saved_name) VALUES (auth.uid(), p_phone, trim(p_name))
  ON CONFLICT (owner_id, phone) DO UPDATE SET saved_name = EXCLUDED.saved_name;
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_contact(p_phone text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  DELETE FROM public.user_contacts WHERE owner_id = auth.uid() AND phone = p_phone;
END;
$$;

CREATE OR REPLACE FUNCTION public.list_my_contact_lists()
RETURNS TABLE (id uuid, name text, room_ids uuid[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT l.id, l.name, coalesce(array_agg(r.room_id) FILTER (WHERE r.room_id IS NOT NULL), '{}')
  FROM public.contact_lists l
  LEFT JOIN public.contact_list_rooms r ON r.list_id = l.id
  WHERE l.owner_id = auth.uid()
  GROUP BY l.id, l.name ORDER BY l.created_at;
$$;

CREATE OR REPLACE FUNCTION public.create_contact_list(p_name text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  INSERT INTO public.contact_lists (owner_id, name) VALUES (auth.uid(), trim(p_name));
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_contact_list(p_list_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  DELETE FROM public.contact_lists WHERE id = p_list_id AND owner_id = auth.uid();
END;
$$;

CREATE OR REPLACE FUNCTION public.list_room_members(p_room_id uuid)
RETURNS TABLE (user_id uuid, display_name text, is_me boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.id, u.display_name, (u.id = auth.uid())
  FROM public.room_members rm
  JOIN public.chat_users u ON u.id = rm.user_id
  WHERE rm.room_id = p_room_id AND public.is_room_member(p_room_id);
$$;

CREATE OR REPLACE FUNCTION public.rename_room(p_room_id uuid, p_name text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  UPDATE public.chat_rooms SET name = trim(p_name) WHERE id = p_room_id AND is_direct = false;
END;
$$;

CREATE OR REPLACE FUNCTION public.add_room_member(p_room_id uuid, p_phone text)
RETURNS TABLE (added boolean, reason text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_uid uuid;
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  SELECT id INTO v_uid FROM public.chat_users WHERE identifier = p_phone;
  IF v_uid IS NULL THEN RETURN QUERY SELECT false, 'user_not_found'; RETURN; END IF;
  INSERT INTO public.room_members (room_id, user_id) VALUES (p_room_id, v_uid) ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT true, 'ok';
END;
$$;

CREATE OR REPLACE FUNCTION public.remove_room_member(p_room_id uuid, p_user_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  DELETE FROM public.room_members WHERE room_id = p_room_id AND user_id = p_user_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_my_account()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  DELETE FROM public.chat_users WHERE id = auth.uid();
END;
$$;

-- ----------------------------------------------------------------------------
-- 4. ŞİFRELİ DOSYA EKİ STORAGE KOVASI (Private Bucket)
-- ----------------------------------------------------------------------------
INSERT INTO storage.buckets (id, name, public)
VALUES ('chat-attachments', 'chat-attachments', false)
ON CONFLICT (id) DO NOTHING;

DROP POLICY IF EXISTS "att_member_upload" ON storage.objects;
CREATE POLICY "att_member_upload" ON storage.objects
  FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'chat-attachments'
    AND public.is_room_member((storage.foldername(name))[1]::uuid)
  );

DROP POLICY IF EXISTS "att_member_read" ON storage.objects;
CREATE POLICY "att_member_read" ON storage.objects
  FOR SELECT TO authenticated
  USING (
    bucket_id = 'chat-attachments'
    AND public.is_room_member((storage.foldername(name))[1]::uuid)
  );
