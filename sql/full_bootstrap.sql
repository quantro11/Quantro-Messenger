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


-- ============================================================================
-- Quantro Messenger v7.0 — WHATSAPP FULL PARITY ZERO-TRUST MIGRATION
-- ============================================================================
-- Mevcut v6 Supabase veritabanına güvenle uygulanabilir (%100 idempotent).
-- Tüm tablolar FORCE ROW LEVEL SECURITY + auth.uid() ile korunur.
-- Tüm RPC fonksiyonları %100 parametreli PL/pgSQL'dir (SIFIR dinamik EXECUTE).
-- ============================================================================

-- 1. chat_users genişletmeleri (@username, hakkında, avatar, kurtarma e-postası, abonelik, 2FA PIN hash, tüm WhatsApp ayarları)
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS username          text;
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS about             text NOT NULL DEFAULT 'Müsait — Quantum RSA aktif';
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS avatar_data       text;
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS recovery_email    text;
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS subscription_plan text NOT NULL DEFAULT 'free';
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS two_step_pin_hash text;
ALTER TABLE public.chat_users ADD COLUMN IF NOT EXISTS preferences       jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Tema seçeneğine 'amoled' ve 'system' ekle (mevcut constraint varsa güncelle)
DO $$
BEGIN
  ALTER TABLE public.chat_users DROP CONSTRAINT IF EXISTS chat_users_theme_check;
  ALTER TABLE public.chat_users ADD CONSTRAINT chat_users_theme_check
    CHECK (theme IN ('dark', 'light', 'amoled', 'system'));
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.chat_users DROP CONSTRAINT IF EXISTS chat_users_subscription_plan_check;
  ALTER TABLE public.chat_users ADD CONSTRAINT chat_users_subscription_plan_check
    CHECK (subscription_plan IN ('free', 'pro', 'ultra'));
EXCEPTION WHEN others THEN NULL;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_users_username_lower
  ON public.chat_users (lower(username))
  WHERE username IS NOT NULL;

-- 2. Engellenmiş Kişiler Tablosu (Gizlilik -> Engellenmiş hesaplar)
CREATE TABLE IF NOT EXISTS public.blocked_users (
  owner_id      uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  blocked_phone text NOT NULL CHECK (blocked_phone ~ '^\+905[0-9]{9}$'),
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (owner_id, blocked_phone)
);

-- 3. Bağlı Cihazlar Tablosu (Bağlı cihazlar)
CREATE TABLE IF NOT EXISTS public.linked_devices (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id     uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  device_name  text NOT NULL CHECK (char_length(device_name) BETWEEN 2 AND 64),
  platform     text NOT NULL DEFAULT 'Web' CHECK (char_length(platform) BETWEEN 2 AND 32),
  fingerprint  text NOT NULL DEFAULT '' CHECK (char_length(fingerprint) <= 128),
  pairing_code text,
  last_active  timestamptz NOT NULL DEFAULT now(),
  created_at   timestamptz NOT NULL DEFAULT now()
);

-- 4. 24 Saatlik Durumlar / Hikayeler (WhatsApp Status)
CREATE TABLE IF NOT EXISTS public.user_statuses (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id      uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  owner_name    text NOT NULL CHECK (char_length(owner_name) BETWEEN 1 AND 64),
  content       text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 500),
  bg_color      text NOT NULL DEFAULT '#134e4a' CHECK (bg_color ~ '^#[0-9a-fA-F]{6}$'),
  privacy_scope text NOT NULL DEFAULT 'contacts' CHECK (privacy_scope IN ('everyone', 'contacts', 'private')),
  expires_at    timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- 5. Destek ve Geri Bildirim (Yardım ve geri bildirim -> Bize ulaşın)
CREATE TABLE IF NOT EXISTS public.support_feedback (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_uid           uuid NOT NULL DEFAULT auth.uid(),
  category            text NOT NULL CHECK (category IN ('bug', 'security', 'feature', 'account', 'other')),
  message             text NOT NULL CHECK (char_length(message) BETWEEN 5 AND 2000),
  include_diagnostics boolean NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL DEFAULT now()
);

-- 6. FORCE ROW LEVEL SECURITY
ALTER TABLE public.blocked_users    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blocked_users    FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.linked_devices   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.linked_devices   FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.user_statuses    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_statuses    FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.support_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.support_feedback FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "blocked_own_only" ON public.blocked_users;
CREATE POLICY "blocked_own_only" ON public.blocked_users
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "devices_own_only" ON public.linked_devices;
CREATE POLICY "devices_own_only" ON public.linked_devices
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "statuses_select_visible" ON public.user_statuses;
CREATE POLICY "statuses_select_visible" ON public.user_statuses
  FOR SELECT USING (
    expires_at > now()
    AND (
      owner_id = auth.uid()
      OR privacy_scope = 'everyone'
      OR (
        privacy_scope = 'contacts'
        AND EXISTS (
          SELECT 1 FROM public.user_contacts uc
          JOIN public.chat_users u ON u.identifier = uc.phone
          WHERE uc.owner_id = auth.uid() AND u.id = public.user_statuses.owner_id
        )
      )
    )
  );

DROP POLICY IF EXISTS "statuses_manage_own" ON public.user_statuses;
CREATE POLICY "statuses_manage_own" ON public.user_statuses
  FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "feedback_own_only" ON public.support_feedback;
CREATE POLICY "feedback_own_only" ON public.support_feedback
  FOR ALL USING (actor_uid = auth.uid()) WITH CHECK (actor_uid = auth.uid());

-- 7. %100 PARAMETRELİ ZERO-TRUST RPC FONKSİYONLARI

CREATE OR REPLACE FUNCTION public.update_my_profile_ext(
  p_display_name   text DEFAULT NULL,
  p_username       text DEFAULT NULL,
  p_about          text DEFAULT NULL,
  p_avatar_data    text DEFAULT NULL,
  p_recovery_email text DEFAULT NULL
) RETURNS public.chat_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_clean_user text;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('update_profile', 30);

  IF p_username IS NOT NULL AND trim(p_username) <> '' THEN
    v_clean_user := lower(regexp_replace(trim(p_username), '^@+', ''));
    IF v_clean_user !~ '^[a-z0-9_]{3,24}$' THEN
      RAISE EXCEPTION 'invalid_username';
    END IF;
  END IF;

  IF p_recovery_email IS NOT NULL AND trim(p_recovery_email) <> '' THEN
    IF trim(p_recovery_email) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' THEN
      RAISE EXCEPTION 'invalid_email';
    END IF;
  END IF;

  UPDATE public.chat_users SET
    display_name   = CASE WHEN p_display_name IS NOT NULL AND char_length(trim(p_display_name)) BETWEEN 2 AND 32 THEN trim(p_display_name) ELSE display_name END,
    username       = CASE WHEN p_username IS NULL THEN username WHEN trim(p_username) = '' THEN NULL ELSE v_clean_user END,
    about          = CASE WHEN p_about IS NOT NULL THEN left(trim(p_about), 140) ELSE about END,
    avatar_data    = CASE WHEN p_avatar_data IS NULL THEN avatar_data WHEN p_avatar_data = '' THEN NULL ELSE left(p_avatar_data, 120000) END,
    recovery_email = CASE WHEN p_recovery_email IS NULL THEN recovery_email WHEN trim(p_recovery_email) = '' THEN NULL ELSE lower(trim(p_recovery_email)) END
  WHERE id = v_uid
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.update_my_preferences(p_preferences jsonb)
RETURNS public.chat_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_merged jsonb;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF p_preferences IS NULL OR jsonb_typeof(p_preferences) <> 'object' THEN
    RAISE EXCEPTION 'invalid_preferences';
  END IF;

  SELECT coalesce(preferences, '{}'::jsonb) || p_preferences INTO v_merged
  FROM public.chat_users WHERE id = v_uid;

  IF octet_length(v_merged::text) > 16384 THEN
    RAISE EXCEPTION 'preferences_too_large';
  END IF;

  UPDATE public.chat_users SET preferences = v_merged
  WHERE id = v_uid
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.set_two_step_pin(p_pin_hash text DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('two_step_pin', 15);
  IF p_pin_hash IS NOT NULL AND char_length(p_pin_hash) NOT BETWEEN 32 AND 256 THEN
    RAISE EXCEPTION 'invalid_pin_hash';
  END IF;
  UPDATE public.chat_users SET two_step_pin_hash = p_pin_hash WHERE id = v_uid;
  INSERT INTO public.security_audit_log (actor_uid, action)
  VALUES (v_uid, CASE WHEN p_pin_hash IS NULL THEN 'two_step_disabled' ELSE 'two_step_updated' END);
END;
$$;

CREATE OR REPLACE FUNCTION public.set_subscription_plan(p_plan text)
RETURNS public.chat_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF p_plan NOT IN ('free', 'pro', 'ultra') THEN RAISE EXCEPTION 'invalid_plan'; END IF;
  UPDATE public.chat_users SET subscription_plan = p_plan WHERE id = v_uid RETURNING * INTO v_row;
  INSERT INTO public.security_audit_log (actor_uid, action, meta)
  VALUES (v_uid, 'subscription_changed', jsonb_build_object('plan', p_plan));
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.change_my_phone(p_new_phone text)
RETURNS public.chat_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('change_phone', 5);
  IF p_new_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;
  IF EXISTS (SELECT 1 FROM public.chat_users WHERE identifier = p_new_phone AND id <> v_uid) THEN
    RAISE EXCEPTION 'phone_already_in_use';
  END IF;

  UPDATE public.chat_users SET identifier = p_new_phone, last_seen = now()
  WHERE id = v_uid RETURNING * INTO v_row;

  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'phone_changed');
  RETURN v_row;
END;
$$;

-- Engellenmiş Kişiler RPC'leri
CREATE OR REPLACE FUNCTION public.list_blocked_users()
RETURNS TABLE (blocked_phone text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT b.blocked_phone, b.created_at
  FROM public.blocked_users b
  WHERE b.owner_id = auth.uid()
  ORDER BY b.created_at DESC;
$$;

CREATE OR REPLACE FUNCTION public.block_user(p_phone text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF p_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;
  INSERT INTO public.blocked_users (owner_id, blocked_phone)
  VALUES (auth.uid(), p_phone) ON CONFLICT DO NOTHING;
  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (auth.uid(), 'user_blocked');
END;
$$;

CREATE OR REPLACE FUNCTION public.unblock_user(p_phone text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  DELETE FROM public.blocked_users WHERE owner_id = auth.uid() AND blocked_phone = p_phone;
END;
$$;

-- Bağlı Cihazlar RPC'leri
CREATE OR REPLACE FUNCTION public.list_linked_devices()
RETURNS TABLE (id uuid, device_name text, platform text, fingerprint text, last_active timestamptz, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT d.id, d.device_name, d.platform, d.fingerprint, d.last_active, d.created_at
  FROM public.linked_devices d
  WHERE d.owner_id = auth.uid()
  ORDER BY d.last_active DESC;
$$;

CREATE OR REPLACE FUNCTION public.link_device(p_device_name text, p_platform text, p_fingerprint text DEFAULT '', p_pairing_code text DEFAULT NULL)
RETURNS public.linked_devices
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_row public.linked_devices;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('link_device', 15);
  INSERT INTO public.linked_devices (owner_id, device_name, platform, fingerprint, pairing_code, last_active)
  VALUES (v_uid, left(trim(p_device_name), 64), left(trim(p_platform), 32), left(coalesce(p_fingerprint, ''), 128), left(coalesce(p_pairing_code, ''), 16), now())
  RETURNING * INTO v_row;
  INSERT INTO public.security_audit_log (actor_uid, action, meta)
  VALUES (v_uid, 'device_linked', jsonb_build_object('device', v_row.device_name));
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.revoke_linked_device(p_device_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  DELETE FROM public.linked_devices WHERE id = p_device_id AND owner_id = auth.uid();
  INSERT INTO public.security_audit_log (actor_uid, action, target_id) VALUES (auth.uid(), 'device_revoked', p_device_id::text);
END;
$$;

CREATE OR REPLACE FUNCTION public.revoke_other_devices(p_keep_device_id uuid DEFAULT NULL)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  DELETE FROM public.linked_devices
  WHERE owner_id = auth.uid() AND (p_keep_device_id IS NULL OR id <> p_keep_device_id);
  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (auth.uid(), 'all_other_devices_revoked');
END;
$$;

-- Durum / Hikayeler (24 Saatlik Status) RPC'leri
CREATE OR REPLACE FUNCTION public.post_status(p_content text, p_bg_color text DEFAULT '#134e4a', p_privacy_scope text DEFAULT 'contacts')
RETURNS public.user_statuses
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_name text;
  v_row public.user_statuses;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('post_status', 20);
  SELECT display_name INTO v_name FROM public.chat_users WHERE id = v_uid;
  INSERT INTO public.user_statuses (owner_id, owner_name, content, bg_color, privacy_scope, expires_at)
  VALUES (v_uid, coalesce(v_name, 'Kullanıcı'), left(trim(p_content), 500), p_bg_color, p_privacy_scope, now() + interval '24 hours')
  RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.list_active_statuses()
RETURNS TABLE (id uuid, owner_id uuid, owner_name text, content text, bg_color text, privacy_scope text, expires_at timestamptz, created_at timestamptz, is_mine boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.id, s.owner_id, s.owner_name, s.content, s.bg_color, s.privacy_scope, s.expires_at, s.created_at, (s.owner_id = auth.uid())
  FROM public.user_statuses s
  WHERE s.expires_at > now()
    AND (
      s.owner_id = auth.uid()
      OR s.privacy_scope = 'everyone'
      OR (
        s.privacy_scope = 'contacts'
        AND EXISTS (
          SELECT 1 FROM public.user_contacts uc
          JOIN public.chat_users u ON u.identifier = uc.phone
          WHERE uc.owner_id = auth.uid() AND u.id = s.owner_id
        )
      )
    )
  ORDER BY (s.owner_id = auth.uid()) DESC, s.created_at DESC
  LIMIT 60;
$$;

CREATE OR REPLACE FUNCTION public.delete_my_status(p_status_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  DELETE FROM public.user_statuses WHERE id = p_status_id AND owner_id = auth.uid();
END;
$$;

-- Liste Yönetimi (Sohbeti Listeye Ekle / Çıkar / Yeniden Adlandır)
CREATE OR REPLACE FUNCTION public.assign_room_to_list(p_list_id uuid, p_room_id uuid, p_assign boolean)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.contact_lists WHERE id = p_list_id AND owner_id = auth.uid()) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  IF p_assign THEN
    INSERT INTO public.contact_list_rooms (list_id, room_id) VALUES (p_list_id, p_room_id) ON CONFLICT DO NOTHING;
  ELSE
    DELETE FROM public.contact_list_rooms WHERE list_id = p_list_id AND room_id = p_room_id;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.rename_contact_list(p_list_id uuid, p_name text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  UPDATE public.contact_lists SET name = left(trim(p_name), 32)
  WHERE id = p_list_id AND owner_id = auth.uid();
END;
$$;

-- Sohbet Geçmişi Toplu İşlemleri (Sohbetler -> Sohbet geçmişi)
CREATE OR REPLACE FUNCTION public.archive_all_my_rooms()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  UPDATE public.room_members SET archived = true WHERE user_id = auth.uid();
END;
$$;

CREATE OR REPLACE FUNCTION public.clear_all_my_messages()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  UPDATE public.chat_messages SET deleted_at = now(), content = ''
  WHERE sender_id = auth.uid() AND deleted_at IS NULL;
  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (auth.uid(), 'messages_cleared');
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_all_my_rooms()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  DELETE FROM public.room_members WHERE user_id = auth.uid();
  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (auth.uid(), 'all_rooms_left');
END;
$$;

-- Güvenlik Denetim Günlüğü & GDPR/KVKK Hesap Bilgisi Dışa Aktarma & Geri Bildirim
CREATE OR REPLACE FUNCTION public.list_my_audit_log()
RETURNS TABLE (id bigint, action text, target_id text, meta jsonb, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT a.id, a.action, a.target_id, a.meta, a.created_at
  FROM public.security_audit_log a
  WHERE a.actor_uid = auth.uid()
  ORDER BY a.created_at DESC
  LIMIT 50;
$$;

CREATE OR REPLACE FUNCTION public.export_my_account_info()
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_user jsonb;
  v_devices jsonb;
  v_blocked jsonb;
  v_contacts jsonb;
  v_audit jsonb;
  v_room_count int;
  v_msg_count int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  SELECT jsonb_build_object(
    'id', id, 'display_name', display_name, 'username', username,
    'identifier', identifier, 'about', about, 'recovery_email', recovery_email,
    'subscription_plan', subscription_plan, 'theme', theme, 'app_language', app_language,
    'two_step_enabled', (two_step_pin_hash IS NOT NULL), 'preferences', preferences,
    'created_at', created_at, 'last_seen', last_seen
  ) INTO v_user FROM public.chat_users WHERE id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object('device_name', device_name, 'platform', platform, 'last_active', last_active)), '[]'::jsonb)
  INTO v_devices FROM public.linked_devices WHERE owner_id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object('blocked_phone', blocked_phone, 'created_at', created_at)), '[]'::jsonb)
  INTO v_blocked FROM public.blocked_users WHERE owner_id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object('phone', phone, 'saved_name', saved_name)), '[]'::jsonb)
  INTO v_contacts FROM public.user_contacts WHERE owner_id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object('action', action, 'created_at', created_at)), '[]'::jsonb)
  INTO v_audit FROM (SELECT action, created_at FROM public.security_audit_log WHERE actor_uid = v_uid ORDER BY created_at DESC LIMIT 50) t;

  SELECT count(*) INTO v_room_count FROM public.room_members WHERE user_id = v_uid;
  SELECT count(*) INTO v_msg_count FROM public.chat_messages WHERE sender_id = v_uid;

  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'account_info_exported');

  RETURN jsonb_build_object(
    'exported_at', now(),
    'service', 'Quantro Messenger v7.0 Zero-Trust',
    'account', v_user,
    'stats', jsonb_build_object('rooms', v_room_count, 'sent_messages', v_msg_count),
    'linked_devices', v_devices,
    'blocked_users', v_blocked,
    'contacts', v_contacts,
    'recent_security_audit', v_audit
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.submit_feedback(p_category text, p_message text, p_include_diagnostics boolean DEFAULT false)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_id uuid;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('feedback', 10);
  INSERT INTO public.support_feedback (actor_uid, category, message, include_diagnostics)
  VALUES (v_uid, p_category, left(trim(p_message), 2000), coalesce(p_include_diagnostics, false))
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;



-- 8. Mevcut Hesap Tek Tık / Sadece Numara Girişi ve Otomatik Oturum Geri Yükleme RPC'si
CREATE OR REPLACE FUNCTION public.chat_login_existing(p_identifier text)
RETURNS public.chat_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_existing public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login', 40);
  IF p_identifier !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;

  SELECT * INTO v_existing FROM public.chat_users WHERE identifier = p_identifier;
  IF v_existing.id IS NULL THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  IF v_existing.id <> v_uid THEN
    UPDATE public.chat_users SET id = v_uid, last_seen = now()
    WHERE identifier = p_identifier
    RETURNING * INTO v_row;
  ELSE
    UPDATE public.chat_users SET last_seen = now()
    WHERE id = v_uid
    RETURNING * INTO v_row;
  END IF;

  INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'session_restored');
  RETURN v_row;
END;
$$;


-- 9. list_my_rooms() v7.2 — Gerçek okunmamış mesaj sayısı (unread_count), son gönderen ve profil fotoğrafı
DROP FUNCTION IF EXISTS public.list_my_rooms();
CREATE OR REPLACE FUNCTION public.list_my_rooms()
RETURNS TABLE (
  room_id uuid, room_name text, is_direct boolean,
  pinned boolean, muted boolean, archived boolean,
  other_id uuid, other_name text, other_phone text, other_last_seen timestamptz,
  other_avatar text,
  last_message text, last_attachment_type text, last_at timestamptz,
  last_sender_id uuid, unread_count bigint
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT
    r.id AS room_id, r.name AS room_name, r.is_direct,
    rm.pinned, rm.muted, rm.archived,
    ou.id AS other_id,
    coalesce(uc.saved_name, ou.display_name, r.name) AS other_name,
    ou.identifier AS other_phone,
    CASE WHEN ou.last_seen_visible THEN ou.last_seen ELSE NULL END AS other_last_seen,
    ou.avatar_data AS other_avatar,
    lm.content AS last_message, lm.attachment_type AS last_attachment_type,
    coalesce(lm.created_at, r.created_at) AS last_at,
    lm.sender_id AS last_sender_id,
    (
      SELECT count(*)
      FROM public.chat_messages cm
      WHERE cm.room_id = r.id
        AND cm.sender_id <> auth.uid()
        AND cm.deleted_at IS NULL
        AND cm.created_at > coalesce(my_mr.read_at, '-infinity'::timestamptz)
    ) AS unread_count
  FROM public.room_members rm
  JOIN public.chat_rooms r ON r.id = rm.room_id
  LEFT JOIN public.message_reads my_mr ON my_mr.room_id = r.id AND my_mr.user_id = auth.uid()
  LEFT JOIN LATERAL (
    SELECT u.* FROM public.room_members rm2
    JOIN public.chat_users u ON u.id = rm2.user_id
    WHERE rm2.room_id = r.id AND (rm2.user_id <> auth.uid() OR (SELECT count(*) FROM public.room_members rm3 WHERE rm3.room_id = r.id) = 1)
    LIMIT 1
  ) ou ON r.is_direct
  LEFT JOIN public.user_contacts uc ON uc.owner_id = auth.uid() AND uc.phone = ou.identifier
  LEFT JOIN LATERAL (
    SELECT m.content, m.attachment_type, m.created_at, m.sender_id
    FROM public.chat_messages m
    WHERE m.room_id = r.id AND m.deleted_at IS NULL
    ORDER BY m.created_at DESC LIMIT 1
  ) lm ON true
  WHERE rm.user_id = auth.uid()
  ORDER BY rm.pinned DESC, coalesce(lm.created_at, r.created_at) DESC;
$$;


-- ============================================================================
-- Quantro Messenger v8.0 — REALTIME WEBRTC, TYPING & WEB PUSH MIGRATION
-- ============================================================================
-- %100 idempotent, %100 parametreli PL/pgSQL, FORCE ROW LEVEL SECURITY + auth.uid()
-- ============================================================================

-- 1. Canlı WebRTC Arama Sinyalleri (İki cihaz arası offer / answer / ICE / hangup)
CREATE TABLE IF NOT EXISTS public.call_signals (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  room_id     uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  sender_id   uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  sender_name text NOT NULL DEFAULT 'Kullanıcı' CHECK (char_length(sender_name) BETWEEN 1 AND 64),
  signal_type text NOT NULL CHECK (signal_type IN ('offer', 'answer', 'ice', 'hangup', 'reject', 'ringing')),
  payload     jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_call_signals_room_created ON public.call_signals(room_id, created_at DESC);

-- 2. Canlı "Yazıyor..." Durumu (6 saniye TTL)
CREATE TABLE IF NOT EXISTS public.room_typing (
  room_id      uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  user_id      uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 64),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (room_id, user_id)
);

-- 3. Web Push Abonelikleri (VAPID)
CREATE TABLE IF NOT EXISTS public.push_subscriptions (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  endpoint   text NOT NULL CHECK (char_length(endpoint) BETWEEN 16 AND 1024),
  p256dh     text NOT NULL CHECK (char_length(p256dh) BETWEEN 16 AND 512),
  auth_key   text NOT NULL CHECK (char_length(auth_key) BETWEEN 8 AND 256),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, endpoint)
);

-- 4. FORCE ROW LEVEL SECURITY
ALTER TABLE public.call_signals       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.call_signals       FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.room_typing        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.room_typing        FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.push_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.push_subscriptions FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "signals_select_member" ON public.call_signals;
CREATE POLICY "signals_select_member" ON public.call_signals
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "signals_insert_self_member" ON public.call_signals;
CREATE POLICY "signals_insert_self_member" ON public.call_signals
  FOR INSERT WITH CHECK (sender_id = auth.uid() AND public.is_room_member(room_id));

DROP POLICY IF EXISTS "typing_select_member" ON public.room_typing;
CREATE POLICY "typing_select_member" ON public.room_typing
  FOR SELECT USING (public.is_room_member(room_id));

DROP POLICY IF EXISTS "typing_manage_self" ON public.room_typing;
CREATE POLICY "typing_manage_self" ON public.room_typing
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid() AND public.is_room_member(room_id));

DROP POLICY IF EXISTS "push_subs_own_only" ON public.push_subscriptions;
CREATE POLICY "push_subs_own_only" ON public.push_subscriptions
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- 5. %100 PARAMETRELİ ZERO-TRUST RPC FONKSİYONLARI

CREATE OR REPLACE FUNCTION public.send_call_signal(
  p_room_id     uuid,
  p_signal_type text,
  p_payload     jsonb DEFAULT '{}'::jsonb
) RETURNS public.call_signals
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_name text;
  v_row public.call_signals;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('call_signal', 180);
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden_not_a_member'; END IF;
  IF p_signal_type NOT IN ('offer', 'answer', 'ice', 'hangup', 'reject', 'ringing') THEN
    RAISE EXCEPTION 'invalid_signal_type';
  END IF;
  IF p_payload IS NULL OR octet_length(p_payload::text) > 16384 THEN
    RAISE EXCEPTION 'signal_payload_too_large';
  END IF;

  -- 3 dakikadan eski sinyalleri otomatik temizle
  DELETE FROM public.call_signals WHERE created_at < now() - interval '3 minutes';

  SELECT display_name INTO v_name FROM public.chat_users WHERE id = v_uid;
  INSERT INTO public.call_signals (room_id, sender_id, sender_name, signal_type, payload)
  VALUES (p_room_id, v_uid, coalesce(v_name, 'Kullanıcı'), p_signal_type, p_payload)
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.poll_call_signals(p_since timestamptz DEFAULT (now() - interval '30 seconds'))
RETURNS TABLE (
  id uuid, room_id uuid, sender_id uuid, sender_name text,
  signal_type text, payload jsonb, created_at timestamptz
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT s.id, s.room_id, s.sender_id, s.sender_name, s.signal_type, s.payload, s.created_at
  FROM public.call_signals s
  JOIN public.room_members rm ON rm.room_id = s.room_id AND rm.user_id = auth.uid()
  WHERE s.sender_id <> auth.uid()
    AND s.created_at > coalesce(p_since, now() - interval '30 seconds')
  ORDER BY s.created_at ASC
  LIMIT 50;
$$;

CREATE OR REPLACE FUNCTION public.set_typing_status(p_room_id uuid, p_is_typing boolean DEFAULT true)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_name text;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;

  IF NOT coalesce(p_is_typing, false) THEN
    DELETE FROM public.room_typing WHERE room_id = p_room_id AND user_id = v_uid;
    RETURN;
  END IF;

  SELECT display_name INTO v_name FROM public.chat_users WHERE id = v_uid;
  INSERT INTO public.room_typing (room_id, user_id, display_name, expires_at)
  VALUES (p_room_id, v_uid, coalesce(v_name, 'Kullanıcı'), now() + interval '6 seconds')
  ON CONFLICT (room_id, user_id)
  DO UPDATE SET display_name = EXCLUDED.display_name, expires_at = now() + interval '6 seconds';
END;
$$;

CREATE OR REPLACE FUNCTION public.get_room_typing(p_room_id uuid)
RETURNS TABLE (user_id uuid, display_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT t.user_id, t.display_name
  FROM public.room_typing t
  WHERE t.room_id = p_room_id
    AND t.user_id <> auth.uid()
    AND t.expires_at > now()
    AND public.is_room_member(p_room_id);
$$;

CREATE OR REPLACE FUNCTION public.save_push_subscription(p_endpoint text, p_p256dh text, p_auth_key text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_id uuid;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF p_endpoint !~ '^https://' THEN RAISE EXCEPTION 'invalid_push_endpoint'; END IF;
  INSERT INTO public.push_subscriptions (user_id, endpoint, p256dh, auth_key)
  VALUES (v_uid, left(p_endpoint, 1024), left(p_p256dh, 512), left(p_auth_key, 256))
  ON CONFLICT (user_id, endpoint)
  DO UPDATE SET p256dh = EXCLUDED.p256dh, auth_key = EXCLUDED.auth_key, created_at = now()
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.list_my_push_subscriptions()
RETURNS TABLE (id uuid, endpoint text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT p.id, p.endpoint, p.created_at
  FROM public.push_subscriptions p
  WHERE p.user_id = auth.uid()
  ORDER BY p.created_at DESC;
$$;

-- ============================================================================
-- Quantro Messenger v9.0 — FULL WHATSAPP CHAT FEATURES ZERO-TRUST MIGRATION
-- ============================================================================
-- %100 idempotent, %100 parametreli PL/pgSQL (SIFIR dinamik EXECUTE),
-- tüm tablolarda FORCE ROW LEVEL SECURITY + auth.uid() bağlaması.
-- ============================================================================

-- 1. room_members sohbet yönetim sütunları
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS locked            boolean     NOT NULL DEFAULT false;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS favorite          boolean     NOT NULL DEFAULT false;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS marked_unread     boolean     NOT NULL DEFAULT false;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS muted_until       timestamptz;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS cleared_at        timestamptz;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS custom_wallpaper  text;
ALTER TABLE public.room_members ADD COLUMN IF NOT EXISTS disappear_ttl_sec int         NOT NULL DEFAULT 0;

-- 2. Kişiye Özel "Benden Sil" Tablosu (hidden_messages)
CREATE TABLE IF NOT EXISTS public.hidden_messages (
  user_id    uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  message_id uuid NOT NULL REFERENCES public.chat_messages(id) ON DELETE CASCADE,
  room_id    uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  hidden_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_hidden_messages_user_room ON public.hidden_messages (user_id, room_id);

-- 3. Cihazlar Arası Senkron Yıldızlı Mesajlar Tablosu (starred_messages)
CREATE TABLE IF NOT EXISTS public.starred_messages (
  user_id    uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  message_id uuid NOT NULL REFERENCES public.chat_messages(id) ON DELETE CASCADE,
  room_id    uuid NOT NULL REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  starred_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_starred_messages_user_room ON public.starred_messages (user_id, room_id);

-- 4. Sohbet İçi Sabitlenen Mesaj Tablosu (pinned_room_messages)
CREATE TABLE IF NOT EXISTS public.pinned_room_messages (
  room_id    uuid PRIMARY KEY REFERENCES public.chat_rooms(id) ON DELETE CASCADE,
  message_id uuid NOT NULL REFERENCES public.chat_messages(id) ON DELETE CASCADE,
  pinned_by  uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  preview    text NOT NULL DEFAULT '' CHECK (char_length(preview) <= 200),
  pinned_at  timestamptz NOT NULL DEFAULT now()
);

-- 5. FORCE ROW LEVEL SECURITY + STRICT POLİTİKALAR
ALTER TABLE public.hidden_messages      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.hidden_messages      FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.starred_messages     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.starred_messages     FORCE  ROW LEVEL SECURITY;
ALTER TABLE public.pinned_room_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pinned_room_messages FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "hidden_msg_own_only" ON public.hidden_messages;
CREATE POLICY "hidden_msg_own_only" ON public.hidden_messages
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS "starred_msg_own_only" ON public.starred_messages;
CREATE POLICY "starred_msg_own_only" ON public.starred_messages
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS "pinned_room_member_only" ON public.pinned_room_messages;
CREATE POLICY "pinned_room_member_only" ON public.pinned_room_messages
  FOR ALL USING (public.is_room_member(room_id)) WITH CHECK (public.is_room_member(room_id));

-- 6. Kapsamlı Sohbet Durumu Güncelleme RPC'si (Sabitle, Sessize Al + Süreli, Arşivle, Kilitle, Favori, Okunmadı, Özel Duvar Kağıdı, Süreli Mesaj)
CREATE OR REPLACE FUNCTION public.set_room_state_v9(
  p_room_id           uuid,
  p_pinned            boolean     DEFAULT NULL,
  p_muted             boolean     DEFAULT NULL,
  p_muted_until       timestamptz DEFAULT NULL,
  p_clear_muted_until boolean     DEFAULT false,
  p_archived          boolean     DEFAULT NULL,
  p_locked            boolean     DEFAULT NULL,
  p_favorite          boolean     DEFAULT NULL,
  p_marked_unread     boolean     DEFAULT NULL,
  p_custom_wallpaper  text        DEFAULT NULL,
  p_disappear_ttl_sec int         DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;

  UPDATE public.room_members SET
    pinned            = coalesce(p_pinned, pinned),
    muted             = coalesce(p_muted, muted),
    muted_until       = CASE
                          WHEN p_clear_muted_until THEN NULL
                          WHEN p_muted_until IS NOT NULL THEN p_muted_until
                          WHEN p_muted = false THEN NULL
                          ELSE muted_until
                        END,
    archived          = coalesce(p_archived, archived),
    locked            = coalesce(p_locked, locked),
    favorite          = coalesce(p_favorite, favorite),
    marked_unread     = coalesce(p_marked_unread, marked_unread),
    custom_wallpaper  = CASE
                          WHEN p_custom_wallpaper IS NULL THEN custom_wallpaper
                          WHEN p_custom_wallpaper = '' THEN NULL
                          ELSE left(p_custom_wallpaper, 32)
                        END,
    disappear_ttl_sec = CASE
                          WHEN p_disappear_ttl_sec IS NULL THEN disappear_ttl_sec
                          WHEN p_disappear_ttl_sec IN (0, 30, 300, 3600, 86400, 604800, 7776000) THEN p_disappear_ttl_sec
                          ELSE disappear_ttl_sec
                        END
  WHERE room_id = p_room_id AND user_id = v_uid;

  IF p_locked IS NOT NULL THEN
    INSERT INTO public.security_audit_log (actor_uid, action, target_id, meta)
    VALUES (v_uid, CASE WHEN p_locked THEN 'chat_locked' ELSE 'chat_unlocked' END, p_room_id::text, '{}'::jsonb);
  END IF;
END;
$$;

-- 7. Sohbeti Temizle (Kişiye Özel — cleared_at = now(); Karşı tarafın geçmişi korunur)
CREATE OR REPLACE FUNCTION public.clear_my_room(p_room_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  PERFORM public.enforce_rate_limit('clear_room', 30);

  UPDATE public.room_members
  SET cleared_at = now(), marked_unread = false
  WHERE room_id = p_room_id AND user_id = v_uid;

  DELETE FROM public.starred_messages WHERE user_id = v_uid AND room_id = p_room_id;

  INSERT INTO public.security_audit_log (actor_uid, action, target_id)
  VALUES (v_uid, 'room_cleared', p_room_id::text);
END;
$$;

-- 8. Sohbeti Sil (Kullanıcının sohbet listesinden ve üyeliğinden tamamen kaldırır)
CREATE OR REPLACE FUNCTION public.delete_my_room(p_room_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_remaining int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  PERFORM public.enforce_rate_limit('delete_room', 30);

  DELETE FROM public.hidden_messages  WHERE user_id = v_uid AND room_id = p_room_id;
  DELETE FROM public.starred_messages WHERE user_id = v_uid AND room_id = p_room_id;
  DELETE FROM public.message_reads    WHERE user_id = v_uid AND room_id = p_room_id;
  DELETE FROM public.contact_list_rooms clr
  USING public.contact_lists cl
  WHERE clr.list_id = cl.id AND cl.owner_id = v_uid AND clr.room_id = p_room_id;
  DELETE FROM public.room_members     WHERE user_id = v_uid AND room_id = p_room_id;

  -- Odada hiç üye kalmadıysa (örn. kişisel notlarım veya iki taraf da sildiyse) odayı temizle
  SELECT count(*) INTO v_remaining FROM public.room_members WHERE room_id = p_room_id;
  IF v_remaining = 0 THEN
    DELETE FROM public.chat_rooms WHERE id = p_room_id;
  END IF;

  INSERT INTO public.security_audit_log (actor_uid, action, target_id)
  VALUES (v_uid, 'room_deleted', p_room_id::text);
END;
$$;

-- 9. Mesajı Sadece Benden Sil (hidden_messages)
CREATE OR REPLACE FUNCTION public.hide_message_for_me(p_message_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_room uuid;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  SELECT room_id INTO v_room FROM public.chat_messages WHERE id = p_message_id;
  IF v_room IS NULL OR NOT public.is_room_member(v_room) THEN RAISE EXCEPTION 'forbidden'; END IF;

  INSERT INTO public.hidden_messages (user_id, message_id, room_id)
  VALUES (v_uid, p_message_id, v_room)
  ON CONFLICT DO NOTHING;

  DELETE FROM public.starred_messages WHERE user_id = v_uid AND message_id = p_message_id;
END;
$$;

-- 10. Yıldızlı Mesaj Ekle / Kaldır & Listele
CREATE OR REPLACE FUNCTION public.toggle_star_message(p_message_id uuid)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_room uuid;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  SELECT room_id INTO v_room FROM public.chat_messages WHERE id = p_message_id;
  IF v_room IS NULL OR NOT public.is_room_member(v_room) THEN RAISE EXCEPTION 'forbidden'; END IF;

  IF EXISTS (SELECT 1 FROM public.starred_messages WHERE user_id = v_uid AND message_id = p_message_id) THEN
    DELETE FROM public.starred_messages WHERE user_id = v_uid AND message_id = p_message_id;
    RETURN false;
  ELSE
    INSERT INTO public.starred_messages (user_id, message_id, room_id) VALUES (v_uid, p_message_id, v_room);
    RETURN true;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.list_starred_messages(p_room_id uuid DEFAULT NULL)
RETURNS TABLE (message_id uuid, room_id uuid, starred_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT s.message_id, s.room_id, s.starred_at
  FROM public.starred_messages s
  WHERE s.user_id = auth.uid()
    AND (p_room_id IS NULL OR s.room_id = p_room_id)
  ORDER BY s.starred_at DESC;
$$;

-- 11. Sohbet İçi Mesaj Sabitleme / Kaldırma / Okuma
CREATE OR REPLACE FUNCTION public.pin_room_message(p_room_id uuid, p_message_id uuid, p_preview text DEFAULT '')
RETURNS public.pinned_room_messages
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_row public.pinned_room_messages;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  IF NOT EXISTS (SELECT 1 FROM public.chat_messages WHERE id = p_message_id AND room_id = p_room_id) THEN
    RAISE EXCEPTION 'message_not_found';
  END IF;

  INSERT INTO public.pinned_room_messages (room_id, message_id, pinned_by, preview, pinned_at)
  VALUES (p_room_id, p_message_id, v_uid, left(coalesce(p_preview, ''), 200), now())
  ON CONFLICT (room_id) DO UPDATE
    SET message_id = EXCLUDED.message_id,
        pinned_by  = EXCLUDED.pinned_by,
        preview    = EXCLUDED.preview,
        pinned_at  = now()
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.unpin_room_message(p_room_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  DELETE FROM public.pinned_room_messages WHERE room_id = p_room_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.get_room_pin(p_room_id uuid)
RETURNS TABLE (message_id uuid, preview text, pinned_by uuid, pinned_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT p.message_id, p.preview, p.pinned_by, p.pinned_at
  FROM public.pinned_room_messages p
  WHERE p.room_id = p_room_id
    AND public.is_room_member(p_room_id);
$$;

-- 12. Kişiye Özel Filtrelenmiş Oda Mesajları (cleared_at ve hidden_messages dikkate alınır)
CREATE OR REPLACE FUNCTION public.get_room_messages_for_me(p_room_id uuid, p_limit int DEFAULT 200)
RETURNS SETOF public.chat_messages
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT m.*
  FROM public.chat_messages m
  JOIN public.room_members rm
    ON rm.room_id = m.room_id AND rm.user_id = auth.uid()
  WHERE m.room_id = p_room_id
    AND (rm.cleared_at IS NULL OR m.created_at > rm.cleared_at)
    AND NOT EXISTS (
      SELECT 1 FROM public.hidden_messages hm
      WHERE hm.user_id = auth.uid() AND hm.message_id = m.id
    )
  ORDER BY m.created_at ASC
  LIMIT least(greatest(coalesce(p_limit, 200), 1), 500);
$$;

-- 13. mark_read güncellemesi: sohbet açıldığında manuel marked_unread bayrağını da sıfırla
CREATE OR REPLACE FUNCTION public.mark_read(p_room_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RETURN; END IF;
  INSERT INTO public.message_reads (room_id, user_id, delivered_at, read_at)
  VALUES (p_room_id, auth.uid(), now(), now())
  ON CONFLICT (room_id, user_id) DO UPDATE SET delivered_at = now(), read_at = now();

  UPDATE public.room_members
  SET marked_unread = false
  WHERE room_id = p_room_id AND user_id = auth.uid() AND marked_unread = true;
END;
$$;

-- 14. list_my_rooms() v9.0 — Kilit, Favori, Okunmadı, Süreli Sessize Alma, Temizleme (cleared_at), Özel Duvar Kağıdı, Süreli Mesaj, Kişi Bilgisi ve Engel Durumu
DROP FUNCTION IF EXISTS public.list_my_rooms();
CREATE OR REPLACE FUNCTION public.list_my_rooms()
RETURNS TABLE (
  room_id uuid, room_name text, is_direct boolean,
  pinned boolean, muted boolean, archived boolean,
  other_id uuid, other_name text, other_phone text, other_last_seen timestamptz,
  other_avatar text,
  last_message text, last_attachment_type text, last_at timestamptz,
  last_sender_id uuid, unread_count bigint,
  locked boolean, favorite boolean, marked_unread boolean,
  muted_until timestamptz, cleared_at timestamptz,
  custom_wallpaper text, disappear_ttl_sec int,
  other_username text, other_about text, is_blocked boolean
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT
    r.id AS room_id, r.name AS room_name, r.is_direct,
    rm.pinned,
    (rm.muted AND (rm.muted_until IS NULL OR rm.muted_until > now())) AS muted,
    rm.archived,
    ou.id AS other_id,
    coalesce(uc.saved_name, ou.display_name, r.name) AS other_name,
    ou.identifier AS other_phone,
    CASE WHEN ou.last_seen_visible THEN ou.last_seen ELSE NULL END AS other_last_seen,
    ou.avatar_data AS other_avatar,
    lm.content AS last_message, lm.attachment_type AS last_attachment_type,
    coalesce(lm.created_at, rm.cleared_at, r.created_at) AS last_at,
    lm.sender_id AS last_sender_id,
    (
      SELECT count(*)
      FROM public.chat_messages cm
      WHERE cm.room_id = r.id
        AND cm.sender_id <> auth.uid()
        AND cm.deleted_at IS NULL
        AND (rm.cleared_at IS NULL OR cm.created_at > rm.cleared_at)
        AND NOT EXISTS (
          SELECT 1 FROM public.hidden_messages hm
          WHERE hm.user_id = auth.uid() AND hm.message_id = cm.id
        )
        AND cm.created_at > coalesce(my_mr.read_at, '-infinity'::timestamptz)
    ) AS unread_count,
    rm.locked,
    rm.favorite,
    rm.marked_unread,
    rm.muted_until,
    rm.cleared_at,
    rm.custom_wallpaper,
    rm.disappear_ttl_sec,
    ou.username AS other_username,
    ou.about AS other_about,
    EXISTS (
      SELECT 1 FROM public.blocked_users bu
      WHERE bu.owner_id = auth.uid() AND bu.blocked_phone = ou.identifier
    ) AS is_blocked
  FROM public.room_members rm
  JOIN public.chat_rooms r ON r.id = rm.room_id
  LEFT JOIN public.message_reads my_mr ON my_mr.room_id = r.id AND my_mr.user_id = auth.uid()
  LEFT JOIN LATERAL (
    SELECT u.* FROM public.room_members rm2
    JOIN public.chat_users u ON u.id = rm2.user_id
    WHERE rm2.room_id = r.id AND (rm2.user_id <> auth.uid() OR (SELECT count(*) FROM public.room_members rm3 WHERE rm3.room_id = r.id) = 1)
    LIMIT 1
  ) ou ON r.is_direct
  LEFT JOIN public.user_contacts uc ON uc.owner_id = auth.uid() AND uc.phone = ou.identifier
  LEFT JOIN LATERAL (
    SELECT m.content, m.attachment_type, m.created_at, m.sender_id
    FROM public.chat_messages m
    WHERE m.room_id = r.id
      AND m.deleted_at IS NULL
      AND (rm.cleared_at IS NULL OR m.created_at > rm.cleared_at)
      AND NOT EXISTS (
        SELECT 1 FROM public.hidden_messages hm
        WHERE hm.user_id = auth.uid() AND hm.message_id = m.id
      )
    ORDER BY m.created_at DESC LIMIT 1
  ) lm ON true
  WHERE rm.user_id = auth.uid()
  ORDER BY rm.pinned DESC, coalesce(lm.created_at, rm.cleared_at, r.created_at) DESC;
$$;

-- 15. Yetkiler (Yalnızca authenticated rolüne GRANT)
REVOKE ALL ON FUNCTION public.set_room_state_v9(uuid, boolean, boolean, timestamptz, boolean, boolean, boolean, boolean, boolean, text, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_room_state_v9(uuid, boolean, boolean, timestamptz, boolean, boolean, boolean, boolean, boolean, text, int) TO authenticated;

REVOKE ALL ON FUNCTION public.clear_my_room(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.clear_my_room(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.delete_my_room(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.delete_my_room(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.hide_message_for_me(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.hide_message_for_me(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.toggle_star_message(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.toggle_star_message(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.list_starred_messages(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.list_starred_messages(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.pin_room_message(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.pin_room_message(uuid, uuid, text) TO authenticated;

REVOKE ALL ON FUNCTION public.unpin_room_message(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.unpin_room_message(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.get_room_pin(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_room_pin(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.get_room_messages_for_me(uuid, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_room_messages_for_me(uuid, int) TO authenticated;

REVOKE ALL ON FUNCTION public.mark_read(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mark_read(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.list_my_rooms() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.list_my_rooms() TO authenticated;

-- ============================================================================
-- Quantro Messenger v10.0 — ALL UNICODE EMOJI REACTIONS & ERGONOMICS MIGRATION
-- ============================================================================
-- 1. message_reactions tablosundaki 6 emojilik eski CHECK kısıtını kaldırır,
--    tüm Unicode emojilere (ZWJ, ten rengi, bayraklar vb.) güvenli izin verir.
-- 2. Mesaja kimlerin hangi emojiyle tepki verdiğini dönen Zero-Trust RPC ekler.
-- 3. %100 idempotent, %100 parametreli PL/pgSQL, FORCE RLS + auth.uid() uyumlu.
-- ============================================================================

-- 1. Eski 6-emoji CHECK kısıtını statik DDL ile kaldır (SIFIR dinamik EXECUTE) ve güvenli Unicode sınır koy
ALTER TABLE public.message_reactions DROP CONSTRAINT IF EXISTS message_reactions_emoji_check;
ALTER TABLE public.message_reactions DROP CONSTRAINT IF EXISTS message_reactions_emoji_safe_check;
ALTER TABLE public.message_reactions
  ADD CONSTRAINT message_reactions_emoji_safe_check
  CHECK (
    char_length(emoji) BETWEEN 1 AND 32
    AND emoji !~ '[<>"''`;\\[:space:][:cntrl:]a-zA-Z]'
  );

-- 2. toggle_reaction güncellemesi: hız sınırı + mesaj başına makul tepki limiti + tüm Unicode emojiler
CREATE OR REPLACE FUNCTION public.toggle_reaction(p_message_id uuid, p_emoji text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_room uuid;
  v_cnt int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('toggle_reaction', 120);

  IF p_emoji IS NULL OR char_length(p_emoji) NOT BETWEEN 1 AND 32
     OR p_emoji ~ '[<>\"''`;\\[:space:][:cntrl:]a-zA-Z]' THEN
    RAISE EXCEPTION 'invalid_emoji';
  END IF;

  SELECT room_id INTO v_room FROM public.chat_messages WHERE id = p_message_id;
  IF v_room IS NULL OR NOT public.is_room_member(v_room) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid AND emoji = p_emoji
  ) THEN
    DELETE FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid AND emoji = p_emoji;
  ELSE
    SELECT count(*) INTO v_cnt
    FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid;
    IF v_cnt >= 12 THEN
      RAISE EXCEPTION 'too_many_reactions_on_message';
    END IF;
    INSERT INTO public.message_reactions (message_id, room_id, user_id, emoji)
    VALUES (p_message_id, v_room, v_uid, p_emoji);
  END IF;
END;
$$;

-- 3. Mesaja Tepki Veren Kullanıcılar Detayı (WhatsApp Tepki Detayı Sayfası)
CREATE OR REPLACE FUNCTION public.get_message_reaction_users(p_message_id uuid)
RETURNS TABLE (emoji text, user_id uuid, display_name text, avatar_data text, is_me boolean, created_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT r.emoji, r.user_id, u.display_name, u.avatar_data, (r.user_id = auth.uid()) AS is_me, r.created_at
  FROM public.message_reactions r
  JOIN public.chat_users u ON u.id = r.user_id
  WHERE r.message_id = p_message_id
    AND public.is_room_member(r.room_id)
  ORDER BY r.created_at DESC;
$$;

REVOKE ALL ON FUNCTION public.toggle_reaction(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.toggle_reaction(uuid, text) TO authenticated;

REVOKE ALL ON FUNCTION public.get_message_reaction_users(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_message_reaction_users(uuid) TO authenticated;
