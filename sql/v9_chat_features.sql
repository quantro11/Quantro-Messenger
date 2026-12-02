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
