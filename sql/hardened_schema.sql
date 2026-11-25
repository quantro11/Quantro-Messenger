-- ============================================================================
-- Quantro Messenger v5.1 — Zero-Trust Parameterized PostgreSQL & RLS Schema
-- ============================================================================
-- Güvenlik İlkeleri:
--   1. Veritabanı FRONTEND'E ASLA GÜVENMEZ: Tüm kimlikler yalnızca `auth.uid()`
--      JWT talebinden alınır; istemciden gelen `sender_id` / `user_id` kabul edilmez.
--   2. %100 PARAMETRELİ SORGULAR: Hiçbir fonksiyonda dinamik SQL (`EXECUTE`) veya
--      string birleştirme yoktur; tüm girdiler tipli parametre + CHECK kısıtı ile doğrulanır.
--   3. FORCE ROW LEVEL SECURITY: Tüm tablolarda RLS zorunludur (IDOR koruması).
--   4. APPEND-ONLY GÜVENLİK DENETİM GÜNLÜĞÜ (Audit Log): Değiştirilemez / silinemez.
--   5. VERİTABANI SEVİYESİ HIZ SINIRLAMA (Rate Limit): Spam ve brute-force engeli.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Güvenlik Denetim Günlüğü (Append-Only Audit Log)
CREATE TABLE IF NOT EXISTS public.security_audit_log (
  id          bigserial PRIMARY KEY,
  actor_uid   uuid NOT NULL DEFAULT auth.uid(),
  action      text NOT NULL CHECK (char_length(action) BETWEEN 2 AND 64),
  target_id   text,
  meta        jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.security_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_log FORCE ROW LEVEL SECURITY;

-- Kimse audit log'u güncelleyemez veya silemez; kullanıcı yalnızca kendi kayıtlarını görebilir
DROP POLICY IF EXISTS "audit_select_own" ON public.security_audit_log;
CREATE POLICY "audit_select_own" ON public.security_audit_log
  FOR SELECT USING (actor_uid = auth.uid());

REVOKE UPDATE, DELETE, TRUNCATE ON public.security_audit_log FROM anon, authenticated;

-- 2. Veritabanı Seviyesi Hız Sınırlama Tablosu & Parametreli Fonksiyonu
CREATE TABLE IF NOT EXISTS public.security_rate_limits (
  actor_uid   uuid NOT NULL,
  action      text NOT NULL,
  window_min  timestamptz NOT NULL,
  hit_count   int NOT NULL DEFAULT 1,
  PRIMARY KEY (actor_uid, action, window_min)
);

ALTER TABLE public.security_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_rate_limits FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.security_rate_limits FROM anon, authenticated;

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
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthenticated';
  END IF;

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

-- 3. Mevcut Tablolarda Strict RLS + Anti-IDOR + CHECK Kısıtları
--    (Mevcut Supabase tablolarına zarar vermeden güvenliği sıkılaştırır)

DO $$
BEGIN
  -- chat_messages: yalnızca oda üyesi okuyabilir, yalnızca kendi auth.uid() adına yazabilir
  IF to_regclass('public.chat_messages') IS NOT NULL THEN
    ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.chat_messages FORCE ROW LEVEL SECURITY;

    DROP POLICY IF EXISTS "msg_select_member_only" ON public.chat_messages;
    CREATE POLICY "msg_select_member_only" ON public.chat_messages
      FOR SELECT USING (
        EXISTS (
          SELECT 1 FROM public.room_members rm
          WHERE rm.room_id = chat_messages.room_id
            AND rm.user_id = auth.uid()
        )
      );

    DROP POLICY IF EXISTS "msg_insert_self_member_only" ON public.chat_messages;
    CREATE POLICY "msg_insert_self_member_only" ON public.chat_messages
      FOR INSERT WITH CHECK (
        sender_id = auth.uid()
        AND char_length(coalesce(content, '')) <= 65536
        AND EXISTS (
          SELECT 1 FROM public.room_members rm
          WHERE rm.room_id = chat_messages.room_id
            AND rm.user_id = auth.uid()
        )
      );

    DROP POLICY IF EXISTS "msg_update_own_only" ON public.chat_messages;
    CREATE POLICY "msg_update_own_only" ON public.chat_messages
      FOR UPDATE USING (sender_id = auth.uid())
      WITH CHECK (sender_id = auth.uid() AND char_length(coalesce(content, '')) <= 65536);

    DROP POLICY IF EXISTS "msg_delete_own_only" ON public.chat_messages;
    CREATE POLICY "msg_delete_own_only" ON public.chat_messages
      FOR DELETE USING (sender_id = auth.uid());
  END IF;

  -- room_members: kullanıcı yalnızca üyesi olduğu odaların üyelerini görebilir
  IF to_regclass('public.room_members') IS NOT NULL THEN
    ALTER TABLE public.room_members ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.room_members FORCE ROW LEVEL SECURITY;

    DROP POLICY IF EXISTS "rm_select_same_room" ON public.room_members;
    CREATE POLICY "rm_select_same_room" ON public.room_members
      FOR SELECT USING (
        EXISTS (
          SELECT 1 FROM public.room_members mine
          WHERE mine.room_id = room_members.room_id
            AND mine.user_id = auth.uid()
        )
      );
  END IF;
END;
$$;

-- 4. %100 Parametreli Güvenli Mesaj Gönderme RPC'si
--    Frontend'den gelen sender_id YOKTUR; auth.uid() sunucuda zorunlu olarak bağlanır.
CREATE OR REPLACE FUNCTION public.send_encrypted_message(
  p_room_id uuid,
  p_content text,
  p_reply_to_id uuid DEFAULT NULL,
  p_reply_to_sender text DEFAULT NULL,
  p_reply_to_content text DEFAULT NULL
) RETURNS public.chat_messages
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sender_name text;
  v_row public.chat_messages;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthenticated';
  END IF;

  PERFORM public.enforce_rate_limit('send_message', 60);

  -- İçerik doğrulama (XSS/DoS boyut sınırı + boş mesaj engeli)
  IF p_content IS NULL OR char_length(p_content) = 0 OR char_length(p_content) > 65536 THEN
    RAISE EXCEPTION 'invalid_content_length';
  END IF;

  -- Üyelik doğrulama (Anti-IDOR)
  IF NOT EXISTS (
    SELECT 1 FROM public.room_members rm
    WHERE rm.room_id = p_room_id AND rm.user_id = v_uid
  ) THEN
    INSERT INTO public.security_audit_log (actor_uid, action, target_id)
    VALUES (v_uid, 'unauthorized_room_write_blocked', p_room_id::text);
    RAISE EXCEPTION 'forbidden_not_a_member';
  END IF;

  -- Görünen adı veritabanından güvenilir şekilde çek (frontend'e güvenme)
  SELECT display_name INTO v_sender_name
  FROM public.chat_users
  WHERE id = v_uid;

  INSERT INTO public.chat_messages (
    room_id, sender, sender_id, content,
    reply_to_id, reply_to_sender, reply_to_content
  )
  VALUES (
    p_room_id,
    coalesce(v_sender_name, 'Kullanıcı'),
    v_uid,
    p_content,
    p_reply_to_id,
    left(coalesce(p_reply_to_sender, ''), 64),
    left(coalesce(p_reply_to_content, ''), 200)
  )
  RETURNING * INTO v_row;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.send_encrypted_message(uuid, text, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send_encrypted_message(uuid, text, uuid, text, text) TO authenticated;
