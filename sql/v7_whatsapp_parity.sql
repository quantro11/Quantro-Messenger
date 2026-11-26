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
