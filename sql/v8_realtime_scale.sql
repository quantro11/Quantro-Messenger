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
