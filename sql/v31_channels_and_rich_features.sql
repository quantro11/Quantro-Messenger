-- ============================================================================
-- Quantro Messenger v31.0 — Broadcast Channels (Telegram / WhatsApp Channels)
-- 100% Parameterized PL/pgSQL · FORCE ROW LEVEL SECURITY · auth.uid() bound
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.broadcast_channels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  handle TEXT NOT NULL UNIQUE CHECK (handle ~ '^[a-z0-9_]{3,32}$'),
  title TEXT NOT NULL CHECK (char_length(trim(title)) BETWEEN 2 AND 60),
  description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 300),
  is_public BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.channel_subscribers (
  channel_id UUID NOT NULL REFERENCES public.broadcast_channels(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  subscribed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.channel_posts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  channel_id UUID NOT NULL REFERENCES public.broadcast_channels(id) ON DELETE CASCADE,
  author_id UUID NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  content TEXT NOT NULL CHECK (char_length(trim(content)) BETWEEN 1 AND 2000),
  reactions JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_channel_posts_channel_created
  ON public.channel_posts (channel_id, created_at DESC);

ALTER TABLE public.broadcast_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.broadcast_channels FORCE ROW LEVEL SECURITY;
ALTER TABLE public.channel_subscribers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.channel_subscribers FORCE ROW LEVEL SECURITY;
ALTER TABLE public.channel_posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.channel_posts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS bc_select_visible ON public.broadcast_channels;
CREATE POLICY bc_select_visible ON public.broadcast_channels
  FOR SELECT TO authenticated
  USING (is_public = TRUE OR owner_id = auth.uid());

DROP POLICY IF EXISTS bc_insert_owner ON public.broadcast_channels;
CREATE POLICY bc_insert_owner ON public.broadcast_channels
  FOR INSERT TO authenticated
  WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS cs_select_own ON public.channel_subscribers;
CREATE POLICY cs_select_own ON public.channel_subscribers
  FOR SELECT TO authenticated
  USING (user_id = auth.uid());

DROP POLICY IF EXISTS cs_modify_own ON public.channel_subscribers;
CREATE POLICY cs_modify_own ON public.channel_subscribers
  FOR ALL TO authenticated
  USING (user_id = auth.uid())
  WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS cp_select_visible ON public.channel_posts;
CREATE POLICY cp_select_visible ON public.channel_posts
  FOR SELECT TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.broadcast_channels c
      WHERE c.id = channel_id AND (c.is_public = TRUE OR c.owner_id = auth.uid())
    )
  );

REVOKE ALL ON TABLE public.broadcast_channels, public.channel_subscribers, public.channel_posts FROM PUBLIC, anon;
GRANT SELECT, INSERT ON TABLE public.broadcast_channels TO authenticated;
GRANT SELECT, INSERT, DELETE ON TABLE public.channel_subscribers TO authenticated;
GRANT SELECT, INSERT ON TABLE public.channel_posts TO authenticated;

CREATE OR REPLACE FUNCTION public.create_broadcast_channel(
  p_handle TEXT,
  p_title TEXT,
  p_description TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_handle TEXT := lower(trim(COALESCE(p_handle, '')));
  v_id UUID;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'Authentication required'; END IF;
  IF v_handle !~ '^[a-z0-9_]{3,32}$' THEN RAISE EXCEPTION 'Geçersiz kanal adresi (3-32 küçük harf/rakam)'; END IF;
  IF char_length(trim(COALESCE(p_title, ''))) < 2 THEN RAISE EXCEPTION 'Kanal başlığı en az 2 karakter olmalıdır'; END IF;

  INSERT INTO public.broadcast_channels (owner_id, handle, title, description, is_public)
  VALUES (v_uid, v_handle, trim(p_title), left(trim(COALESCE(p_description, '')), 300), TRUE)
  RETURNING id INTO v_id;

  INSERT INTO public.channel_subscribers (channel_id, user_id)
  VALUES (v_id, v_uid)
  ON CONFLICT DO NOTHING;

  RETURN jsonb_build_object('id', v_id, 'handle', v_handle, 'title', trim(p_title));
END;
$$;

CREATE OR REPLACE FUNCTION public.list_broadcast_channels(p_query TEXT DEFAULT '')
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_q TEXT := lower(trim(COALESCE(p_query, '')));
  v_rows JSONB;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'Authentication required'; END IF;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb) INTO v_rows
  FROM (
    SELECT jsonb_build_object(
      'id', c.id,
      'handle', c.handle,
      'title', c.title,
      'description', c.description,
      'is_owner', (c.owner_id = v_uid),
      'subscribed', EXISTS (SELECT 1 FROM public.channel_subscribers s WHERE s.channel_id = c.id AND s.user_id = v_uid),
      'subscriber_count', (SELECT COUNT(*) FROM public.channel_subscribers s WHERE s.channel_id = c.id),
      'created_at', c.created_at
    ) AS row_obj
    FROM public.broadcast_channels c
    WHERE (c.is_public = TRUE OR c.owner_id = v_uid)
      AND (v_q = '' OR lower(c.handle) LIKE '%' || v_q || '%' OR lower(c.title) LIKE '%' || v_q || '%')
    ORDER BY c.created_at DESC
    LIMIT 40
  ) sub;

  RETURN v_rows;
END;
$$;

CREATE OR REPLACE FUNCTION public.toggle_channel_subscription(p_channel_id UUID, p_subscribe BOOLEAN)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'Authentication required'; END IF;
  IF COALESCE(p_subscribe, TRUE) THEN
    INSERT INTO public.channel_subscribers (channel_id, user_id)
    VALUES (p_channel_id, v_uid)
    ON CONFLICT DO NOTHING;
  ELSE
    DELETE FROM public.channel_subscribers
    WHERE channel_id = p_channel_id AND user_id = v_uid;
  END IF;
  RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_channel_post(p_channel_id UUID, p_content TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_owner UUID;
  v_id UUID;
  v_ts TIMESTAMPTZ := now();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'Authentication required'; END IF;
  SELECT owner_id INTO v_owner FROM public.broadcast_channels WHERE id = p_channel_id;
  IF v_owner IS NULL OR v_owner <> v_uid THEN
    RAISE EXCEPTION 'Yalnızca kanal sahibi yayın paylaşabilir';
  END IF;
  IF char_length(trim(COALESCE(p_content, ''))) < 1 OR char_length(p_content) > 2000 THEN
    RAISE EXCEPTION 'Yayın metni 1-2000 karakter olmalıdır';
  END IF;

  INSERT INTO public.channel_posts (channel_id, author_id, content, created_at)
  VALUES (p_channel_id, v_uid, trim(p_content), v_ts)
  RETURNING id INTO v_id;

  RETURN jsonb_build_object('id', v_id, 'channel_id', p_channel_id, 'content', trim(p_content), 'created_at', v_ts);
END;
$$;

CREATE OR REPLACE FUNCTION public.list_channel_posts(p_channel_id UUID)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_rows JSONB;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'Authentication required'; END IF;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb) INTO v_rows
  FROM (
    SELECT jsonb_build_object(
      'id', p.id,
      'content', p.content,
      'reactions', p.reactions,
      'created_at', p.created_at
    ) AS row_obj
    FROM public.channel_posts p
    JOIN public.broadcast_channels c ON c.id = p.channel_id
    WHERE p.channel_id = p_channel_id
      AND (c.is_public = TRUE OR c.owner_id = v_uid)
    ORDER BY p.created_at DESC
    LIMIT 50
  ) sub;

  RETURN v_rows;
END;
$$;

REVOKE ALL ON FUNCTION public.create_broadcast_channel(TEXT, TEXT, TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.list_broadcast_channels(TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.toggle_channel_subscription(UUID, BOOLEAN) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.publish_channel_post(UUID, TEXT) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.list_channel_posts(UUID) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.create_broadcast_channel(TEXT, TEXT, TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.list_broadcast_channels(TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.toggle_channel_subscription(UUID, BOOLEAN) TO authenticated;
GRANT EXECUTE ON FUNCTION public.publish_channel_post(UUID, TEXT) TO authenticated;
GRANT EXECUTE ON FUNCTION public.list_channel_posts(UUID) TO authenticated;
