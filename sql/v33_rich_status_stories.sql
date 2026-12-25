-- Quantro Messenger v33: Rich Status Stories (Photo, Voice, Font) + Real Status Views & Viewers List
-- Idempotent, 100% parameterized, FORCE ROW LEVEL SECURITY, zero dynamic SQL.

-- 1. Widen user_statuses.content to support compressed photo & voice status payloads (QST1: JSON up to 150 KB)
ALTER TABLE public.user_statuses DROP CONSTRAINT IF EXISTS user_statuses_content_check;
ALTER TABLE public.user_statuses DROP CONSTRAINT IF EXISTS user_statuses_content_len_check;
ALTER TABLE public.user_statuses
  ADD CONSTRAINT user_statuses_content_len_check CHECK (char_length(content) BETWEEN 1 AND 150000);

-- 2. Update post_status RPC to accept up to 150,000 chars
CREATE OR REPLACE FUNCTION public.post_status(
  p_content text,
  p_bg_color text DEFAULT '#0f131d',
  p_privacy_scope text DEFAULT 'contacts'
)
RETURNS public.user_statuses
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_name text;
  v_row public.user_statuses;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('post_status', 20);
  SELECT display_name INTO v_name FROM public.chat_users WHERE id = v_uid;
  INSERT INTO public.user_statuses (owner_id, owner_name, content, bg_color, privacy_scope, expires_at)
  VALUES (v_uid, coalesce(v_name, 'Kullanıcı'), left(trim(p_content), 150000), p_bg_color, p_privacy_scope, now() + interval '24 hours')
  RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

-- 3. Status Views table (who viewed each 24h status & when)
CREATE TABLE IF NOT EXISTS public.user_status_views (
  status_id uuid NOT NULL REFERENCES public.user_statuses(id) ON DELETE CASCADE,
  viewer_id uuid NOT NULL REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  viewer_name text NOT NULL DEFAULT 'Kullanıcı',
  viewed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (status_id, viewer_id)
);

CREATE INDEX IF NOT EXISTS idx_user_status_views_status_time
  ON public.user_status_views (status_id, viewed_at DESC);

ALTER TABLE public.user_status_views ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_status_views FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS status_views_select_owner_or_self ON public.user_status_views;
CREATE POLICY status_views_select_owner_or_self
  ON public.user_status_views
  FOR SELECT
  TO authenticated
  USING (
    viewer_id = auth.uid()
    OR EXISTS (
      SELECT 1 FROM public.user_statuses s
      WHERE s.id = status_id AND s.owner_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS status_views_insert_self ON public.user_status_views;
CREATE POLICY status_views_insert_self
  ON public.user_status_views
  FOR INSERT
  TO authenticated
  WITH CHECK (viewer_id = auth.uid());

-- 4. Record a view on another user's active status (ignores self-views)
CREATE OR REPLACE FUNCTION public.record_status_view(p_status_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_owner uuid;
  v_viewer_name text;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  SELECT owner_id INTO v_owner
  FROM public.user_statuses
  WHERE id = p_status_id AND expires_at > now();

  IF v_owner IS NULL OR v_owner = v_uid THEN
    RETURN;
  END IF;

  SELECT display_name INTO v_viewer_name FROM public.chat_users WHERE id = v_uid;

  INSERT INTO public.user_status_views (status_id, viewer_id, viewer_name, viewed_at)
  VALUES (p_status_id, v_uid, coalesce(v_viewer_name, 'Kullanıcı'), now())
  ON CONFLICT (status_id, viewer_id)
  DO UPDATE SET viewed_at = now(), viewer_name = EXCLUDED.viewer_name;
END;
$$;

-- 5. List viewers of a status (strictly owner-only)
CREATE OR REPLACE FUNCTION public.list_status_viewers(p_status_id uuid)
RETURNS TABLE (viewer_id uuid, viewer_name text, viewed_at timestamptz)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.user_statuses s
    WHERE s.id = p_status_id AND s.owner_id = v_uid
  ) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  RETURN QUERY
  SELECT v.viewer_id, v.viewer_name, v.viewed_at
  FROM public.user_status_views v
  WHERE v.status_id = p_status_id
  ORDER BY v.viewed_at DESC
  LIMIT 100;
END;
$$;

REVOKE ALL ON FUNCTION public.record_status_view(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.record_status_view(uuid) TO authenticated;

REVOKE ALL ON FUNCTION public.list_status_viewers(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.list_status_viewers(uuid) TO authenticated;
