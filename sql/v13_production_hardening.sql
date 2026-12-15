-- ============================================================================
-- Quantro Messenger v13.0 — Production Security & Architecture Hardening
-- 1. Account password hash (scrypt) to close phone-only Account Takeover
-- 2. Cursor-based infinite message pagination (get_room_messages_page)
-- 3. 100% parameterized SQL, FORCE ROW LEVEL SECURITY, auth.uid() binding, zero dynamic EXECUTE
-- ============================================================================

-- Ensure RLS stays forced on core tables
ALTER TABLE public.chat_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_users FORCE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages FORCE ROW LEVEL SECURITY;

-- 1. Account password hash column (scrypt_v1:<salt>:<hash>, never returned in public profile queries)
ALTER TABLE public.chat_users
  ADD COLUMN IF NOT EXISTS password_hash TEXT DEFAULT NULL;

-- Index for fast cursor pagination on chat_messages
CREATE INDEX IF NOT EXISTS idx_chat_messages_room_created_desc
  ON public.chat_messages (room_id, created_at DESC);

-- RPC: Set or update caller's own scrypt password hash (auth.uid() bound)
DROP FUNCTION IF EXISTS public.set_my_account_password(TEXT);
CREATE OR REPLACE FUNCTION public.set_my_account_password(p_password_hash TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;
  IF p_password_hash IS NULL OR length(p_password_hash) < 32 OR length(p_password_hash) > 300 THEN
    RAISE EXCEPTION 'invalid_password_hash';
  END IF;

  UPDATE public.chat_users
     SET password_hash = p_password_hash
   WHERE id = v_uid;

  RETURN FOUND;
END;
$$;

-- RPC: Server-side auth challenge lookup (returns only has_password + hash for constant-time scrypt verify in BFF)
CREATE OR REPLACE FUNCTION public.get_account_auth_challenge(p_identifier TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row RECORD;
BEGIN
  IF p_identifier IS NULL OR length(trim(p_identifier)) < 5 THEN
    RETURN jsonb_build_object('exists', false, 'has_password', false);
  END IF;

  SELECT id, password_hash
    INTO v_row
    FROM public.chat_users
   WHERE identifier = trim(p_identifier)
   LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('exists', false, 'has_password', false);
  END IF;

  RETURN jsonb_build_object(
    'exists', true,
    'has_password', (v_row.password_hash IS NOT NULL AND length(v_row.password_hash) >= 32),
    'password_hash', v_row.password_hash
  );
END;
$$;

-- RPC: Cursor-based message pagination (newest N messages before p_before, returned in chronological order)
CREATE OR REPLACE FUNCTION public.get_room_messages_page(
  p_room_id UUID,
  p_before TIMESTAMPTZ DEFAULT NULL,
  p_limit INT DEFAULT 50
)
RETURNS SETOF public.chat_messages
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_lim INT := GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
  v_cleared_at TIMESTAMPTZ := NULL;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.room_members rm
     WHERE rm.room_id = p_room_id AND rm.user_id = v_uid
  ) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  SELECT rm.cleared_at
    INTO v_cleared_at
    FROM public.room_members rm
   WHERE rm.room_id = p_room_id AND rm.user_id = v_uid
   LIMIT 1;

  RETURN QUERY
  WITH page AS (
    SELECT m.*
      FROM public.chat_messages m
     WHERE m.room_id = p_room_id
       AND (p_before IS NULL OR m.created_at < p_before)
       AND (v_cleared_at IS NULL OR m.created_at > v_cleared_at)
       AND NOT EXISTS (
         SELECT 1 FROM public.message_deletions md
          WHERE md.message_id = m.id AND md.user_id = v_uid
       )
     ORDER BY m.created_at DESC
     LIMIT v_lim
  )
  SELECT * FROM page ORDER BY created_at ASC;
END;
$$;

REVOKE ALL ON FUNCTION public.set_my_account_password(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_my_account_password(TEXT) TO authenticated;

REVOKE ALL ON FUNCTION public.get_account_auth_challenge(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_account_auth_challenge(TEXT) TO authenticated;

REVOKE ALL ON FUNCTION public.get_room_messages_page(UUID, TIMESTAMPTZ, INT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_room_messages_page(UUID, TIMESTAMPTZ, INT) TO authenticated;
