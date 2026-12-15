-- ============================================================================
-- Quantro Messenger v14.0 — Server-Side Session Revocation & Auth Hardening
-- 1. Adds session_version to chat_users so password changes / "log out all devices"
--    immediately invalidate all previously issued 365-day HttpOnly cookies.
-- 2. Updates set_my_account_password to atomically bump session_version.
-- 3. Adds revoke_my_sessions() RPC (auth.uid() bound, FORCE RLS, zero dynamic SQL).
-- ============================================================================

ALTER TABLE public.chat_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_users FORCE ROW LEVEL SECURITY;

ALTER TABLE public.chat_users
  ADD COLUMN IF NOT EXISTS session_version INT NOT NULL DEFAULT 1;

-- Atomically update password hash AND bump session_version (invalidates all other devices)
DROP FUNCTION IF EXISTS public.set_my_account_password(TEXT);
CREATE OR REPLACE FUNCTION public.set_my_account_password(p_password_hash TEXT)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_new_ver INT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;
  IF p_password_hash IS NULL OR length(p_password_hash) < 32 OR length(p_password_hash) > 300 THEN
    RAISE EXCEPTION 'invalid_password_hash';
  END IF;

  UPDATE public.chat_users
     SET password_hash = p_password_hash,
         session_version = COALESCE(session_version, 1) + 1
   WHERE id = v_uid
   RETURNING session_version INTO v_new_ver;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  RETURN v_new_ver;
END;
$$;

-- Revoke all other active sessions by incrementing session_version
CREATE OR REPLACE FUNCTION public.revoke_my_sessions()
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_new_ver INT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;

  UPDATE public.chat_users
     SET session_version = COALESCE(session_version, 1) + 1
   WHERE id = v_uid
   RETURNING session_version INTO v_new_ver;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  RETURN v_new_ver;
END;
$$;

-- Fast PK lookup for BFF ensureFreshDbSession() to reject revoked cookies immediately
CREATE OR REPLACE FUNCTION public.get_my_session_version()
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_ver INT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;

  SELECT COALESCE(session_version, 1)
    INTO v_ver
    FROM public.chat_users
   WHERE id = v_uid
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  RETURN v_ver;
END;
$$;

REVOKE ALL ON FUNCTION public.set_my_account_password(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_my_account_password(TEXT) TO authenticated;

REVOKE ALL ON FUNCTION public.revoke_my_sessions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.revoke_my_sessions() TO authenticated;

REVOKE ALL ON FUNCTION public.get_my_session_version() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_my_session_version() TO authenticated;
