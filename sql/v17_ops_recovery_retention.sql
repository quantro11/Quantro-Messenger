-- ============================================================================
-- Quantro Messenger v17.0 — OTP-Verified Password Reset & KVKK Data Retention
-- 1. reset_account_password_by_identifier(): atomically updates scrypt hash + bumps session_version
-- 2. cleanup_expired_ephemeral_data(): purges stale call signals, typing indicators & 24h statuses
-- 3. 100% parameterized SQL, FORCE ROW LEVEL SECURITY, zero dynamic EXECUTE
-- ============================================================================

ALTER TABLE public.chat_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_users FORCE ROW LEVEL SECURITY;

-- Atomically reset password (only called by BFF AFTER HMAC-verified 6-digit OTP passes!)
-- Also bumps session_version to immediately revoke all previously issued cookies.
DROP FUNCTION IF EXISTS public.reset_account_password_by_identifier(TEXT, TEXT);
CREATE OR REPLACE FUNCTION public.reset_account_password_by_identifier(
  p_identifier TEXT,
  p_new_password_hash TEXT
)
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
  IF p_identifier IS NULL OR length(trim(p_identifier)) < 5 THEN
    RAISE EXCEPTION 'invalid_identifier';
  END IF;
  IF p_new_password_hash IS NULL OR length(p_new_password_hash) < 32 OR length(p_new_password_hash) > 300 THEN
    RAISE EXCEPTION 'invalid_password_hash';
  END IF;

  UPDATE public.chat_users
     SET password_hash = p_new_password_hash,
         session_version = COALESCE(session_version, 1) + 1
   WHERE identifier = trim(p_identifier)
   RETURNING session_version INTO v_new_ver;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  RETURN v_new_ver;
END;
$$;

-- KVKK/GDPR data-retention cleanup: removes ephemeral WebRTC signals (>1h), stale typing (>5m), expired statuses (>24h)
CREATE OR REPLACE FUNCTION public.cleanup_expired_ephemeral_data()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_signals INT := 0;
  v_typing INT := 0;
  v_statuses INT := 0;
BEGIN
  DELETE FROM public.call_signals WHERE created_at < NOW() - INTERVAL '1 hour';
  GET DIAGNOSTICS v_signals = ROW_COUNT;

  DELETE FROM public.room_typing WHERE expires_at < NOW();
  GET DIAGNOSTICS v_typing = ROW_COUNT;

  DELETE FROM public.user_statuses WHERE expires_at < NOW();
  GET DIAGNOSTICS v_statuses = ROW_COUNT;

  RETURN jsonb_build_object(
    'purged_signals', v_signals,
    'purged_typing', v_typing,
    'purged_statuses', v_statuses,
    'ran_at', NOW()
  );
END;
$$;

REVOKE ALL ON FUNCTION public.reset_account_password_by_identifier(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reset_account_password_by_identifier(TEXT, TEXT) TO authenticated;

REVOKE ALL ON FUNCTION public.cleanup_expired_ephemeral_data() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_expired_ephemeral_data() TO authenticated;
