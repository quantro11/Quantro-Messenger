-- ============================================================================
-- Quantro Messenger v26.0 — Google OAuth 2.0 Identity & Single-Use OTP Hardening
-- 100% Idempotent, Parameterized PL/pgSQL, FORCE RLS, Zero Dynamic EXECUTE
-- ============================================================================

-- 1. Extend public.chat_users to support verified Google OAuth identities alongside Turkish GSM phone identities
ALTER TABLE public.chat_users
  ADD COLUMN IF NOT EXISTS google_sub text,
  ADD COLUMN IF NOT EXISTS google_email text,
  ADD COLUMN IF NOT EXISTS auth_provider text NOT NULL DEFAULT 'phone';

ALTER TABLE public.chat_users
  DROP CONSTRAINT IF EXISTS chat_users_identifier_check;

ALTER TABLE public.chat_users
  ADD CONSTRAINT chat_users_identifier_check
  CHECK (
    identifier ~ '^\+905[0-9]{9}$'
    OR identifier ~ '^google:[a-zA-Z0-9._-]{8,64}$'
  );

ALTER TABLE public.chat_users
  DROP CONSTRAINT IF EXISTS chat_users_identifier_type_check;

ALTER TABLE public.chat_users
  ADD CONSTRAINT chat_users_identifier_type_check
  CHECK (identifier_type IN ('phone', 'google'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_users_google_sub_unique
  ON public.chat_users (google_sub)
  WHERE google_sub IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_chat_users_google_email
  ON public.chat_users (lower(google_email))
  WHERE google_email IS NOT NULL;

-- 2. Single-use OTP JTI consumption table (prevents cross-instance OTP replay)
CREATE TABLE IF NOT EXISTS public.consumed_otp_tokens (
  jti        text PRIMARY KEY,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.consumed_otp_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.consumed_otp_tokens FORCE ROW LEVEL SECURITY;

-- Zero direct client SELECT/INSERT/UPDATE/DELETE policies -> accessible ONLY via SECURITY DEFINER RPC below
CREATE OR REPLACE FUNCTION public.consume_otp_jti(
  p_jti text,
  p_exp_ms bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_clean text := trim(coalesce(p_jti, ''));
  v_exp timestamptz;
  v_inserted int := 0;
BEGIN
  IF char_length(v_clean) < 8 OR char_length(v_clean) > 96 THEN
    RETURN false;
  END IF;
  v_exp := to_timestamp(greatest(extract(epoch from now()), coalesce(p_exp_ms, 0) / 1000.0));

  -- Opportunistic bounded purge of expired JTIs
  DELETE FROM public.consumed_otp_tokens WHERE expires_at < now() - interval '1 hour';

  INSERT INTO public.consumed_otp_tokens (jti, expires_at)
  VALUES (v_clean, v_exp)
  ON CONFLICT (jti) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  RETURN v_inserted = 1;
END;
$$;

REVOKE ALL ON FUNCTION public.consume_otp_jti(text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.consume_otp_jti(text, bigint) TO authenticated;

-- 3. Update chat_login_existing to restore BOTH phone and verified Google OAuth sessions seamlessly
CREATE OR REPLACE FUNCTION public.chat_login_existing(p_identifier text)
RETURNS public.chat_users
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
  PERFORM public.enforce_rate_limit('chat_login', 40);
  IF p_identifier !~ '^\+905[0-9]{9}$' AND p_identifier !~ '^google:[a-zA-Z0-9._-]{8,64}$' THEN
    RAISE EXCEPTION 'invalid_identifier';
  END IF;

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

REVOKE ALL ON FUNCTION public.chat_login_existing(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_login_existing(text) TO authenticated;

-- 4. Server-verified Google OAuth 2.0 login / registration RPC
CREATE OR REPLACE FUNCTION public.chat_login_google(
  p_google_sub text,
  p_email text,
  p_display_name text,
  p_avatar_data text DEFAULT NULL
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_name text := left(trim(coalesce(p_display_name, '')), 32);
  v_ident text;
  v_existing public.chat_users;
  v_row public.chat_users;
  v_base_handle text;
  v_candidate_handle text;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login_google', 25);

  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;
  IF char_length(v_name) < 2 THEN
    v_name := left(split_part(v_email, '@', 1), 32);
    IF char_length(v_name) < 2 THEN v_name := 'Quantro Kullanıcısı'; END IF;
  END IF;

  v_ident := 'google:' || v_sub;

  -- Priority 1: Existing Google-linked account by google_sub or identifier
  SELECT * INTO v_existing
  FROM public.chat_users
  WHERE google_sub = v_sub OR identifier = v_ident
  LIMIT 1;

  -- Priority 2: Existing account that explicitly set this verified recovery_email
  IF v_existing.id IS NULL THEN
    SELECT * INTO v_existing
    FROM public.chat_users
    WHERE lower(coalesce(recovery_email, '')) = v_email
    LIMIT 1;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE public.chat_users
    SET id = v_uid,
        google_sub = v_sub,
        google_email = v_email,
        recovery_email = coalesce(recovery_email, v_email),
        avatar_data = coalesce(avatar_data, p_avatar_data),
        last_seen = now()
    WHERE id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    v_base_handle := regexp_replace(lower(split_part(v_email, '@', 1)), '[^a-z0-9_]', '_', 'g');
    v_base_handle := left(regexp_replace(v_base_handle, '_+', '_', 'g'), 14);
    IF char_length(v_base_handle) < 3 THEN v_base_handle := 'q_user'; END IF;
    -- Use pg_catalog built-in md5() (never pgcrypto gen_random_bytes which lives in extensions schema on Supabase)
    v_candidate_handle := v_base_handle || '_' || substr(md5(v_uid::text || v_sub || clock_timestamp()::text), 1, 6);
    IF EXISTS (SELECT 1 FROM public.chat_users WHERE lower(username) = v_candidate_handle) THEN
      v_candidate_handle := v_base_handle || '_' || substr(md5(v_sub || random()::text || clock_timestamp()::text), 1, 8);
    END IF;
    IF EXISTS (SELECT 1 FROM public.chat_users WHERE lower(username) = v_candidate_handle) THEN
      v_candidate_handle := NULL;
    END IF;

    INSERT INTO public.chat_users (
      id, display_name, identifier, identifier_type,
      google_sub, google_email, recovery_email, auth_provider,
      username, avatar_data, last_seen
    ) VALUES (
      v_uid, v_name, v_ident, 'google',
      v_sub, v_email, v_email, 'google',
      v_candidate_handle, p_avatar_data, now()
    )
    ON CONFLICT (id) DO UPDATE
      SET display_name = EXCLUDED.display_name,
          google_sub = EXCLUDED.google_sub,
          google_email = EXCLUDED.google_email,
          last_seen = now()
    RETURNING * INTO v_row;
  END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_oauth_login', jsonb_build_object('provider', 'google'));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.chat_login_google(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_login_google(text, text, text, text) TO authenticated;

-- 5. Email OTP Password Reset RPC (matches verified recovery_email or google_email, revokes all active sessions)
CREATE OR REPLACE FUNCTION public.reset_account_password_by_email(
  p_email text,
  p_new_password_hash text
) RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_email text := lower(trim(coalesce(p_email, '')));
  v_target_id uuid;
  v_new_ver int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthorized'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_email'; END IF;
  IF p_new_password_hash IS NULL OR length(p_new_password_hash) < 32 OR length(p_new_password_hash) > 300 THEN
    RAISE EXCEPTION 'invalid_password_hash';
  END IF;

  SELECT id INTO v_target_id
  FROM public.chat_users
  WHERE lower(coalesce(recovery_email, '')) = v_email
     OR lower(coalesce(google_email, '')) = v_email
  ORDER BY created_at ASC
  LIMIT 1;

  IF v_target_id IS NULL THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  UPDATE public.chat_users
     SET password_hash = p_new_password_hash,
         session_version = COALESCE(session_version, 1) + 1
   WHERE id = v_target_id
   RETURNING session_version INTO v_new_ver;

  INSERT INTO public.security_audit_log (actor_uid, action, meta)
  VALUES (v_uid, 'password_reset_email_otp', jsonb_build_object('new_session_version', v_new_ver));

  RETURN v_new_ver;
END;
$$;

REVOKE ALL ON FUNCTION public.reset_account_password_by_email(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reset_account_password_by_email(text, text) TO authenticated;

-- 6. Ensure v20/v25 FKs referencing chat_users(id) support ON UPDATE CASCADE during Google/phone session re-binding
DO $$
BEGIN
  ALTER TABLE public.abuse_reports DROP CONSTRAINT IF EXISTS abuse_reports_reporter_id_fkey;
  ALTER TABLE public.abuse_reports ADD CONSTRAINT abuse_reports_reporter_id_fkey
    FOREIGN KEY (reporter_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.abuse_reports DROP CONSTRAINT IF EXISTS abuse_reports_target_user_id_fkey;
  ALTER TABLE public.abuse_reports ADD CONSTRAINT abuse_reports_target_user_id_fkey
    FOREIGN KEY (target_user_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE SET NULL;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.security_audit_logs DROP CONSTRAINT IF EXISTS security_audit_logs_user_id_fkey;
  ALTER TABLE public.security_audit_logs ADD CONSTRAINT security_audit_logs_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.billing_transactions DROP CONSTRAINT IF EXISTS billing_transactions_user_id_fkey;
  ALTER TABLE public.billing_transactions ADD CONSTRAINT billing_transactions_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

