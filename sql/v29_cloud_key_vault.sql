-- ============================================================================
-- Quantro Messenger v29.0 — Zero-Knowledge Encrypted Cloud Key Vault
-- Stores ONLY client-side PBKDF2-SHA256 + AES-256-GCM encrypted E2EE key blobs.
-- FORCE ROW LEVEL SECURITY + auth.uid() binding + 100% parameterized PL/pgSQL.
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.user_key_backups (
  user_id UUID PRIMARY KEY REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE,
  encrypted_blob JSONB NOT NULL,
  fingerprint TEXT NOT NULL CHECK (char_length(fingerprint) BETWEEN 4 AND 128),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.user_key_backups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_key_backups FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS user_key_backups_select_own ON public.user_key_backups;
CREATE POLICY user_key_backups_select_own ON public.user_key_backups
  FOR SELECT TO authenticated
  USING (user_id = auth.uid());

DROP POLICY IF EXISTS user_key_backups_insert_own ON public.user_key_backups;
CREATE POLICY user_key_backups_insert_own ON public.user_key_backups
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS user_key_backups_update_own ON public.user_key_backups;
CREATE POLICY user_key_backups_update_own ON public.user_key_backups
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid())
  WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS user_key_backups_delete_own ON public.user_key_backups;
CREATE POLICY user_key_backups_delete_own ON public.user_key_backups
  FOR DELETE TO authenticated
  USING (user_id = auth.uid());

REVOKE ALL ON TABLE public.user_key_backups FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.user_key_backups TO authenticated;

CREATE OR REPLACE FUNCTION public.upsert_my_key_backup(
  p_encrypted_blob JSONB,
  p_fingerprint TEXT
)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_ts TIMESTAMPTZ := now();
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_encrypted_blob IS NULL OR p_fingerprint IS NULL OR char_length(trim(p_fingerprint)) < 4 THEN
    RAISE EXCEPTION 'Invalid encrypted key backup payload';
  END IF;

  INSERT INTO public.user_key_backups (user_id, encrypted_blob, fingerprint, updated_at)
  VALUES (v_uid, p_encrypted_blob, trim(p_fingerprint), v_ts)
  ON CONFLICT (user_id) DO UPDATE
    SET encrypted_blob = EXCLUDED.encrypted_blob,
        fingerprint = EXCLUDED.fingerprint,
        updated_at = v_ts;

  RETURN v_ts;
END;
$$;

REVOKE ALL ON FUNCTION public.upsert_my_key_backup(JSONB, TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.upsert_my_key_backup(JSONB, TEXT) TO authenticated;

CREATE OR REPLACE FUNCTION public.get_my_key_backup()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_row RECORD;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  SELECT encrypted_blob, fingerprint, updated_at
  INTO v_row
  FROM public.user_key_backups
  WHERE user_id = v_uid;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  RETURN jsonb_build_object(
    'encrypted_blob', v_row.encrypted_blob,
    'fingerprint', v_row.fingerprint,
    'updated_at', v_row.updated_at
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_my_key_backup() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_my_key_backup() TO authenticated;

CREATE OR REPLACE FUNCTION public.delete_my_key_backup()
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  DELETE FROM public.user_key_backups WHERE user_id = v_uid;
  RETURN TRUE;
END;
$$;

REVOKE ALL ON FUNCTION public.delete_my_key_backup() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.delete_my_key_backup() TO authenticated;
