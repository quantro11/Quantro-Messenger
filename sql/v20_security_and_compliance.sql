-- ============================================================================
-- Quantro Messenger v20.0 — Security Audit Trail & Abuse Moderation Compliance
-- Idempotent, 100% parameterized PL/pgSQL, FORCE ROW LEVEL SECURITY, auth.uid()
-- ============================================================================

-- 1. Abuse & Content Moderation Reports (KVKK / App Store / Trust & Safety)
CREATE TABLE IF NOT EXISTS public.abuse_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id UUID NOT NULL REFERENCES public.chat_users(id) ON DELETE CASCADE,
  target_user_id UUID NULL REFERENCES public.chat_users(id) ON DELETE SET NULL,
  room_id UUID NULL REFERENCES public.chat_rooms(id) ON DELETE SET NULL,
  message_id UUID NULL,
  reason TEXT NOT NULL CHECK (reason IN ('spam', 'harassment', 'impersonation', 'malware', 'illegal', 'other')),
  details TEXT NOT NULL CHECK (char_length(details) BETWEEN 5 AND 1000),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewing', 'resolved', 'dismissed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_reporter_created
  ON public.abuse_reports (reporter_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_status_created
  ON public.abuse_reports (status, created_at DESC);

ALTER TABLE public.abuse_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.abuse_reports FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS abuse_reports_select_own ON public.abuse_reports;
CREATE POLICY abuse_reports_select_own ON public.abuse_reports
  FOR SELECT TO authenticated
  USING (reporter_id = auth.uid());

DROP POLICY IF EXISTS abuse_reports_insert_own ON public.abuse_reports;
CREATE POLICY abuse_reports_insert_own ON public.abuse_reports
  FOR INSERT TO authenticated
  WITH CHECK (reporter_id = auth.uid());

REVOKE ALL ON TABLE public.abuse_reports FROM PUBLIC, anon;
GRANT SELECT, INSERT ON TABLE public.abuse_reports TO authenticated;

-- 2. Append-Only Security Audit Log (v20)
CREATE TABLE IF NOT EXISTS public.security_audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.chat_users(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK (char_length(event_type) BETWEEN 2 AND 64),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_security_audit_logs_user_created
  ON public.security_audit_logs (user_id, created_at DESC);

ALTER TABLE public.security_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_logs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS security_audit_select_own ON public.security_audit_logs;
CREATE POLICY security_audit_select_own ON public.security_audit_logs
  FOR SELECT TO authenticated
  USING (user_id = auth.uid());

DROP POLICY IF EXISTS security_audit_insert_own ON public.security_audit_logs;
CREATE POLICY security_audit_insert_own ON public.security_audit_logs
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

REVOKE ALL ON TABLE public.security_audit_logs FROM PUBLIC, anon;
GRANT SELECT, INSERT ON TABLE public.security_audit_logs TO authenticated;

-- 3. Parameterized Abuse Report RPC with per-user anti-spam guard
CREATE OR REPLACE FUNCTION public.submit_abuse_report(
  p_reason TEXT,
  p_details TEXT,
  p_target_user_id UUID DEFAULT NULL,
  p_room_id UUID DEFAULT NULL,
  p_message_id UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_recent_count INT := 0;
  v_id UUID;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  IF p_reason NOT IN ('spam', 'harassment', 'impersonation', 'malware', 'illegal', 'other') THEN
    RAISE EXCEPTION 'Invalid abuse report reason';
  END IF;

  IF p_details IS NULL OR char_length(trim(p_details)) < 5 OR char_length(p_details) > 1000 THEN
    RAISE EXCEPTION 'Report details must be between 5 and 1000 characters';
  END IF;

  SELECT COUNT(*) INTO v_recent_count
  FROM public.abuse_reports
  WHERE reporter_id = v_uid
    AND created_at > now() - interval '1 hour';

  IF v_recent_count >= 10 THEN
    RAISE EXCEPTION 'Rate limit exceeded for abuse reports';
  END IF;

  INSERT INTO public.abuse_reports (reporter_id, target_user_id, room_id, message_id, reason, details)
  VALUES (v_uid, p_target_user_id, p_room_id, p_message_id, p_reason, trim(p_details))
  RETURNING id INTO v_id;

  INSERT INTO public.security_audit_logs (user_id, event_type, metadata)
  VALUES (v_uid, 'abuse_report_submitted', jsonb_build_object('report_id', v_id, 'reason', p_reason));

  RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION public.submit_abuse_report(TEXT, TEXT, UUID, UUID, UUID) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.submit_abuse_report(TEXT, TEXT, UUID, UUID, UUID) TO authenticated;

-- 4. Parameterized Security Event Logger RPC
CREATE OR REPLACE FUNCTION public.log_my_security_event(
  p_event TEXT,
  p_meta JSONB DEFAULT '{}'::jsonb
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_id UUID;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_event IS NULL OR char_length(trim(p_event)) < 2 OR char_length(p_event) > 64 THEN
    RAISE EXCEPTION 'Invalid security event type';
  END IF;

  INSERT INTO public.security_audit_logs (user_id, event_type, metadata)
  VALUES (v_uid, trim(p_event), COALESCE(p_meta, '{}'::jsonb))
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION public.log_my_security_event(TEXT, JSONB) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.log_my_security_event(TEXT, JSONB) TO authenticated;
