-- ============================================================================
-- Quantro Messenger v25.0 — Verified Billing Ledger & Server-Side Entitlements
-- 100% Parameterized PL/pgSQL · FORCE RLS · auth.uid() · Zero Dynamic EXECUTE
-- Closes client self-upgrade loophole; records only webhook-verified payments.
-- ============================================================================

-- 1. Verified Billing Transactions Ledger (Read-only for owning user; written only by verified webhook)
CREATE TABLE IF NOT EXISTS public.billing_transactions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider text NOT NULL CHECK (provider IN ('stripe', 'paddle', 'iyzico')),
  event_id text NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES public.chat_users(id) ON DELETE CASCADE,
  plan_tier text NOT NULL CHECK (plan_tier IN ('free', 'pro', 'teams', 'sovereign')),
  seats integer NOT NULL DEFAULT 1 CHECK (seats >= 1 AND seats <= 5000),
  amount_minor integer NOT NULL DEFAULT 0 CHECK (amount_minor >= 0),
  currency text NOT NULL DEFAULT 'TRY' CHECK (char_length(currency) BETWEEN 3 AND 8),
  status text NOT NULL DEFAULT 'paid' CHECK (status IN ('paid', 'active', 'canceled', 'refunded', 'past_due')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_billing_tx_user_created
  ON public.billing_transactions (user_id, created_at DESC);

ALTER TABLE public.billing_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.billing_transactions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS billing_tx_select_own ON public.billing_transactions;
CREATE POLICY billing_tx_select_own
  ON public.billing_transactions
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

-- Lock down direct mutations from anon/authenticated roles (only server-verified webhook applies events)
REVOKE INSERT, UPDATE, DELETE ON public.billing_transactions FROM anon, authenticated;

-- 2. User-scoped read RPC for verified receipts in Settings
CREATE OR REPLACE FUNCTION public.get_my_billing_transactions()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_rows jsonb;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Unauthorized';
  END IF;

  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'id', id,
    'provider', provider,
    'event_id', event_id,
    'plan_tier', plan_tier,
    'seats', seats,
    'amount_minor', amount_minor,
    'currency', currency,
    'status', status,
    'created_at', created_at
  ) ORDER BY created_at DESC), '[]'::jsonb)
  INTO v_rows
  FROM (
    SELECT id, provider, event_id, plan_tier, seats, amount_minor, currency, status, created_at
    FROM public.billing_transactions
    WHERE user_id = v_uid
    ORDER BY created_at DESC
    LIMIT 25
  ) sub;

  RETURN v_rows;
END;
$$;

REVOKE ALL ON FUNCTION public.get_my_billing_transactions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_my_billing_transactions() TO authenticated;

-- 3. Server-only Webhook Entitlement Function (NOT callable by anon or authenticated clients!)
CREATE OR REPLACE FUNCTION public.apply_verified_billing_event(
  p_provider text,
  p_event_id text,
  p_user_id uuid,
  p_plan_tier text,
  p_seats integer DEFAULT 1,
  p_amount_minor integer DEFAULT 0,
  p_currency text DEFAULT 'TRY',
  p_status text DEFAULT 'paid'
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_clean_provider text := lower(trim(coalesce(p_provider, '')));
  v_clean_event text := left(trim(coalesce(p_event_id, '')), 120);
  v_clean_tier text := lower(trim(coalesce(p_plan_tier, 'free')));
  v_clean_status text := lower(trim(coalesce(p_status, 'paid')));
  v_effective_tier text;
  v_seats integer := greatest(1, least(5000, coalesce(p_seats, 1)));
  v_inserted_id uuid;
BEGIN
  IF v_clean_provider NOT IN ('stripe', 'paddle', 'iyzico') THEN
    RAISE EXCEPTION 'Invalid payment provider';
  END IF;
  IF char_length(v_clean_event) < 4 THEN
    RAISE EXCEPTION 'Invalid event_id';
  END IF;
  IF v_clean_tier NOT IN ('free', 'pro', 'teams', 'sovereign') THEN
    RAISE EXCEPTION 'Invalid plan_tier';
  END IF;
  IF v_clean_status NOT IN ('paid', 'active', 'canceled', 'refunded', 'past_due') THEN
    RAISE EXCEPTION 'Invalid billing status';
  END IF;

  INSERT INTO public.billing_transactions (
    provider, event_id, user_id, plan_tier, seats, amount_minor, currency, status
  )
  VALUES (
    v_clean_provider,
    v_clean_event,
    p_user_id,
    v_clean_tier,
    v_seats,
    greatest(0, coalesce(p_amount_minor, 0)),
    upper(left(trim(coalesce(p_currency, 'TRY')), 8)),
    v_clean_status
  )
  ON CONFLICT (event_id) DO NOTHING
  RETURNING id INTO v_inserted_id;

  IF v_inserted_id IS NULL THEN
    RETURN jsonb_build_object('applied', false, 'duplicate', true, 'event_id', v_clean_event);
  END IF;

  v_effective_tier := CASE
    WHEN v_clean_status IN ('canceled', 'refunded') THEN 'free'
    ELSE v_clean_tier
  END;

  UPDATE public.chat_users
     SET subscription_plan = v_effective_tier
   WHERE id = p_user_id;

  UPDATE public.organizations
     SET plan_tier = v_effective_tier,
         seat_limit = CASE
           WHEN v_effective_tier = 'sovereign' THEN greatest(seat_limit, 500)
           WHEN v_effective_tier = 'teams' THEN greatest(seat_limit, v_seats)
           ELSE seat_limit
         END,
         updated_at = now()
   WHERE owner_id = p_user_id;

  RETURN jsonb_build_object(
    'applied', true,
    'duplicate', false,
    'transaction_id', v_inserted_id,
    'effective_plan', v_effective_tier
  );
END;
$$;

REVOKE ALL ON FUNCTION public.apply_verified_billing_event(text, text, uuid, text, integer, integer, text, text) FROM PUBLIC, anon, authenticated;

-- 4. Ensure private chat-attachments bucket & room-scoped policies exist (for voice notes & E2EE files)
DO $$
BEGIN
  IF to_regclass('storage.buckets') IS NOT NULL AND to_regclass('storage.objects') IS NOT NULL THEN
    INSERT INTO storage.buckets (id, name, public)
    VALUES ('chat-attachments', 'chat-attachments', false)
    ON CONFLICT (id) DO NOTHING;

    DROP POLICY IF EXISTS "att_member_upload" ON storage.objects;
    CREATE POLICY "att_member_upload" ON storage.objects
      FOR INSERT TO authenticated
      WITH CHECK (
        bucket_id = 'chat-attachments'
        AND public.is_room_member((storage.foldername(name))[1]::uuid)
      );

    DROP POLICY IF EXISTS "att_member_read" ON storage.objects;
    CREATE POLICY "att_member_read" ON storage.objects
      FOR SELECT TO authenticated
      USING (
        bucket_id = 'chat-attachments'
        AND public.is_room_member((storage.foldername(name))[1]::uuid)
      );
  END IF;
EXCEPTION WHEN OTHERS THEN
  -- Non-fatal if storage schema permissions are restricted on managed host
  NULL;
END
$$;
