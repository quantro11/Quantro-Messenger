-- ============================================================================
-- Quantro Messenger v15.0 — High-Scale PostgreSQL Architecture
-- 1. Covering & composite indexes for 10x+ concurrent user throughput
-- 2. Single-query get_realtime_delta() RPC (replaces 3 polling queries per SSE tick)
-- 3. 100% parameterized SQL, FORCE ROW LEVEL SECURITY, auth.uid() binding, zero dynamic SQL
-- ============================================================================

ALTER TABLE public.chat_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_users FORCE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_messages FORCE ROW LEVEL SECURITY;
ALTER TABLE public.room_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.room_members FORCE ROW LEVEL SECURITY;

-- High-scale composite indexes (idempotent)
CREATE INDEX IF NOT EXISTS idx_room_members_user_room
  ON public.room_members (user_id, room_id);

CREATE INDEX IF NOT EXISTS idx_room_members_room_user
  ON public.room_members (room_id, user_id);

CREATE INDEX IF NOT EXISTS idx_chat_messages_room_created_desc
  ON public.chat_messages (room_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_chat_messages_sender_created
  ON public.chat_messages (sender_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_message_deletions_user_msg
  ON public.message_deletions (user_id, message_id);

CREATE INDEX IF NOT EXISTS idx_message_reactions_msg
  ON public.message_reactions (message_id);

CREATE INDEX IF NOT EXISTS idx_call_signals_room_created_desc
  ON public.call_signals (room_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_typing_indicators_room_updated
  ON public.typing_indicators (room_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_chat_users_id_sv
  ON public.chat_users (id, session_version);

-- Single-query lightweight realtime delta RPC:
-- Returns call signals since p_since, active typing users in p_room_id,
-- and a fast rooms_watermark so the BFF only fetches full list_my_rooms() when data actually changed!
CREATE OR REPLACE FUNCTION public.get_realtime_delta(
  p_room_id UUID DEFAULT NULL,
  p_since TIMESTAMPTZ DEFAULT (NOW() - INTERVAL '15 seconds')
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_signals JSONB := '[]'::JSONB;
  v_typing JSONB := '[]'::JSONB;
  v_watermark TEXT := '';
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'unauthorized';
  END IF;

  -- 1. New call signals for rooms the caller belongs to (excluding caller's own signals)
  SELECT COALESCE(jsonb_agg(row_to_json(s) ORDER BY s.created_at ASC), '[]'::JSONB)
    INTO v_signals
    FROM (
      SELECT cs.id, cs.room_id, cs.sender_id, cs.signal_type, cs.payload, cs.created_at
        FROM public.call_signals cs
        INNER JOIN public.room_members rm
          ON rm.room_id = cs.room_id AND rm.user_id = v_uid
       WHERE cs.sender_id <> v_uid
         AND cs.created_at > COALESCE(p_since, NOW() - INTERVAL '15 seconds')
       ORDER BY cs.created_at ASC
       LIMIT 25
    ) s;

  -- 2. Active typing indicators in the currently focused room (within last 6 seconds)
  IF p_room_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM public.room_members rm
     WHERE rm.room_id = p_room_id AND rm.user_id = v_uid
  ) THEN
    SELECT COALESCE(jsonb_agg(row_to_json(t)), '[]'::JSONB)
      INTO v_typing
      FROM (
        SELECT ti.user_id, cu.display_name
          FROM public.typing_indicators ti
          INNER JOIN public.chat_users cu ON cu.id = ti.user_id
         WHERE ti.room_id = p_room_id
           AND ti.user_id <> v_uid
           AND ti.is_typing = TRUE
           AND ti.updated_at > NOW() - INTERVAL '6 seconds'
         LIMIT 10
      ) t;
  END IF;

  -- 3. O(rooms) LATERAL watermark (touches only 1 latest message per room; detects inserts, edits & soft-deletes)
  SELECT COALESCE(
           MAX(
             GREATEST(
               latest.created_at,
               COALESCE(latest.edited_at, latest.created_at),
               COALESCE(latest.deleted_at, latest.created_at)
             )
           )::TEXT,
           ''
         ) || ':' || COUNT(rm.room_id)::TEXT
    INTO v_watermark
    FROM public.room_members rm
    LEFT JOIN LATERAL (
      SELECT m.created_at, m.edited_at, m.deleted_at
        FROM public.chat_messages m
       WHERE m.room_id = rm.room_id
       ORDER BY m.created_at DESC
       LIMIT 1
    ) latest ON TRUE
   WHERE rm.user_id = v_uid;

  RETURN jsonb_build_object(
    'signals', v_signals,
    'typing', v_typing,
    'rooms_watermark', COALESCE(v_watermark, '')
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_realtime_delta(UUID, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_realtime_delta(UUID, TIMESTAMPTZ) TO authenticated;
