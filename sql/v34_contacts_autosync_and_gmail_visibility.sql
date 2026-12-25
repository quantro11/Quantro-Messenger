-- Quantro Messenger v34: Automatic Bulk Contact Sync + Unified Google/Phone Matching + Peer Gmail Visibility
-- 100% Idempotent, Parameterized PL/pgSQL, FORCE RLS, Zero Dynamic EXECUTE.

-- 1. Bulk-sync up to 500 device contacts into public.user_contacts and return matched Quantro users (with Gmail)
CREATE OR REPLACE FUNCTION public.bulk_sync_my_contacts(p_contacts jsonb)
RETURNS TABLE (
  phone text,
  display_name text,
  username text,
  email text,
  avatar_data text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_item jsonb;
  v_raw_phone text;
  v_digits text;
  v_phone text;
  v_name text;
  v_phones text[] := ARRAY[]::text[];
  v_count int := 0;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('bulk_sync_contacts', 20);

  IF p_contacts IS NULL OR jsonb_typeof(p_contacts) <> 'array' THEN
    RETURN;
  END IF;

  FOR v_item IN SELECT * FROM jsonb_array_elements(p_contacts) LOOP
    EXIT WHEN v_count >= 500;
    v_raw_phone := trim(coalesce(v_item->>'phone', ''));
    v_digits := regexp_replace(v_raw_phone, '[^0-9]', '', 'g');
    v_phone := NULL;
    IF v_digits ~ '^905[0-9]{9}$' THEN
      v_phone := '+' || v_digits;
    ELSIF v_digits ~ '^05[0-9]{9}$' THEN
      v_phone := '+90' || substr(v_digits, 2);
    ELSIF v_digits ~ '^5[0-9]{9}$' THEN
      v_phone := '+90' || v_digits;
    END IF;

    IF v_phone IS NOT NULL THEN
      v_name := left(regexp_replace(trim(coalesce(v_item->>'name', v_phone)), '[\x00-\x1F\x7F]', '', 'g'), 48);
      IF char_length(v_name) < 1 THEN v_name := v_phone; END IF;

      INSERT INTO public.user_contacts (owner_id, phone, saved_name)
      VALUES (v_uid, v_phone, v_name)
      ON CONFLICT (owner_id, phone)
      DO UPDATE SET saved_name = EXCLUDED.saved_name;

      v_phones := array_append(v_phones, v_phone);
      v_count := v_count + 1;
    END IF;
  END LOOP;

  IF array_length(v_phones, 1) IS NULL THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT
    coalesce(u.phone_number, u.identifier) AS phone,
    u.display_name,
    u.username,
    coalesce(u.google_email, u.recovery_email) AS email,
    u.avatar_data
  FROM public.chat_users u
  WHERE u.id <> v_uid
    AND (u.identifier = ANY(v_phones) OR u.phone_number = ANY(v_phones))
  LIMIT 500;
END;
$$;

REVOKE ALL ON FUNCTION public.bulk_sync_my_contacts(jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.bulk_sync_my_contacts(jsonb) TO authenticated;

-- 2. Upgrade list_my_contacts to match unified Google+Phone accounts AND return peer Gmail/username
DROP FUNCTION IF EXISTS public.list_my_contacts();
CREATE OR REPLACE FUNCTION public.list_my_contacts()
RETURNS TABLE (
  phone text,
  saved_name text,
  is_registered boolean,
  username text,
  email text,
  display_name text,
  avatar_data text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    c.phone,
    c.saved_name,
    (u.id IS NOT NULL) AS is_registered,
    u.username,
    coalesce(u.google_email, u.recovery_email) AS email,
    u.display_name,
    u.avatar_data
  FROM public.user_contacts c
  LEFT JOIN LATERAL (
    SELECT cu.id, cu.username, cu.google_email, cu.recovery_email, cu.display_name, cu.avatar_data
    FROM public.chat_users cu
    WHERE cu.identifier = c.phone OR cu.phone_number = c.phone
    ORDER BY cu.created_at ASC
    LIMIT 1
  ) u ON true
  WHERE c.owner_id = auth.uid()
  ORDER BY (u.id IS NOT NULL) DESC, c.saved_name ASC;
$$;

REVOKE ALL ON FUNCTION public.list_my_contacts() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.list_my_contacts() TO authenticated;

-- 3. Upgrade match_registered_phones (up to 500 phones + returns Gmail/email)
DROP FUNCTION IF EXISTS public.match_registered_phones(text[]);
CREATE OR REPLACE FUNCTION public.match_registered_phones(p_phones text[])
RETURNS TABLE (
  phone text,
  display_name text,
  username text,
  email text,
  avatar_data text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_bounded text[];
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('match_contacts', 20);
  IF p_phones IS NULL OR array_length(p_phones, 1) IS NULL THEN
    RETURN;
  END IF;
  v_bounded := p_phones[1:500];
  RETURN QUERY
  SELECT
    coalesce(u.phone_number, u.identifier) AS phone,
    u.display_name,
    u.username,
    coalesce(u.google_email, u.recovery_email) AS email,
    u.avatar_data
  FROM public.chat_users u
  WHERE u.id <> v_uid
    AND (u.identifier = ANY(v_bounded) OR u.phone_number = ANY(v_bounded))
  LIMIT 500;
END;
$$;

REVOKE ALL ON FUNCTION public.match_registered_phones(text[]) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.match_registered_phones(text[]) TO authenticated;

-- 4. Upgrade list_my_rooms to expose other_email (Google Gmail / recovery email) to direct chat peers
DROP FUNCTION IF EXISTS public.list_my_rooms();
CREATE OR REPLACE FUNCTION public.list_my_rooms()
RETURNS TABLE (
  room_id uuid, room_name text, is_direct boolean,
  pinned boolean, muted boolean, archived boolean,
  other_id uuid, other_name text, other_phone text, other_last_seen timestamptz,
  other_avatar text,
  last_message text, last_attachment_type text, last_at timestamptz,
  last_sender_id uuid, unread_count bigint,
  locked boolean, favorite boolean, marked_unread boolean,
  muted_until timestamptz, cleared_at timestamptz,
  custom_wallpaper text, disappear_ttl_sec int,
  other_username text, other_about text, is_blocked boolean,
  other_email text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    r.id AS room_id, r.name AS room_name, r.is_direct,
    rm.pinned,
    (rm.muted AND (rm.muted_until IS NULL OR rm.muted_until > now())) AS muted,
    rm.archived,
    ou.id AS other_id,
    coalesce(uc.saved_name, ou.display_name, r.name) AS other_name,
    coalesce(
      ou.phone_number,
      CASE WHEN ou.username IS NOT NULL AND ou.username <> '' THEN '@' || ou.username ELSE ou.identifier END
    ) AS other_phone,
    CASE WHEN ou.last_seen_visible THEN ou.last_seen ELSE NULL END AS other_last_seen,
    ou.avatar_data AS other_avatar,
    lm.content AS last_message, lm.attachment_type AS last_attachment_type,
    coalesce(lm.created_at, rm.cleared_at, r.created_at) AS last_at,
    lm.sender_id AS last_sender_id,
    (
      SELECT count(*)
      FROM public.chat_messages cm
      WHERE cm.room_id = r.id
        AND cm.sender_id <> auth.uid()
        AND cm.deleted_at IS NULL
        AND (rm.cleared_at IS NULL OR cm.created_at > rm.cleared_at)
        AND NOT EXISTS (
          SELECT 1 FROM public.hidden_messages hm
          WHERE hm.user_id = auth.uid() AND hm.message_id = cm.id
        )
        AND cm.created_at > coalesce(my_mr.read_at, '-infinity'::timestamptz)
    ) AS unread_count,
    rm.locked,
    rm.favorite,
    rm.marked_unread,
    rm.muted_until,
    rm.cleared_at,
    rm.custom_wallpaper,
    rm.disappear_ttl_sec,
    ou.username AS other_username,
    ou.about AS other_about,
    EXISTS (
      SELECT 1 FROM public.blocked_users bu
      WHERE bu.owner_id = auth.uid()
        AND bu.blocked_phone = coalesce(ou.phone_number, ou.identifier)
    ) AS is_blocked,
    coalesce(ou.google_email, ou.recovery_email) AS other_email
  FROM public.room_members rm
  JOIN public.chat_rooms r ON r.id = rm.room_id
  LEFT JOIN LATERAL (
    SELECT u.* FROM public.room_members rm2
    JOIN public.chat_users u ON u.id = rm2.user_id
    WHERE rm2.room_id = r.id
      AND (rm2.user_id <> auth.uid() OR (SELECT count(*) FROM public.room_members rm3 WHERE rm3.room_id = r.id) = 1)
    LIMIT 1
  ) ou ON r.is_direct
  LEFT JOIN public.user_contacts uc
    ON uc.owner_id = auth.uid()
   AND (uc.phone = ou.identifier OR (ou.phone_number IS NOT NULL AND uc.phone = ou.phone_number))
  LEFT JOIN public.message_reads my_mr ON my_mr.room_id = r.id AND my_mr.user_id = auth.uid()
  LEFT JOIN LATERAL (
    SELECT m.content, m.attachment_type, m.created_at, m.sender_id
    FROM public.chat_messages m
    WHERE m.room_id = r.id
      AND m.deleted_at IS NULL
      AND (rm.cleared_at IS NULL OR m.created_at > rm.cleared_at)
      AND NOT EXISTS (
        SELECT 1 FROM public.hidden_messages hm
        WHERE hm.user_id = auth.uid() AND hm.message_id = m.id
      )
    ORDER BY m.created_at DESC
    LIMIT 1
  ) lm ON true
  WHERE rm.user_id = auth.uid()
  ORDER BY rm.pinned DESC, coalesce(lm.created_at, rm.cleared_at, r.created_at) DESC;
$$;

REVOKE ALL ON FUNCTION public.list_my_rooms() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.list_my_rooms() TO authenticated;
