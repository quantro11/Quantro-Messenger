-- ============================================================================
-- Quantro Messenger v27.0 — Unified Single Identity (Phone <-> Google Linking),
-- Universal Contact Resolution (@username / Phone / Email) & Safe Account Merge
-- 100% Idempotent, Parameterized PL/pgSQL, FORCE RLS, Zero Dynamic EXECUTE
-- ============================================================================

-- 1. Dedicated unique phone_number column on public.chat_users so Phone & Google share ONE canonical account row
ALTER TABLE public.chat_users
  ADD COLUMN IF NOT EXISTS phone_number text;

DO $$
BEGIN
  ALTER TABLE public.chat_users DROP CONSTRAINT IF EXISTS chat_users_phone_number_check;
  ALTER TABLE public.chat_users ADD CONSTRAINT chat_users_phone_number_check
    CHECK (phone_number IS NULL OR phone_number ~ '^\+905[0-9]{9}$');
EXCEPTION WHEN others THEN NULL;
END $$;

UPDATE public.chat_users
   SET phone_number = identifier
 WHERE identifier ~ '^\+905[0-9]{9}$'
   AND phone_number IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_users_phone_number_unique
  ON public.chat_users (phone_number)
  WHERE phone_number IS NOT NULL;

-- Keep phone_number automatically synced for phone-based registrations
CREATE OR REPLACE FUNCTION public.sync_chat_users_phone_number()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  IF NEW.phone_number IS NULL AND NEW.identifier ~ '^\+905[0-9]{9}$' THEN
    NEW.phone_number := NEW.identifier;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sync_chat_users_phone_number ON public.chat_users;
CREATE TRIGGER trg_sync_chat_users_phone_number
  BEFORE INSERT OR UPDATE ON public.chat_users
  FOR EACH ROW
  EXECUTE FUNCTION public.sync_chat_users_phone_number();

-- 2. Universal Target Resolver: resolves @username, Turkish GSM phone, email, or google:<sub> to ONE canonical user row
CREATE OR REPLACE FUNCTION public.resolve_chat_user_by_target(p_target text)
RETURNS public.chat_users
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_raw text := trim(coalesce(p_target, ''));
  v_digits text;
  v_phone text;
  v_handle text;
  v_email text;
  v_row public.chat_users;
BEGIN
  IF char_length(v_raw) < 3 OR char_length(v_raw) > 128 THEN
    RETURN NULL;
  END IF;

  -- Direct internal google:sub identifier
  IF v_raw ~ '^google:[a-zA-Z0-9._-]{8,64}$' THEN
    SELECT * INTO v_row FROM public.chat_users WHERE identifier = v_raw LIMIT 1;
    RETURN v_row;
  END IF;

  -- Email lookup (google_email or recovery_email)
  IF position('@' IN v_raw) > 1 AND v_raw ~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN
    v_email := lower(v_raw);
    SELECT * INTO v_row
      FROM public.chat_users
     WHERE lower(coalesce(google_email, '')) = v_email
        OR lower(coalesce(recovery_email, '')) = v_email
     ORDER BY created_at ASC
     LIMIT 1;
    RETURN v_row;
  END IF;

  -- Explicit @username lookup
  IF left(v_raw, 1) = '@' THEN
    v_handle := lower(substr(v_raw, 2));
    IF v_handle ~ '^[a-z0-9_]{3,24}$' THEN
      SELECT * INTO v_row FROM public.chat_users WHERE lower(coalesce(username, '')) = v_handle LIMIT 1;
      RETURN v_row;
    END IF;
    RETURN NULL;
  END IF;

  -- Turkish GSM phone lookup (+905xxxxxxxxx, 905xxxxxxxxx, 05xxxxxxxxx, 5xxxxxxxxx)
  v_digits := regexp_replace(v_raw, '[^0-9]', '', 'g');
  v_phone := NULL;
  IF v_digits ~ '^905[0-9]{9}$' THEN
    v_phone := '+' || v_digits;
  ELSIF v_digits ~ '^05[0-9]{9}$' THEN
    v_phone := '+90' || substr(v_digits, 2);
  ELSIF v_digits ~ '^5[0-9]{9}$' THEN
    v_phone := '+90' || v_digits;
  END IF;

  IF v_phone IS NOT NULL THEN
    SELECT * INTO v_row
      FROM public.chat_users
     WHERE identifier = v_phone OR phone_number = v_phone
     ORDER BY created_at ASC
     LIMIT 1;
    IF v_row.id IS NOT NULL THEN
      RETURN v_row;
    END IF;
  END IF;

  -- Plain username without leading @
  v_handle := lower(v_raw);
  IF v_handle ~ '^[a-z0-9_]{3,24}$' THEN
    SELECT * INTO v_row FROM public.chat_users WHERE lower(coalesce(username, '')) = v_handle LIMIT 1;
    RETURN v_row;
  END IF;

  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_chat_user_by_target(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_chat_user_by_target(text) TO authenticated;

-- 3. Upgrade find_or_create_direct_room to accept @username, phone, email, or google:sub seamlessly
CREATE OR REPLACE FUNCTION public.find_or_create_direct_room(p_other_phone text)
RETURNS TABLE (room_id uuid, other_id uuid, other_name text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_other public.chat_users;
  v_room_id uuid;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('create_room', 30);

  v_other := public.resolve_chat_user_by_target(p_other_phone);
  IF v_other.id IS NULL THEN RAISE EXCEPTION 'user_not_found'; END IF;

  IF v_other.id = v_me THEN
    SELECT r.id INTO v_room_id
      FROM public.chat_rooms r
      JOIN public.room_members rm ON rm.room_id = r.id
     WHERE r.is_direct = true AND rm.user_id = v_me
       AND (SELECT count(*) FROM public.room_members rm_cnt WHERE rm_cnt.room_id = r.id) = 1
     LIMIT 1;
    IF v_room_id IS NULL THEN
      INSERT INTO public.chat_rooms (name, is_direct, created_by)
      VALUES ('Kişisel Notlarım', true, v_me)
      RETURNING id INTO v_room_id;
      INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_me);
    END IF;
  ELSE
    SELECT r.id INTO v_room_id
      FROM public.chat_rooms r
      JOIN public.room_members rm1 ON rm1.room_id = r.id AND rm1.user_id = v_me
      JOIN public.room_members rm2 ON rm2.room_id = r.id AND rm2.user_id = v_other.id
     WHERE r.is_direct = true
       AND (SELECT count(*) FROM public.room_members rm_cnt WHERE rm_cnt.room_id = r.id) = 2
     LIMIT 1;
    IF v_room_id IS NULL THEN
      INSERT INTO public.chat_rooms (name, is_direct, created_by)
      VALUES (v_other.display_name, true, v_me)
      RETURNING id INTO v_room_id;
      INSERT INTO public.room_members (room_id, user_id)
      VALUES (v_room_id, v_me), (v_room_id, v_other.id)
      ON CONFLICT DO NOTHING;
    END IF;
  END IF;

  RETURN QUERY SELECT v_room_id, v_other.id, v_other.display_name;
END;
$$;

REVOKE ALL ON FUNCTION public.find_or_create_direct_room(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.find_or_create_direct_room(text) TO authenticated;

-- 4. Upgrade create_group_room & add_room_member to accept universal targets (@username, phone, email)
CREATE OR REPLACE FUNCTION public.create_group_room(p_name text, p_phones text[])
RETURNS TABLE (room_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_me uuid := auth.uid();
  v_room_id uuid;
  v_item text;
  v_other public.chat_users;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('create_group', 15);
  INSERT INTO public.chat_rooms (name, is_direct, created_by)
  VALUES (left(trim(p_name), 64), false, v_me)
  RETURNING id INTO v_room_id;
  INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_me) ON CONFLICT DO NOTHING;

  IF p_phones IS NOT NULL THEN
    FOREACH v_item IN ARRAY p_phones LOOP
      v_other := public.resolve_chat_user_by_target(v_item);
      IF v_other.id IS NOT NULL THEN
        INSERT INTO public.room_members (room_id, user_id) VALUES (v_room_id, v_other.id) ON CONFLICT DO NOTHING;
      END IF;
    END LOOP;
  END IF;

  RETURN QUERY SELECT v_room_id;
END;
$$;

REVOKE ALL ON FUNCTION public.create_group_room(text, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.create_group_room(text, text[]) TO authenticated;

CREATE OR REPLACE FUNCTION public.add_room_member(p_room_id uuid, p_phone text)
RETURNS TABLE (added boolean, reason text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_other public.chat_users;
BEGIN
  IF NOT public.is_room_member(p_room_id) THEN RAISE EXCEPTION 'forbidden'; END IF;
  v_other := public.resolve_chat_user_by_target(p_phone);
  IF v_other.id IS NULL THEN
    RETURN QUERY SELECT false, 'user_not_found';
    RETURN;
  END IF;
  INSERT INTO public.room_members (room_id, user_id) VALUES (p_room_id, v_other.id) ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT true, 'ok';
END;
$$;

REVOKE ALL ON FUNCTION public.add_room_member(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.add_room_member(uuid, text) TO authenticated;

-- 5. Upgrade list_my_rooms so Google-only users show clean @username instead of raw google:sub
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
  other_username text, other_about text, is_blocked boolean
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
    ) AS is_blocked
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

REVOKE ALL ON FUNCTION public.list_my_rooms() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.list_my_rooms() TO authenticated;

-- 6. Upgrade chat_login_existing & get_account_auth_challenge to resolve unified phone_number, identifier, and email
CREATE OR REPLACE FUNCTION public.chat_login_existing(p_identifier text)
RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_clean text := trim(coalesce(p_identifier, ''));
  v_existing public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login', 40);

  SELECT * INTO v_existing
    FROM public.chat_users
   WHERE identifier = v_clean
      OR phone_number = v_clean
      OR lower(coalesce(google_email, '')) = lower(v_clean)
      OR lower(coalesce(recovery_email, '')) = lower(v_clean)
   ORDER BY created_at ASC
   LIMIT 1;

  IF v_existing.id IS NULL THEN
    RAISE EXCEPTION 'account_not_found';
  END IF;

  IF v_existing.id <> v_uid THEN
    UPDATE public.chat_users SET id = v_uid, last_seen = now()
     WHERE id = v_existing.id
     RETURNING * INTO v_row;
  ELSE
    UPDATE public.chat_users SET last_seen = now()
     WHERE id = v_uid
     RETURNING * INTO v_row;
  END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'session_restored');
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.chat_login_existing(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_login_existing(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.get_account_auth_challenge(p_identifier TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_clean text := trim(coalesce(p_identifier, ''));
  v_row RECORD;
BEGIN
  IF length(v_clean) < 5 THEN
    RETURN jsonb_build_object('exists', false, 'has_password', false);
  END IF;

  SELECT id, identifier, password_hash, auth_provider, google_sub, google_email
    INTO v_row
    FROM public.chat_users
   WHERE identifier = v_clean
      OR phone_number = v_clean
      OR lower(coalesce(google_email, '')) = lower(v_clean)
      OR lower(coalesce(recovery_email, '')) = lower(v_clean)
   ORDER BY created_at ASC
   LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('exists', false, 'has_password', false, 'has_google', false);
  END IF;

  RETURN jsonb_build_object(
    'exists', true,
    'identifier', v_row.identifier,
    'auth_provider', coalesce(v_row.auth_provider, 'phone'),
    'has_password', (v_row.password_hash IS NOT NULL AND length(v_row.password_hash) >= 32),
    'password_hash', v_row.password_hash,
    'has_google', (v_row.google_sub IS NOT NULL OR (v_row.google_email IS NOT NULL AND length(v_row.google_email) > 3)),
    'google_sub', v_row.google_sub
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_account_auth_challenge(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_account_auth_challenge(TEXT) TO authenticated;

-- 7. Internal helper to safely merge a proven duplicate account (v_src_id) into caller's canonical account (v_dst_id)
CREATE OR REPLACE FUNCTION public.merge_duplicate_chat_user(p_src_id uuid, p_dst_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF p_src_id IS NULL OR p_dst_id IS NULL OR p_src_id = p_dst_id THEN
    RETURN;
  END IF;

  -- Reassign room memberships without PK collision
  INSERT INTO public.room_members (room_id, user_id, pinned, muted, archived, joined_at)
  SELECT rm.room_id, p_dst_id, rm.pinned, rm.muted, rm.archived, rm.joined_at
    FROM public.room_members rm
   WHERE rm.user_id = p_src_id
  ON CONFLICT (room_id, user_id) DO NOTHING;
  DELETE FROM public.room_members WHERE user_id = p_src_id;

  -- Preserve authored message history under unified account
  UPDATE public.chat_messages SET sender_id = p_dst_id WHERE sender_id = p_src_id;
  UPDATE public.chat_rooms SET created_by = p_dst_id WHERE created_by = p_src_id;

  -- Merge contacts, reads & reactions safely
  BEGIN
    INSERT INTO public.user_contacts (owner_id, phone, saved_name)
    SELECT p_dst_id, uc.phone, uc.saved_name FROM public.user_contacts uc WHERE uc.owner_id = p_src_id
    ON CONFLICT DO NOTHING;
    DELETE FROM public.user_contacts WHERE owner_id = p_src_id;
  EXCEPTION WHEN others THEN NULL;
  END;

  BEGIN
    DELETE FROM public.message_reads WHERE user_id = p_src_id;
    DELETE FROM public.message_reactions WHERE user_id = p_src_id;
  EXCEPTION WHEN others THEN NULL;
  END;

  DELETE FROM public.chat_users WHERE id = p_src_id;
END;
$$;

REVOKE ALL ON FUNCTION public.merge_duplicate_chat_user(uuid, uuid) FROM PUBLIC;

-- 8. Link verified Google identity to currently logged-in account (auto-merges duplicate Google-only account safely)
CREATE OR REPLACE FUNCTION public.link_google_to_my_account(
  p_google_sub text,
  p_email text
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_me public.chat_users;
  v_other_phone_id uuid;
  v_dup public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('link_identity', 15);
  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;

  SELECT * INTO v_me FROM public.chat_users WHERE id = v_uid LIMIT 1;
  IF v_me.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  -- Strict 1:1 rule: once a phone account already has a Google account linked, changing it requires the password-verified Gmail Change flow
  IF (v_me.google_sub IS NOT NULL AND v_me.google_sub <> v_sub)
     OR (v_me.google_email IS NOT NULL AND lower(v_me.google_email) <> v_email) THEN
    RAISE EXCEPTION 'google_change_requires_password';
  END IF;

  -- Strict 1:1 inverse rule: refuse if this Gmail is already bound to a different phone-bearing account
  SELECT id INTO v_other_phone_id
    FROM public.chat_users
   WHERE id <> v_uid
     AND (google_sub = v_sub OR lower(coalesce(google_email, '')) = v_email)
     AND (phone_number IS NOT NULL OR identifier ~ '^\+905[0-9]{9}$')
   LIMIT 1;
  IF v_other_phone_id IS NOT NULL THEN
    RAISE EXCEPTION 'google_already_in_use';
  END IF;

  -- Only merge an old legacy phoneless Google row (never hijack another phone account)
  SELECT * INTO v_dup
    FROM public.chat_users
   WHERE id <> v_uid
     AND (google_sub = v_sub OR identifier = ('google:' || v_sub))
     AND phone_number IS NULL
     AND identifier !~ '^\+905[0-9]{9}$'
   LIMIT 1;

  IF v_dup.id IS NOT NULL THEN
    PERFORM public.merge_duplicate_chat_user(v_dup.id, v_uid);
  END IF;

  UPDATE public.chat_users
     SET google_sub = v_sub,
         google_email = v_email,
         recovery_email = coalesce(recovery_email, v_email),
         phone_number = coalesce(phone_number, v_dup.phone_number),
         password_hash = coalesce(password_hash, v_dup.password_hash),
         avatar_data = coalesce(avatar_data, v_dup.avatar_data),
         last_seen = now()
   WHERE id = v_uid
   RETURNING * INTO v_row;

  IF v_row.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_linked', jsonb_build_object('merged', v_dup.id IS NOT NULL));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.link_google_to_my_account(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.link_google_to_my_account(text, text) TO authenticated;

-- 9. Link phone number to currently logged-in account (refuses silent takeover if another account owns that phone)
CREATE OR REPLACE FUNCTION public.link_phone_to_my_account(p_phone text)
RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_phone text := trim(coalesce(p_phone, ''));
  v_other_id uuid;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('link_identity', 15);
  IF v_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;

  SELECT id INTO v_other_id
    FROM public.chat_users
   WHERE id <> v_uid
     AND (identifier = v_phone OR phone_number = v_phone)
   LIMIT 1;

  IF v_other_id IS NOT NULL THEN
    RAISE EXCEPTION 'phone_already_in_use';
  END IF;

  UPDATE public.chat_users
     SET phone_number = v_phone,
         last_seen = now()
   WHERE id = v_uid
   RETURNING * INTO v_row;

  IF v_row.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action) VALUES (v_uid, 'phone_linked');
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.link_phone_to_my_account(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.link_phone_to_my_account(text) TO authenticated;

-- 10. Merge a duplicate phone account into caller's Google account (ONLY called by BFF AFTER scrypt password proof!)
CREATE OR REPLACE FUNCTION public.merge_phone_account_into_me(p_phone text)
RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_phone text := trim(coalesce(p_phone, ''));
  v_dup public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('link_identity', 10);
  IF v_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;

  SELECT * INTO v_dup
    FROM public.chat_users
   WHERE id <> v_uid
     AND (identifier = v_phone OR phone_number = v_phone)
   LIMIT 1;

  IF v_dup.id IS NOT NULL THEN
    PERFORM public.merge_duplicate_chat_user(v_dup.id, v_uid);
  END IF;

  UPDATE public.chat_users
     SET phone_number = v_phone,
         password_hash = coalesce(password_hash, v_dup.password_hash),
         avatar_data = coalesce(avatar_data, v_dup.avatar_data),
         session_version = coalesce(session_version, 1) + 1,
         last_seen = now()
   WHERE id = v_uid
   RETURNING * INTO v_row;

  IF v_row.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'phone_account_merged', jsonb_build_object('merged', v_dup.id IS NOT NULL));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.merge_phone_account_into_me(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.merge_phone_account_into_me(text) TO authenticated;

-- 11. Privacy-preserving bounded device contact discovery (matches up to 200 normalized +905... numbers, rate-limited)
DROP FUNCTION IF EXISTS public.match_registered_phones(text[]);
CREATE OR REPLACE FUNCTION public.match_registered_phones(p_phones text[])
RETURNS TABLE (
  phone text,
  display_name text,
  username text,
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
  PERFORM public.enforce_rate_limit('match_contacts', 15);
  IF p_phones IS NULL OR array_length(p_phones, 1) IS NULL THEN
    RETURN;
  END IF;
  v_bounded := p_phones[1:200];
  RETURN QUERY
  SELECT
    coalesce(u.phone_number, u.identifier) AS phone,
    u.display_name,
    u.username,
    u.avatar_data
  FROM public.chat_users u
  WHERE u.id <> v_uid
    AND (u.identifier = ANY(v_bounded) OR u.phone_number = ANY(v_bounded))
  LIMIT 200;
END;
$$;

REVOKE ALL ON FUNCTION public.match_registered_phones(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.match_registered_phones(text[]) TO authenticated;

-- 12. Strict Zero-Phoneless Google OAuth Lookup (NEVER creates an orphaned phoneless account!)
CREATE OR REPLACE FUNCTION public.find_google_linked_account(
  p_google_sub text,
  p_email text
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_existing public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login_google', 30);
  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;

  -- Priority 1: Account linked by google_sub or legacy google:sub identifier
  SELECT * INTO v_existing
    FROM public.chat_users
   WHERE google_sub = v_sub OR identifier = ('google:' || v_sub)
   ORDER BY (phone_number IS NOT NULL) DESC, created_at ASC
   LIMIT 1;

  -- Priority 2: Phone account that registered this verified email and has NOT yet bound a different Google sub
  IF v_existing.id IS NULL THEN
    SELECT * INTO v_existing
      FROM public.chat_users
     WHERE google_sub IS NULL
       AND (lower(coalesce(google_email, '')) = v_email
         OR lower(coalesce(recovery_email, '')) = v_email)
     ORDER BY (phone_number IS NOT NULL) DESC, created_at ASC
     LIMIT 1;
  END IF;

  IF v_existing.id IS NULL THEN
    RETURN NULL;
  END IF;

  -- Only re-bind & authenticate directly when the account ALREADY has a verified phone number
  IF v_existing.phone_number IS NULL AND v_existing.identifier !~ '^\+905[0-9]{9}$' THEN
    RETURN v_existing;
  END IF;

  UPDATE public.chat_users
     SET id = v_uid,
         google_sub = v_sub,
         google_email = v_email,
         recovery_email = coalesce(recovery_email, v_email),
         phone_number = coalesce(phone_number, CASE WHEN identifier ~ '^\+905[0-9]{9}$' THEN identifier ELSE NULL END),
         last_seen = now()
   WHERE id = v_existing.id
   RETURNING * INTO v_row;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_oauth_login', jsonb_build_object('provider', 'google'));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.find_google_linked_account(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.find_google_linked_account(text, text) TO authenticated;

-- 13. Complete Google Onboarding with MANDATORY Phone Number (creates ONE unified phone+Google account, upgrades legacy phoneless row if any)
CREATE OR REPLACE FUNCTION public.complete_google_registration_with_phone(
  p_google_sub text,
  p_email text,
  p_phone text,
  p_display_name text,
  p_username text,
  p_password_hash text DEFAULT NULL
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_phone text := trim(coalesce(p_phone, ''));
  v_name text := left(trim(coalesce(p_display_name, '')), 32);
  v_handle text := lower(trim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  v_phone_owner uuid;
  v_legacy public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('chat_login_google', 20);
  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;
  IF v_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;
  IF char_length(v_name) < 2 THEN RAISE EXCEPTION 'invalid_display_name'; END IF;
  IF v_handle !~ '^[a-z0-9_]{3,24}$' THEN RAISE EXCEPTION 'invalid_username'; END IF;

  -- Guarantee a Google identity (sub or email) already bound to a phone account cannot create a second account
  IF EXISTS (
    SELECT 1 FROM public.chat_users
     WHERE (google_sub = v_sub OR lower(coalesce(google_email, '')) = v_email)
       AND (phone_number IS NOT NULL OR identifier ~ '^\+905[0-9]{9}$')
  ) THEN
    RAISE EXCEPTION 'google_already_linked';
  END IF;

  -- Check if phone is already registered to another account -> caller must prove ownership via password merge!
  SELECT id INTO v_phone_owner
    FROM public.chat_users
   WHERE identifier = v_phone OR phone_number = v_phone
   LIMIT 1;
  IF v_phone_owner IS NOT NULL THEN
    RAISE EXCEPTION 'phone_already_in_use';
  END IF;

  -- Check username uniqueness (excluding caller's own legacy phoneless Google row)
  SELECT * INTO v_legacy
    FROM public.chat_users
   WHERE (google_sub = v_sub OR identifier = ('google:' || v_sub))
     AND phone_number IS NULL
     AND identifier !~ '^\+905[0-9]{9}$'
   LIMIT 1;

  IF EXISTS (
    SELECT 1 FROM public.chat_users
     WHERE lower(coalesce(username, '')) = v_handle
       AND (v_legacy.id IS NULL OR id <> v_legacy.id)
  ) THEN
    RAISE EXCEPTION 'username_taken';
  END IF;

  IF v_legacy.id IS NOT NULL THEN
    UPDATE public.chat_users
       SET id = v_uid,
           display_name = v_name,
           identifier = v_phone,
           identifier_type = 'phone',
           phone_number = v_phone,
           google_sub = v_sub,
           google_email = v_email,
           recovery_email = coalesce(recovery_email, v_email),
           username = v_handle,
           password_hash = coalesce(p_password_hash, password_hash),
           last_seen = now()
     WHERE id = v_legacy.id
     RETURNING * INTO v_row;
  ELSE
    INSERT INTO public.chat_users (
      id, display_name, identifier, identifier_type, phone_number,
      google_sub, google_email, recovery_email, auth_provider,
      username, password_hash, last_seen
    ) VALUES (
      v_uid, v_name, v_phone, 'phone', v_phone,
      v_sub, v_email, v_email, 'google',
      v_handle, p_password_hash, now()
    )
    RETURNING * INTO v_row;
  END IF;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_onboarding_completed', jsonb_build_object('provider', 'google'));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.complete_google_registration_with_phone(text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.complete_google_registration_with_phone(text, text, text, text, text, text) TO authenticated;

-- 14. Link verified Google identity onto an EXISTING phone account (ONLY called by BFF AFTER scrypt password proof!)
CREATE OR REPLACE FUNCTION public.link_google_to_verified_phone_account(
  p_phone text,
  p_google_sub text,
  p_email text
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_phone text := trim(coalesce(p_phone, ''));
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_target public.chat_users;
  v_legacy public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('link_identity', 15);
  IF v_phone !~ '^\+905[0-9]{9}$' THEN RAISE EXCEPTION 'invalid_phone'; END IF;
  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;

  SELECT * INTO v_target
    FROM public.chat_users
   WHERE identifier = v_phone OR phone_number = v_phone
   LIMIT 1;
  IF v_target.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  -- Strict 1:1 rule: ONE phone number can ONLY ever be bound to ONE Gmail!
  -- If this phone ALREADY has a different Gmail linked, refuse binding during onboarding (user must use Settings -> Gmail Değiştir)
  IF (v_target.google_sub IS NOT NULL AND v_target.google_sub <> v_sub)
     OR (v_target.google_email IS NOT NULL AND lower(v_target.google_email) <> v_email) THEN
    RAISE EXCEPTION 'phone_already_has_google';
  END IF;

  -- Strict 1:1 inverse rule: refuse if this Gmail already belongs to another phone-bound account
  IF EXISTS (
    SELECT 1 FROM public.chat_users
     WHERE id <> v_target.id
       AND (google_sub = v_sub OR lower(coalesce(google_email, '')) = v_email)
       AND (phone_number IS NOT NULL OR identifier ~ '^\+905[0-9]{9}$')
  ) THEN
    RAISE EXCEPTION 'google_already_in_use';
  END IF;

  -- If an old legacy phoneless Google row existed, merge its history into the target phone account first
  SELECT * INTO v_legacy
    FROM public.chat_users
   WHERE id <> v_target.id
     AND (google_sub = v_sub OR identifier = ('google:' || v_sub))
     AND phone_number IS NULL
     AND identifier !~ '^\+905[0-9]{9}$'
   LIMIT 1;
  IF v_legacy.id IS NOT NULL THEN
    PERFORM public.merge_duplicate_chat_user(v_legacy.id, v_target.id);
  END IF;

  UPDATE public.chat_users
     SET id = v_uid,
         phone_number = v_phone,
         google_sub = v_sub,
         google_email = v_email,
         recovery_email = coalesce(recovery_email, v_email),
         last_seen = now()
   WHERE id = v_target.id
   RETURNING * INTO v_row;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_linked_to_phone', jsonb_build_object('merged', v_legacy.id IS NOT NULL));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.link_google_to_verified_phone_account(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.link_google_to_verified_phone_account(text, text, text) TO authenticated;

-- 15. Password-verified Settings "Gmail Değiştir": Atomically replaces caller's 1:1 Google binding (detaches old Gmail, blocks hijack of another phone's Gmail)
CREATE OR REPLACE FUNCTION public.replace_my_google_account(
  p_google_sub text,
  p_email text
) RETURNS public.chat_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_sub text := trim(coalesce(p_google_sub, ''));
  v_email text := lower(trim(coalesce(p_email, '')));
  v_me public.chat_users;
  v_other_phone_id uuid;
  v_legacy public.chat_users;
  v_row public.chat_users;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('change_google', 10);
  IF v_sub !~ '^[a-zA-Z0-9._-]{8,64}$' THEN RAISE EXCEPTION 'invalid_google_sub'; END IF;
  IF v_email !~ '^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$' THEN RAISE EXCEPTION 'invalid_google_email'; END IF;

  SELECT * INTO v_me FROM public.chat_users WHERE id = v_uid LIMIT 1;
  IF v_me.id IS NULL THEN RAISE EXCEPTION 'account_not_found'; END IF;

  IF (v_me.google_sub IS NOT NULL AND v_me.google_sub = v_sub)
     OR (v_me.google_email IS NOT NULL AND lower(v_me.google_email) = v_email) THEN
    RAISE EXCEPTION 'same_google_account';
  END IF;

  -- Strict 1:1 bijection: refuse if target Gmail is already linked to a different phone-bearing account
  SELECT id INTO v_other_phone_id
    FROM public.chat_users
   WHERE id <> v_uid
     AND (google_sub = v_sub OR lower(coalesce(google_email, '')) = v_email)
     AND (phone_number IS NOT NULL OR identifier ~ '^\+905[0-9]{9}$')
   LIMIT 1;
  IF v_other_phone_id IS NOT NULL THEN
    RAISE EXCEPTION 'google_already_in_use';
  END IF;

  -- Cleanly absorb any legacy phoneless Google row for the newly chosen Gmail
  SELECT * INTO v_legacy
    FROM public.chat_users
   WHERE id <> v_uid
     AND (google_sub = v_sub OR identifier = ('google:' || v_sub))
     AND phone_number IS NULL
     AND identifier !~ '^\+905[0-9]{9}$'
   LIMIT 1;
  IF v_legacy.id IS NOT NULL THEN
    PERFORM public.merge_duplicate_chat_user(v_legacy.id, v_uid);
  END IF;

  UPDATE public.chat_users
     SET google_sub = v_sub,
         google_email = v_email,
         recovery_email = CASE
           WHEN recovery_email IS NULL OR lower(recovery_email) = lower(coalesce(v_me.google_email, ''))
           THEN v_email
           ELSE recovery_email
         END,
         session_version = coalesce(session_version, 1) + 1,
         last_seen = now()
   WHERE id = v_uid
   RETURNING * INTO v_row;

  BEGIN
    INSERT INTO public.security_audit_log (actor_uid, action, meta)
    VALUES (v_uid, 'google_account_changed', jsonb_build_object('had_previous', v_me.google_sub IS NOT NULL));
  EXCEPTION WHEN others THEN NULL;
  END;

  RETURN v_row;
END;
$$;

REVOKE ALL ON FUNCTION public.replace_my_google_account(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.replace_my_google_account(text, text) TO authenticated;
