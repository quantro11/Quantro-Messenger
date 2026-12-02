-- ============================================================================
-- Quantro Messenger v10.0 — ALL UNICODE EMOJI REACTIONS & ERGONOMICS MIGRATION
-- ============================================================================
-- 1. message_reactions tablosundaki 6 emojilik eski CHECK kısıtını kaldırır,
--    tüm Unicode emojilere (ZWJ, ten rengi, bayraklar vb.) güvenli izin verir.
-- 2. Mesaja kimlerin hangi emojiyle tepki verdiğini dönen Zero-Trust RPC ekler.
-- 3. %100 idempotent, %100 parametreli PL/pgSQL, FORCE RLS + auth.uid() uyumlu.
-- ============================================================================

-- 1. Eski 6-emoji CHECK kısıtını statik DDL ile kaldır (SIFIR dinamik EXECUTE) ve güvenli Unicode sınır koy
ALTER TABLE public.message_reactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_reactions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.message_reactions DROP CONSTRAINT IF EXISTS message_reactions_emoji_check;
ALTER TABLE public.message_reactions DROP CONSTRAINT IF EXISTS message_reactions_emoji_safe_check;
ALTER TABLE public.message_reactions
  ADD CONSTRAINT message_reactions_emoji_safe_check
  CHECK (
    char_length(emoji) BETWEEN 1 AND 32
    AND emoji !~ '[<>"''`;\\[:space:][:cntrl:]a-zA-Z]'
  );

-- 2. toggle_reaction güncellemesi: hız sınırı + mesaj başına makul tepki limiti + tüm Unicode emojiler
CREATE OR REPLACE FUNCTION public.toggle_reaction(p_message_id uuid, p_emoji text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_room uuid;
  v_cnt int;
BEGIN
  IF v_uid IS NULL THEN RAISE EXCEPTION 'unauthenticated'; END IF;
  PERFORM public.enforce_rate_limit('toggle_reaction', 120);

  IF p_emoji IS NULL OR char_length(p_emoji) NOT BETWEEN 1 AND 32
     OR p_emoji ~ '[<>\"''`;\\[:space:][:cntrl:]a-zA-Z]' THEN
    RAISE EXCEPTION 'invalid_emoji';
  END IF;

  SELECT room_id INTO v_room FROM public.chat_messages WHERE id = p_message_id;
  IF v_room IS NULL OR NOT public.is_room_member(v_room) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid AND emoji = p_emoji
  ) THEN
    DELETE FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid AND emoji = p_emoji;
  ELSE
    SELECT count(*) INTO v_cnt
    FROM public.message_reactions
    WHERE message_id = p_message_id AND user_id = v_uid;
    IF v_cnt >= 12 THEN
      RAISE EXCEPTION 'too_many_reactions_on_message';
    END IF;
    INSERT INTO public.message_reactions (message_id, room_id, user_id, emoji)
    VALUES (p_message_id, v_room, v_uid, p_emoji);
  END IF;
END;
$$;

-- 3. Mesaja Tepki Veren Kullanıcılar Detayı (WhatsApp Tepki Detayı Sayfası)
CREATE OR REPLACE FUNCTION public.get_message_reaction_users(p_message_id uuid)
RETURNS TABLE (emoji text, user_id uuid, display_name text, avatar_data text, is_me boolean, created_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT r.emoji, r.user_id, u.display_name, u.avatar_data, (r.user_id = auth.uid()) AS is_me, r.created_at
  FROM public.message_reactions r
  JOIN public.chat_users u ON u.id = r.user_id
  WHERE r.message_id = p_message_id
    AND public.is_room_member(r.room_id)
  ORDER BY r.created_at DESC;
$$;

REVOKE ALL ON FUNCTION public.toggle_reaction(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.toggle_reaction(uuid, text) TO authenticated;

REVOKE ALL ON FUNCTION public.get_message_reaction_users(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_message_reaction_users(uuid) TO authenticated;
