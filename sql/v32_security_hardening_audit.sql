-- ============================================================================
-- Quantro Messenger v32.0 — Red-Team Security Audit Hardening
-- 1. Database-level enforcement of Group Announcement Mode (only_admins_can_send)
-- 2. Anti-DoS cap on Broadcast Channel creation (max 20 channels per user)
-- 100% Parameterized PL/pgSQL · Zero Dynamic SQL · Trigger-level Defense-in-Depth
-- ============================================================================

-- 1. Enforce only_admins_can_send on EVERY message insert (cannot be bypassed by API/RPC)
CREATE OR REPLACE FUNCTION public.enforce_group_announcement_mode()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_only_admins BOOLEAN := FALSE;
  v_is_direct BOOLEAN := TRUE;
  v_role TEXT;
BEGIN
  SELECT COALESCE(is_direct, FALSE), COALESCE(only_admins_can_send, FALSE)
  INTO v_is_direct, v_only_admins
  FROM public.chat_rooms
  WHERE id = NEW.room_id;

  IF v_is_direct = FALSE AND v_only_admins = TRUE THEN
    SELECT role INTO v_role
    FROM public.chat_room_members
    WHERE room_id = NEW.room_id AND user_id = NEW.sender_id;

    IF v_role IS NULL OR v_role NOT IN ('owner', 'admin') THEN
      RAISE EXCEPTION 'Bu grupta yalnızca yöneticiler mesaj gönderebilir';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_group_announcement_mode ON public.chat_messages;
CREATE TRIGGER trg_enforce_group_announcement_mode
  BEFORE INSERT ON public.chat_messages
  FOR EACH ROW
  EXECUTE FUNCTION public.enforce_group_announcement_mode();

-- 2. Anti-DoS cap: max 20 broadcast channels owned per user
CREATE OR REPLACE FUNCTION public.enforce_channel_creation_limit()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_count INT := 0;
BEGIN
  SELECT COUNT(*) INTO v_count
  FROM public.broadcast_channels
  WHERE owner_id = NEW.owner_id;

  IF v_count >= 20 THEN
    RAISE EXCEPTION 'Kullanıcı başına en fazla 20 yayın kanalı oluşturulabilir';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_channel_creation_limit ON public.broadcast_channels;
CREATE TRIGGER trg_enforce_channel_creation_limit
  BEFORE INSERT ON public.broadcast_channels
  FOR EACH ROW
  EXECUTE FUNCTION public.enforce_channel_creation_limit();
