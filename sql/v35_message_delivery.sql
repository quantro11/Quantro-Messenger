-- Retry receipts survive message edits and expire with their message.
CREATE TABLE IF NOT EXISTS public.message_receipts_v35 (
  sender_id uuid NOT NULL,
  client_id uuid NOT NULL,
  message_id uuid NOT NULL REFERENCES public.chat_messages(id) ON DELETE CASCADE,
  PRIMARY KEY (sender_id, client_id)
);
CREATE INDEX IF NOT EXISTS idx_receipt_message ON public.message_receipts_v35(message_id);
ALTER TABLE public.message_receipts_v35 ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.message_receipts_v35 FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.deliver_message_v35(
  p_client_id uuid, p_room_id uuid, p_content text, p_reply_to_id uuid,
  p_reply_to_sender text, p_reply_to_content text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  actor uuid := auth.uid();
  saved public.chat_messages;
BEGIN
  IF actor IS NULL OR p_client_id IS NULL OR public.is_room_member(p_room_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'delivery_denied' USING ERRCODE = '42501';
  END IF;
  -- Serialize this sender's retries until commit. The primary key is the final guard.
  PERFORM pg_advisory_xact_lock(hashtextextended(actor::text || ':' || p_client_id::text, 0));
  SELECT m.* INTO saved FROM public.message_receipts_v35 r
    JOIN public.chat_messages m ON m.id = r.message_id
    WHERE r.sender_id = actor AND r.client_id = p_client_id;
  IF FOUND THEN
    IF saved.room_id IS DISTINCT FROM p_room_id OR saved.sender_id IS DISTINCT FROM actor THEN
      RAISE EXCEPTION 'delivery_conflict' USING ERRCODE = '23505';
    END IF;
    RETURN jsonb_build_object('message', to_jsonb(saved), 'replayed', true);
  END IF;
  SELECT * INTO STRICT saved FROM public.send_encrypted_message(
    p_room_id, p_content, p_reply_to_id, p_reply_to_sender, p_reply_to_content
  );
  INSERT INTO public.message_receipts_v35(sender_id, client_id, message_id)
    VALUES (actor, p_client_id, saved.id);
  RETURN jsonb_build_object('message', to_jsonb(saved), 'replayed', false);
END;
$$;
REVOKE ALL ON FUNCTION public.deliver_message_v35(uuid,uuid,text,uuid,text,text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.deliver_message_v35(uuid,uuid,text,uuid,text,text) TO authenticated;
