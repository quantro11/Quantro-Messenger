-- Isolated contract test. Requires the empty disposable delivery_ci database.
BEGIN;
DO $$ BEGIN
  IF current_database() <> 'delivery_ci' THEN RAISE EXCEPTION 'Expected disposable database'; END IF;
END $$;
CREATE ROLE anon;
CREATE ROLE authenticated;
CREATE SCHEMA auth;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql AS $$
  SELECT '11111111-1111-4111-8111-111111111111'::uuid
$$;
CREATE FUNCTION public.is_room_member(uuid) RETURNS boolean LANGUAGE sql AS $$ SELECT true $$;
CREATE TABLE public.chat_messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), room_id uuid, sender_id uuid, content text
);
CREATE FUNCTION public.send_encrypted_message(uuid,text,uuid,text,text)
RETURNS public.chat_messages LANGUAGE sql AS $$
  INSERT INTO public.chat_messages(room_id,sender_id,content) VALUES ($1,auth.uid(),$2) RETURNING *
$$;
\ir ../sql/v35_message_delivery.sql
\ir ../sql/v35_message_delivery.sql
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  client uuid := gen_random_uuid();
  room uuid := gen_random_uuid();
  first_result jsonb;
  second_result jsonb;
BEGIN
  first_result := public.deliver_message_v35(client,room,'wire',null,null,null);
  second_result := public.deliver_message_v35(client,room,'wire',null,null,null);
  IF first_result->>'replayed' IS DISTINCT FROM 'false' OR second_result->>'replayed' IS DISTINCT FROM 'true'
    OR first_result->'message' IS DISTINCT FROM second_result->'message' THEN
    RAISE EXCEPTION 'Receipt mismatch';
  END IF;
  BEGIN
    PERFORM public.deliver_message_v35(client,gen_random_uuid(),'wire',null,null,null);
    RAISE EXCEPTION 'Wrong room accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
END $$;
RESET ROLE;
DO $$ BEGIN
  IF (SELECT count(*) FROM public.chat_messages) <> 1 THEN RAISE EXCEPTION 'Expected one message'; END IF;
END $$;
ROLLBACK;
