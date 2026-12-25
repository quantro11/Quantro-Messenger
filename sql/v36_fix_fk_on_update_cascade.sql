-- Quantro Messenger v36: Fix Missing ON UPDATE CASCADE on v29/v31/v33 Foreign Keys Referencing chat_users(id)
-- Root cause: chat_login_existing() re-binds chat_users.id to the new anonymous auth.uid() on login.
-- Without ON UPDATE CASCADE, any user with a row in user_key_backups, broadcast_channels, channel_subscribers,
-- channel_posts, or user_status_views hit PostgreSQL 23503 foreign key violation on login!
-- 100% Idempotent, Zero Dynamic EXECUTE.

DO $$
BEGIN
  ALTER TABLE public.user_key_backups DROP CONSTRAINT IF EXISTS user_key_backups_user_id_fkey;
  ALTER TABLE public.user_key_backups ADD CONSTRAINT user_key_backups_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.broadcast_channels DROP CONSTRAINT IF EXISTS broadcast_channels_owner_id_fkey;
  ALTER TABLE public.broadcast_channels ADD CONSTRAINT broadcast_channels_owner_id_fkey
    FOREIGN KEY (owner_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.channel_subscribers DROP CONSTRAINT IF EXISTS channel_subscribers_user_id_fkey;
  ALTER TABLE public.channel_subscribers ADD CONSTRAINT channel_subscribers_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.channel_posts DROP CONSTRAINT IF EXISTS channel_posts_author_id_fkey;
  ALTER TABLE public.channel_posts ADD CONSTRAINT channel_posts_author_id_fkey
    FOREIGN KEY (author_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;

DO $$
BEGIN
  ALTER TABLE public.user_status_views DROP CONSTRAINT IF EXISTS user_status_views_viewer_id_fkey;
  ALTER TABLE public.user_status_views ADD CONSTRAINT user_status_views_viewer_id_fkey
    FOREIGN KEY (viewer_id) REFERENCES public.chat_users(id) ON UPDATE CASCADE ON DELETE CASCADE;
EXCEPTION WHEN others THEN NULL;
END $$;
