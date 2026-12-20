-- Run once in the Supabase SQL editor.
create table if not exists public.whatsapp_messages (
  id         text primary key,          -- Meta message id (wamid...), makes retries idempotent
  sender     text,                      -- sender's WhatsApp number
  name       text,                      -- sender's profile name (if provided)
  type       text,                      -- text, image, audio, ...
  body       text,                      -- text body or media caption
  timestamp  timestamptz,               -- time Meta says the message was sent
  raw        jsonb,                     -- full message object from Meta
  created_at timestamptz not null default now()
);

-- Lock the table: with RLS on and no policies, only the server-side service_role key can access it.
alter table public.whatsapp_messages enable row level security;
