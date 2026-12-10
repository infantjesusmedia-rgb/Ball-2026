-- Run in Supabase SQL editor
create table if not exists public.settings (
  id text primary key default 'main',
  cap integer not null default 300,
  upi text not null default 'yourname@upi',
  prices jsonb not null default '{"stag":300,"couple":500}'::jsonb,
  qr_img text not null default '',
  ej jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
insert into public.settings (id) values ('main') on conflict (id) do nothing;

create table if not exists public.tickets (
  ref text primary key,
  token text not null unique,
  name text not null,
  email text not null,
  phone text not null,
  cat text not null check (cat in ('stag','couple')),
  utr text not null default '',
  shot text not null default '',
  status text not null check (status in ('RESERVED','ACTIVE','CHECKED_IN','REVOKED')),
  pay text not null check (pay in ('PENDING','PAID','FREE')),
  at bigint not null,
  sent bigint,
  emailed bigint,
  qr_data text not null default '',
  created_at timestamptz not null default now()
);
create index if not exists tickets_email_idx on public.tickets (lower(email));
create index if not exists tickets_status_idx on public.tickets (status);

alter table public.settings enable row level security;
alter table public.tickets enable row level security;
-- No public policies: only server-side service role key can access.
