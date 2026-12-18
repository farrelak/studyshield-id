-- StudyShield NAC - Complete Supabase Schema, RPC Functions & RLS Policies
-- Run in: Supabase Dashboard -> SQL Editor -> New Query (safe & idempotent to re-run)

-- =============================================================================
-- 1. STUDENT CONTENT UNBLOCK REQUESTS (TIMED EXCEPTIONS)
-- =============================================================================
create table if not exists unblock_requests (
  id uuid default gen_random_uuid() primary key,
  ticket_code text not null,
  student_id text not null,
  domain text not null,
  category text default 'Recreational Video Streaming (Rule #104)',
  reason text not null,
  status text default 'pending',
  duration_minutes integer,
  expires_at timestamptz,
  reviewed_by text,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

alter table unblock_requests add column if not exists duration_minutes integer;
alter table unblock_requests add column if not exists expires_at timestamptz;

create index if not exists idx_unblock_requests_ticket_code
  on unblock_requests (ticket_code);
create index if not exists idx_unblock_requests_status_expires
  on unblock_requests (status, expires_at);

-- =============================================================================
-- 2. DNS CATEGORY MODERATION RULES
-- =============================================================================
create table if not exists policy_rules (
  rule_key text primary key,
  label text not null,
  domains text[] not null,
  is_blocked boolean default true,
  updated_at timestamptz default now()
);

insert into policy_rules (rule_key, label, domains, is_blocked)
values
  ('streaming', 'Recreational Video Streaming (Rule #104)', ARRAY['tiktok.com', 'netflix.com', 'youtube.com'], true),
  ('gaming', 'Gaming & Digital Distribution (Rule #108)', ARRAY['steampowered.com', 'roblox.com', 'discord.com'], true),
  ('phishing', 'Phishing & Malware Threat Feed (Rule #001)', ARRAY['amtso.org'], true),
  ('custom_nextdns', 'Dynamic NextDNS Blocklist (Rule #201)', ARRAY['instagram.com'], true)
on conflict (rule_key) do nothing;

-- =============================================================================
-- 3. REGISTERED DEVICES (MAC NAC & TRAFFIC ENGINEERING / QOS)
-- =============================================================================
create table if not exists registered_devices (
  id uuid default gen_random_uuid() primary key,
  student_id text not null,
  device_name text not null,
  mac_address text not null unique,
  last_ip text,
  status text default 'pending',
  speed_limit_mbps numeric default 5,
  quota_mb numeric default 3072,
  used_mb numeric default 0,
  is_throttled boolean default false,
  tether_suspected boolean default false,
  tether_policy text default 'allow',
  last_seen timestamptz,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

alter table registered_devices add column if not exists tether_suspected boolean default false;
alter table registered_devices add column if not exists tether_policy text default 'allow';
alter table registered_devices add column if not exists last_seen timestamptz;

create index if not exists idx_registered_devices_student_id
  on registered_devices (student_id);

-- =============================================================================
-- 4. SECURITY DEFINER RPC FUNCTIONS FOR STUDENT PORTAL
-- =============================================================================
create or replace function devices_by_nim(p_nim text)
returns table (
  id uuid,
  student_id text,
  device_name text,
  mac_address text,
  status text,
  speed_limit_mbps numeric,
  quota_mb numeric,
  used_mb numeric,
  is_throttled boolean,
  last_ip text
)
language sql
security definer
set search_path = public
as $$
  select
    id,
    student_id,
    device_name,
    mac_address,
    status,
    speed_limit_mbps,
    quota_mb,
    used_mb,
    is_throttled,
    last_ip
  from registered_devices
  where student_id = p_nim
  order by created_at asc;
$$;

create or replace function device_status(p_mac text)
returns table (
  status text,
  speed_limit_mbps numeric,
  quota_mb numeric
)
language sql
security definer
set search_path = public
as $$
  select
    status,
    speed_limit_mbps,
    quota_mb
  from registered_devices
  where upper(mac_address) = upper(p_mac)
  limit 1;
$$;

create or replace function count_devices_for_nim(p_nim text)
returns integer
language sql
security definer
set search_path = public
as $$
  select count(*)::integer
  from registered_devices
  where student_id = p_nim;
$$;

grant execute on function devices_by_nim(text) to anon, authenticated;
grant execute on function device_status(text) to anon, authenticated;
grant execute on function count_devices_for_nim(text) to anon, authenticated;

-- =============================================================================
-- 5. ROW LEVEL SECURITY (RLS) POLICIES
--    - Local gateways use SUPABASE_SERVICE_KEY (bypasses RLS automatically)
--    - Admin Console signs in via Supabase Auth (authenticated role)
--    - Student Portal runs unauthenticated (anon role) with least-privilege rules
-- =============================================================================
alter table unblock_requests enable row level security;
drop policy if exists "Public access unblock_requests" on unblock_requests;
drop policy if exists "Students can submit pending unblock requests" on unblock_requests;
drop policy if exists "Students can poll unblock request status" on unblock_requests;
drop policy if exists "Admins manage unblock_requests" on unblock_requests;

create policy "Students can submit pending unblock requests" on unblock_requests
  for insert to anon
  with check (status = 'pending');

create policy "Students can poll unblock request status" on unblock_requests
  for select to anon
  using (true);

create policy "Admins manage unblock_requests" on unblock_requests
  for all to authenticated
  using (true)
  with check (true);

alter table policy_rules enable row level security;
drop policy if exists "Public access policy_rules" on policy_rules;
drop policy if exists "Admins manage policy_rules" on policy_rules;

create policy "Admins manage policy_rules" on policy_rules
  for all to authenticated
  using (true)
  with check (true);

alter table registered_devices enable row level security;
drop policy if exists "Public access registered_devices" on registered_devices;
drop policy if exists "Students can register up to 2 pending devices" on registered_devices;
drop policy if exists "Admins manage registered_devices" on registered_devices;

create policy "Students can register up to 2 pending devices" on registered_devices
  for insert to anon
  with check (
    status = 'pending'
    and speed_limit_mbps = 5
    and quota_mb = 3072
    and count_devices_for_nim(student_id) < 2
  );

create policy "Admins manage registered_devices" on registered_devices
  for all to authenticated
  using (true)
  with check (true);
