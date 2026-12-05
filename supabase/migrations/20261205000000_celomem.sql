-- celomem: end-to-end encrypted file sharing. The whole database schema.
--
-- Run it once in the Supabase SQL editor (or with `supabase db push`). Later
-- versions of celomem add files next to this one; run those in order.
--
-- File contents and file paths are encrypted on the uploader's machine. The
-- server only stores ciphertext (in the bucket) and the metadata below. The
-- decryption key travels in the link's #fragment, which browsers never send to
-- the server. See docs/protocol.md.
--
-- Every table has RLS enabled and no policies: only the secret (service_role)
-- key, used by the server, can read or write them.

-- A shared (pseudo) directory. Files inside it carry their own nested paths.
create table celomem_dirs (
  id uuid primary key default gen_random_uuid(),
  name text not null unique
    check (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
  -- Random salt (base64url). The directory key is HKDF(owner secret, key_salt),
  -- so only a machine holding the owner's private key can derive it.
  key_salt text not null,
  -- Email the owner on every new visitor (`celomem toggle-notify`).
  notify boolean not null default false,
  -- Quickshare: deleted ephemeral_minutes after the first download starts,
  -- or at delete_at if nobody downloads it (lib/celomem/sweep.ts).
  ephemeral_minutes integer check (ephemeral_minutes > 0),
  delete_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index celomem_dirs_delete_at_idx on celomem_dirs (delete_at) where delete_at is not null;

create table celomem_files (
  id uuid primary key default gen_random_uuid(),
  dir_id uuid not null references celomem_dirs(id) on delete cascade,
  -- HMAC of the plaintext path under a key derived from the directory key.
  -- Lets the database enforce "one file per path" without seeing the path.
  path_mac text not null,
  -- AES-256-GCM encrypted path, e.g. "photos/2026/a.jpg" (base64url).
  path_enc text not null,
  -- Per-file random salt for the file's content key (base64url).
  content_salt text not null,
  size bigint not null check (size >= 0),
  chunk_size integer not null check (chunk_size > 0 and chunk_size <= 4194304),
  chunk_count integer not null check (chunk_count > 0),
  status text not null default 'uploading'
    check (status in ('uploading', 'ready')),
  created_at timestamptz not null default now(),
  completed_at timestamptz
);

-- Only one finished file per path. Uploads in progress may overlap an existing
-- file at the same path; finishing the upload replaces the old one.
create unique index celomem_files_ready_path_idx
  on celomem_files (dir_id, path_mac) where status = 'ready';
create index celomem_files_dir_idx on celomem_files (dir_id);

-- A share link. The token itself is never stored, only its SHA-256.
create table celomem_tokens (
  id uuid primary key default gen_random_uuid(),
  dir_id uuid not null references celomem_dirs(id) on delete cascade,
  token_hash text not null unique,
  token_hint text not null,           -- first 6 characters, for the CLI
  max_uses integer not null default 1 check (max_uses > 0),  -- --ttl
  uses integer not null default 0 check (uses >= 0),
  session_minutes integer not null default 30                -- --timeout
    check (session_minutes > 0),
  ip_reuse boolean not null default true,                    -- --no-ip-reuse
  source text,                        -- --source the link was created with
  expires_at timestamptz,             -- --expires (null = never)
  revoked_at timestamptz,
  -- The token encrypted by the CLI with a key derived from the share's key,
  -- so `link show` can rebuild the link. The server can't read it.
  token_enc text,
  created_at timestamptz not null default now()
);

create index celomem_tokens_dir_idx on celomem_tokens (dir_id);

-- One consumption of a token: a visitor (browser + IP) and its access window.
create table celomem_sessions (
  id uuid primary key default gen_random_uuid(),
  token_id uuid not null references celomem_tokens(id) on delete cascade,
  -- SHA-256 of the session cookies bound to this session. A second browser on
  -- the same IP joins the existing session instead of consuming a new use.
  cookie_hashes text[] not null,
  ip text not null,
  source text,
  started_at timestamptz not null default now(),
  expires_at timestamptz not null,
  user_agent text,
  country text,
  region text,
  city text,
  postal_code text,
  latitude double precision,
  longitude double precision,
  timezone text,
  language text,
  referrer text
);

create index celomem_sessions_cookie_idx on celomem_sessions using gin (cookie_hashes);
create index celomem_sessions_token_ip_idx on celomem_sessions (token_id, ip, expires_at desc);

-- `celomem ask`: one-off upload links (/celomem/upload/<token>#<key>).
-- Whoever opens the link uploads files, encrypted in their browser with the
-- key from the #fragment. The CLI downloads and decrypts them, then closes the
-- ask, which deletes the ciphertext. The ask only accepts uploads while the
-- CLI keeps sending heartbeats, so a killed CLI makes the link stop working
-- within seconds.

create table celomem_asks (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique,
  token_hint text not null,
  -- Encrypted name of the receiving folder, shown on the upload page.
  label_enc text,
  status text not null default 'open'
    check (status in ('open', 'complete', 'closed', 'cancelled', 'expired')),
  max_bytes bigint not null check (max_bytes > 0),
  max_files integer not null check (max_files > 0),
  -- The first browser to open the link claims it (cookie, and its IP).
  claim_cookie_hashes text[] not null default '{}',
  claim_ip text,
  claimed_at timestamptz,
  visitor jsonb,
  heartbeat_at timestamptz not null default now(),
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  completed_at timestamptz,
  ended_at timestamptz,
  -- True once its blobs and file rows are gone.
  cleaned boolean not null default false
);

create index celomem_asks_pending_idx on celomem_asks (heartbeat_at) where not cleaned;

create table celomem_ask_files (
  id uuid primary key default gen_random_uuid(),
  ask_id uuid not null references celomem_asks(id) on delete cascade,
  path_enc text not null,
  content_salt text not null,
  size bigint not null check (size >= 0),
  chunk_size integer not null check (chunk_size > 0 and chunk_size <= 4194304),
  chunk_count integer not null check (chunk_count > 0),
  uploaded_bytes bigint not null default 0,
  status text not null default 'uploading' check (status in ('uploading', 'ready')),
  created_at timestamptz not null default now()
);

create index celomem_ask_files_ask_idx on celomem_ask_files (ask_id);

-- Every access attempt: who, from where, which link, which ?source=.
-- Kept when directories or links are deleted (foreign keys set to null).
create table celomem_access_log (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  -- open (consumed a use), resume (refresh / same IP), download, denied
  event text not null,
  reason text,                        -- why it was denied, or how it resumed
  dir_name text,
  token_id uuid references celomem_tokens(id) on delete set null,
  token_hint text,
  session_id uuid references celomem_sessions(id) on delete set null,
  file_id uuid,
  ask_id uuid references celomem_asks(id) on delete set null,
  source text,
  ip text,
  user_agent text,
  country text,
  region text,
  city text,
  postal_code text,
  latitude double precision,
  longitude double precision,
  timezone text,
  language text,
  referrer text
);

create index celomem_access_log_created_idx on celomem_access_log (created_at desc);
create index celomem_access_log_dir_idx on celomem_access_log (dir_name, created_at desc);
create index celomem_access_log_token_idx on celomem_access_log (token_id);

-- Per-directory totals for `celomem ls`. security_invoker keeps RLS in force,
-- so the publishable (anon) key still sees nothing.
create view celomem_dir_overview with (security_invoker = true) as
select
  d.id,
  d.name,
  d.created_at,
  d.updated_at,
  (select count(*) from celomem_files f
    where f.dir_id = d.id and f.status = 'ready') as files,
  (select coalesce(sum(f.size), 0) from celomem_files f
    where f.dir_id = d.id and f.status = 'ready') as bytes,
  (select count(*) from celomem_files f
    where f.dir_id = d.id and f.status = 'uploading') as uploading,
  (select count(*) from celomem_tokens t where t.dir_id = d.id) as links,
  (select count(*) from celomem_tokens t
    where t.dir_id = d.id and t.revoked_at is null and t.uses < t.max_uses
      and (t.expires_at is null or t.expires_at > now())) as open_links,
  d.notify,
  d.ephemeral_minutes,
  d.delete_at
from celomem_dirs d;

revoke all on celomem_dir_overview from anon, authenticated;

alter table celomem_dirs enable row level security;
alter table celomem_files enable row level security;
alter table celomem_tokens enable row level security;
alter table celomem_sessions enable row level security;
alter table celomem_access_log enable row level security;
alter table celomem_asks enable row level security;
alter table celomem_ask_files enable row level security;

-- Opens (or, with p_consume = false, only checks) a share link for a visitor.
--
-- 1. The browser's session cookie belongs to an active session: resume it.
-- 2. The IP already has an active session for this link (and ip_reuse is on):
--    resume it and bind the new browser to it. Refreshes never consume uses.
-- 3. Otherwise consume one use, if any are left, and start a new session that
--    ends session_minutes from now.
--
-- The token row is locked, so concurrent visitors cannot over-consume.
create or replace function celomem_open(
  p_dir text,
  p_token_hash text,
  p_cookie_hash text,
  p_new_cookie_hash text,
  p_ip text,
  p_consume boolean,
  p_visitor jsonb
) returns jsonb
language plpgsql
set search_path = public
as $$
declare
  t celomem_tokens%rowtype;
  s celomem_sessions%rowtype;
  found_session boolean := false;
  via text;
begin
  if p_consume then
    select tk.* into t
    from celomem_tokens tk
    join celomem_dirs d on d.id = tk.dir_id
    where tk.token_hash = p_token_hash and d.name = p_dir
    for update of tk;
  else
    select tk.* into t
    from celomem_tokens tk
    join celomem_dirs d on d.id = tk.dir_id
    where tk.token_hash = p_token_hash and d.name = p_dir;
  end if;

  if not found then
    return jsonb_build_object('status', 'denied', 'reason', 'invalid');
  end if;
  if t.revoked_at is not null then
    return jsonb_build_object('status', 'denied', 'reason', 'revoked',
      'token_id', t.id, 'token_hint', t.token_hint);
  end if;
  if t.expires_at is not null and t.expires_at <= now() then
    return jsonb_build_object('status', 'denied', 'reason', 'link_expired',
      'token_id', t.id, 'token_hint', t.token_hint);
  end if;

  if p_cookie_hash is not null then
    select * into s from celomem_sessions
    where token_id = t.id
      and p_cookie_hash = any(cookie_hashes)
      and expires_at > now()
    order by started_at desc
    limit 1;
    if found then
      found_session := true;
      via := 'cookie';
    end if;
  end if;

  if not found_session and t.ip_reuse then
    select * into s from celomem_sessions
    where token_id = t.id and ip = p_ip and expires_at > now()
    order by started_at desc
    limit 1;
    if found then
      found_session := true;
      via := 'ip';
      if p_consume and p_new_cookie_hash is not null then
        update celomem_sessions
        set cookie_hashes = array_append(cookie_hashes, p_new_cookie_hash)
        where id = s.id;
      end if;
    end if;
  end if;

  if found_session then
    return jsonb_build_object(
      'status', 'active', 'resumed', true, 'via', via,
      'set_cookie', via = 'ip',
      'session_id', s.id, 'expires_at', s.expires_at,
      'token_id', t.id, 'token_hint', t.token_hint, 'dir_id', t.dir_id);
  end if;

  if t.uses >= t.max_uses then
    return jsonb_build_object('status', 'denied', 'reason', 'exhausted',
      'token_id', t.id, 'token_hint', t.token_hint);
  end if;

  if not p_consume then
    return jsonb_build_object('status', 'available',
      'token_id', t.id, 'token_hint', t.token_hint);
  end if;

  update celomem_tokens set uses = uses + 1 where id = t.id;

  insert into celomem_sessions (
    token_id, cookie_hashes, ip, source, expires_at,
    user_agent, country, region, city, postal_code, latitude, longitude,
    timezone, language, referrer
  ) values (
    t.id, array[p_new_cookie_hash], p_ip, p_visitor->>'source',
    now() + make_interval(mins => t.session_minutes),
    p_visitor->>'user_agent', p_visitor->>'country', p_visitor->>'region',
    p_visitor->>'city', p_visitor->>'postal_code',
    (p_visitor->>'latitude')::double precision,
    (p_visitor->>'longitude')::double precision,
    p_visitor->>'timezone', p_visitor->>'language', p_visitor->>'referrer'
  ) returning * into s;

  return jsonb_build_object(
    'status', 'active', 'resumed', false, 'via', 'new', 'set_cookie', true,
    'session_id', s.id, 'expires_at', s.expires_at,
    'token_id', t.id, 'token_hint', t.token_hint, 'dir_id', t.dir_id,
    'uses', t.uses + 1, 'max_uses', t.max_uses);
end;
$$;

-- The active session a download request belongs to, or no row (=> 403).
create or replace function celomem_session(
  p_dir text,
  p_token_hash text,
  p_cookie_hash text
) returns table (
  session_id uuid,
  token_id uuid,
  token_hint text,
  dir_id uuid,
  expires_at timestamptz,
  source text
)
language sql
stable
set search_path = public
as $$
  select s.id, t.id, t.token_hint, d.id, s.expires_at, s.source
  from celomem_tokens t
  join celomem_dirs d on d.id = t.dir_id
  join celomem_sessions s on s.token_id = t.id
  where t.token_hash = p_token_hash
    and d.name = p_dir
    and t.revoked_at is null
    and (t.expires_at is null or t.expires_at > now())
    and p_cookie_hash = any(s.cookie_hashes)
    and s.expires_at > now()
  order by s.started_at desc
  limit 1;
$$;

-- Functions are executable by PUBLIC by default, which PostgREST would expose
-- to the anon key. Only the server (service role) may call these.
revoke all on function celomem_open(text, text, text, text, text, boolean, jsonb)
  from public, anon, authenticated;
revoke all on function celomem_session(text, text, text)
  from public, anon, authenticated;
grant execute on function celomem_open(text, text, text, text, text, boolean, jsonb)
  to service_role;
grant execute on function celomem_session(text, text, text) to service_role;

-- Checks a visitor's access to an ask.
--   p_mode 'peek'  : may this visitor open the page? (no writes except expiry)
--   p_mode 'claim' : open it; the first visitor claims the ask
--   p_mode 'use'   : upload; only the claiming browser (or its IP)
-- An ask whose CLI stopped sending heartbeats is marked expired here.
create or replace function celomem_ask_access(
  p_token_hash text,
  p_cookie_hash text,
  p_new_cookie_hash text,
  p_ip text,
  p_mode text,
  p_visitor jsonb,
  p_heartbeat_seconds integer
) returns jsonb
language plpgsql
set search_path = public
as $$
declare
  a celomem_asks%rowtype;
begin
  select * into a from celomem_asks where token_hash = p_token_hash for update;
  if not found then
    return jsonb_build_object('status', 'denied', 'reason', 'invalid');
  end if;

  if a.status in ('open', 'complete') and (
       a.heartbeat_at < now() - make_interval(secs => p_heartbeat_seconds)
       or (a.expires_at is not null and a.expires_at <= now())) then
    update celomem_asks set status = 'expired', ended_at = now() where id = a.id;
    a.status := 'expired';
  end if;

  if a.status <> 'open' then
    return jsonb_build_object('status', 'denied', 'ask_id', a.id, 'token_hint', a.token_hint,
      'reason', case a.status
        when 'complete' then 'complete'
        when 'closed' then 'received'
        when 'cancelled' then 'cancelled'
        else 'expired' end);
  end if;

  if a.claimed_at is null then
    if p_mode = 'peek' then
      return jsonb_build_object('status', 'ok', 'ask_id', a.id, 'token_hint', a.token_hint);
    end if;
    if p_mode = 'use' then
      return jsonb_build_object('status', 'denied', 'reason', 'not_opened',
        'ask_id', a.id, 'token_hint', a.token_hint);
    end if;
    update celomem_asks
    set claim_cookie_hashes = array[p_new_cookie_hash], claim_ip = p_ip,
        claimed_at = now(), visitor = p_visitor
    where id = a.id;
    return jsonb_build_object('status', 'ok', 'via', 'new', 'set_cookie', true,
      'ask_id', a.id, 'token_hint', a.token_hint);
  end if;

  if p_cookie_hash is not null and p_cookie_hash = any(a.claim_cookie_hashes) then
    return jsonb_build_object('status', 'ok', 'via', 'cookie',
      'ask_id', a.id, 'token_hint', a.token_hint);
  end if;

  if a.claim_ip = p_ip then
    if p_mode = 'claim' and p_new_cookie_hash is not null then
      update celomem_asks
      set claim_cookie_hashes = array_append(claim_cookie_hashes, p_new_cookie_hash)
      where id = a.id;
    end if;
    return jsonb_build_object('status', 'ok', 'via', 'ip', 'set_cookie', p_mode = 'claim',
      'ask_id', a.id, 'token_hint', a.token_hint);
  end if;

  return jsonb_build_object('status', 'denied', 'reason', 'in_use',
    'ask_id', a.id, 'token_hint', a.token_hint);
end;
$$;

-- Upload progress, for the waiting CLI.
create or replace function celomem_ask_progress(p_file_id uuid, p_bytes bigint)
returns void
language sql
set search_path = public
as $$
  update celomem_ask_files
  set uploaded_bytes = least(size, uploaded_bytes + p_bytes)
  where id = p_file_id;
$$;

revoke all on function celomem_ask_access(text, text, text, text, text, jsonb, integer)
  from public, anon, authenticated;
revoke all on function celomem_ask_progress(uuid, bigint)
  from public, anon, authenticated;
grant execute on function celomem_ask_access(text, text, text, text, text, jsonb, integer)
  to service_role;
grant execute on function celomem_ask_progress(uuid, bigint) to service_role;

-- Called when a visitor starts downloading: deletion moves up to
-- now + ephemeral_minutes (never later than an earlier delete_at).
create or replace function celomem_mark_downloaded(p_dir_id uuid)
returns void
language sql
set search_path = public
as $$
  update celomem_dirs
  set delete_at = least(coalesce(delete_at, 'infinity'::timestamptz),
                        now() + make_interval(mins => ephemeral_minutes))
  where id = p_dir_id and ephemeral_minutes is not null;
$$;

revoke all on function celomem_mark_downloaded(uuid) from public, anon, authenticated;
grant execute on function celomem_mark_downloaded(uuid) to service_role;

-- The schema version this database has. The server refuses to run against an
-- older one (see SCHEMA_VERSION in lib/celomem/config.ts). A later migration
-- replaces this function with the new number.
-- `set search_path` (as on every function here) also keeps Postgres from
-- inlining it: an inlined call skips the EXECUTE check when PostgREST reuses a
-- plan that service_role prepared, which would let the publishable key call it.
create or replace function celomem_schema_version()
returns integer
language sql
stable
set search_path = public
as $$ select 1 $$;

revoke all on function celomem_schema_version() from public, anon, authenticated;
grant execute on function celomem_schema_version() to service_role;
