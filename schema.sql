-- NULL:Σ Stage 1. Run once in Supabase > SQL Editor.
create extension if not exists pgcrypto with schema extensions;
create extension if not exists pg_cron;

create table members(
  id uuid primary key,  -- no cascade: usernames stay reserved forever
  username text not null unique check (username ~ '^[A-Z]{5}$'),
  avatar int not null check (avatar between 1 and 8),
  role text not null default 'member' check (role in ('member','admin')),
  status text not null default 'active' check (status in ('active','suspended','banned','removed')),
  public_key text);
create table settings(
  one bool primary key default true check (one),
  gate_hash text, registration bool default true,
  paused bool default false, maintenance bool default false,
  slow_seconds int default 2);
insert into settings default values;
create table invites(
  id bigint generated always as identity primary key,
  token_hash text unique not null, created_by uuid references members,
  expires_at timestamptz not null default now()+interval '24 hours',
  used_at timestamptz, revoked bool default false);
create table messages(
  id bigint generated always as identity primary key,
  sender uuid not null default auth.uid() references members,
  body text not null check (char_length(body) between 1 and 500),
  announcement bool not null default false,
  created_at timestamptz, expires_at timestamptz);
create table dms(
  id bigint generated always as identity primary key,
  sender uuid not null default auth.uid() references members,
  recipient uuid not null references members,
  ciphertext text not null check (char_length(ciphertext) < 4000),
  iv text not null check (char_length(iv) < 40),
  created_at timestamptz, expires_at timestamptz);
create table blocks(
  blocker uuid default auth.uid() references members,
  blocked uuid references members, primary key(blocker,blocked));
create table reports(
  id bigint generated always as identity primary key,
  reporter uuid references members, reported uuid references members,
  evidence text check (char_length(evidence) <= 2000),
  source text, created_at timestamptz default now(), resolved bool default false);
create table removal_requests(
  member uuid primary key default auth.uid() references members,
  created_at timestamptz default now());

create function is_active() returns bool language sql stable security definer set search_path=public as
$$ select exists(select 1 from members m, settings s where m.id=auth.uid() and m.status='active'
   and (not s.maintenance or m.role='admin')) $$;
-- admin powers require two-factor login (aal2)
create function is_admin() returns bool language sql stable security definer set search_path=public as
$$ select is_active() and coalesce(auth.jwt()->>'aal','')='aal2'
   and exists(select 1 from members where id=auth.uid() and role='admin') $$;
create function is_blocked(a uuid,b uuid) returns bool language sql stable security definer set search_path=public as
$$ select exists(select 1 from blocks where (blocker=a and blocked=b) or (blocker=b and blocked=a)) $$;

-- registration: all checks happen in one server transaction
create function register() returns trigger language plpgsql security definer set search_path=public,extensions as $$
declare d jsonb := new.raw_user_meta_data; u text := upper(d->>'username'); s settings; i bigint;
begin
  select * into s from settings;
  if not s.registration then raise exception 'Registration is closed'; end if;
  if s.gate_hash is null or crypt(coalesce(d->>'gate',''),s.gate_hash)<>s.gate_hash then
    raise exception 'Wrong invitation password'; end if;
  if u is null or u='ADMIN' or new.email<>lower(u)||'@members.nullsigma.invalid' then
    raise exception 'Invalid username'; end if;
  update invites set used_at=now()
   where token_hash=encode(digest(coalesce(d->>'invite',''),'sha256'),'hex')
   and used_at is null and not revoked and expires_at>now() returning id into i;
  if i is null then raise exception 'Invitation invalid or expired'; end if;
  insert into members(id,username,avatar) values(new.id,u,(d->>'avatar')::int);
  new.raw_user_meta_data := d - 'gate' - 'invite';
  return new;
end $$;
create trigger register before insert on auth.users for each row execute function register();
create function scrub() returns trigger language plpgsql as
$$ begin new.raw_user_meta_data := new.raw_user_meta_data - 'gate' - 'invite'; return new; end $$;
create trigger scrub before update on auth.users for each row execute function scrub();

-- the server sets the timer; clients cannot
create function stamp() returns trigger language plpgsql security definer set search_path=public as $$
begin
  new.created_at := now(); new.expires_at := now()+interval '5 minutes';
  if tg_table_name='messages' then
    perform pg_advisory_xact_lock(hashtext(new.sender::text));
    if new.body ~* '(https?://|www\.|[a-z0-9-]+\.(com|net|org|io|me|co|ly|gg)\M)' then
      raise exception 'Links are not allowed'; end if;
    if not is_admin() and exists(select 1 from messages where sender=new.sender
      and created_at > now()-make_interval(secs=>(select slow_seconds from settings))) then
      raise exception 'Slow down'; end if;
  end if;
  return new;
end $$;
create trigger stamp before insert on messages for each row execute function stamp();
create trigger stamp before insert on dms for each row execute function stamp();

create function create_invite() returns text language plpgsql security definer set search_path=public,extensions as $$
declare t text := encode(gen_random_bytes(24),'hex');
begin
  if not is_active() then raise exception 'Not allowed'; end if;
  insert into invites(token_hash,created_by) values(encode(digest(t,'sha256'),'hex'),auth.uid());
  return t;
end $$;
create function report_message(msg bigint) returns void language sql security definer set search_path=public as
$$ insert into reports(reporter,reported,evidence,source)
   select auth.uid(),sender,body,'public' from messages where id=msg and expires_at>now() and is_active() $$;
-- DM evidence is supplied by the reporter; the server cannot verify it
create function report_member(who uuid, proof text) returns void language sql security definer set search_path=public as
$$ insert into reports(reporter,reported,evidence,source) select auth.uid(),who,proof,'member/dm' where is_active() $$;
create function set_key(k text) returns void language sql security definer set search_path=public as
$$ update members set public_key=k where id=auth.uid() and is_active() $$;
create function set_avatar(a int) returns void language sql security definer set search_path=public as
$$ update members set avatar=a where id=auth.uid() and is_active() $$;
create function set_gate(p text) returns void language plpgsql security definer set search_path=public,extensions as $$
begin if not is_admin() then raise exception 'Not allowed'; end if;
  update settings set gate_hash=crypt(p,gen_salt('bf',12)) where one; end $$;

create function public_state() returns table(paused bool, maintenance bool)
language sql stable security definer set search_path=public as
$$ select paused, maintenance from settings $$;

alter table members enable row level security;
alter table settings enable row level security;
alter table invites enable row level security;
alter table messages enable row level security;
alter table dms enable row level security;
alter table blocks enable row level security;
alter table reports enable row level security;
alter table removal_requests enable row level security;

create policy r on members for select using (is_active() or id=auth.uid());
create policy a on members for update using (is_admin());
create policy a on settings for all using (is_admin());
create policy a on invites for all using (is_admin());
create policy r on messages for select using (is_active() and expires_at>now() and not is_blocked(auth.uid(),sender));
create policy w on messages for insert with check (is_active() and sender=auth.uid()
  and (is_admin() or (not announcement and not (select paused from public_state()))));
create policy a on messages for delete using (is_admin());
create policy r on dms for select using (is_active() and expires_at>now()
  and auth.uid() in (sender,recipient) and not is_blocked(sender,recipient));
create policy w on dms for insert with check (is_active() and sender=auth.uid()
  and not is_blocked(sender,recipient));
create policy o on blocks for all using (blocker=auth.uid()) with check (blocker=auth.uid() and is_active());
create policy a on reports for all using (is_admin());
create policy w on removal_requests for insert with check (member=auth.uid());
create policy a on removal_requests for select using (is_admin());

alter publication supabase_realtime add table messages, dms;
select cron.schedule('purge','* * * * *',
  $$delete from public.messages where expires_at<=now(); delete from public.dms where expires_at<=now()$$);
