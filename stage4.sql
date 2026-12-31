-- NULL:Σ Stage 4. Run once, after stage2.sql.
alter table members add column muted bool not null default false;
create table events(id bigint generated always as identity primary key,
  at timestamptz not null default now(), actor uuid default auth.uid(), what text not null);
alter table events enable row level security;
create policy a on events for select using (is_admin());
grant select on events to authenticated;

-- mute and private-message rate limit
create function guard() returns trigger language plpgsql security definer set search_path=public as $$
begin
  if exists(select 1 from members where id=new.sender and muted) then raise exception 'You are muted'; end if;
  if tg_table_name='dms' then
    if (select count(*) from dms where sender=new.sender and created_at>now()-interval '10 seconds')>=8 then
      raise exception 'Slow down'; end if;
  end if;
  return new;
end $$;
create trigger guard before insert on messages for each row execute function guard();
create trigger guard before insert on dms for each row execute function guard();

create function log_settings() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into events(what) values (format('Settings: registration=%s paused=%s maintenance=%s slow=%s%s',
    new.registration,new.paused,new.maintenance,new.slow_seconds,
    case when new.gate_hash is distinct from old.gate_hash then ', invitation password changed' else '' end));
  return new;
end $$;
create trigger log_settings after update on settings for each row execute function log_settings();

create function admin_member(who uuid, act text) returns void language plpgsql security definer set search_path=public as $$
declare n text;
begin
  if not is_admin() then raise exception 'Not allowed'; end if;
  select username into n from members where id=who and role<>'admin' and status<>'removed';
  if n is null then raise exception 'Not possible for this account'; end if;
  if act in ('active','suspended','banned') then update members set status=act where id=who;
  elsif act='mute' then update members set muted=true where id=who;
  elsif act='unmute' then update members set muted=false where id=who;
  elsif act='remove' then
    update members set status='removed', public_key=null where id=who;
    delete from messages where sender=who;
    delete from dms where sender=who or recipient=who;
    delete from blocks where blocker=who or blocked=who;
    delete from removal_requests where member=who;
    delete from auth.users where id=who;
  elsif act<>'signout' then raise exception 'Unknown action';
  end if;
  if act in ('suspended','banned','signout') then delete from auth.sessions where user_id=who; end if;
  insert into events(what) values (n||': '||act);
end $$;

create function admin_lockdown(lock bool) returns void language plpgsql security definer set search_path=public as $$
begin
  if not is_admin() then raise exception 'Not allowed'; end if;
  update settings set registration=not lock, paused=lock, maintenance=lock where one;
  if lock then
    update invites set revoked=true where used_at is null;
    delete from auth.sessions where user_id in (select id from members where role<>'admin');
  end if;
  insert into events(what) values (case when lock then 'LOCKDOWN started' else 'Lockdown lifted' end);
end $$;

create function admin_status() returns jsonb language plpgsql security definer set search_path=public as $$
begin
  if not is_admin() then raise exception 'Not allowed'; end if;
  return jsonb_build_object(
    'members',(select count(*) from members where status='active'),
    'messages',(select count(*) from messages where expires_at>now()),
    'reports',(select count(*) from reports where not resolved),
    'overdue',(select count(*) from messages where expires_at<now()-interval '2 minutes')
             +(select count(*) from dms where expires_at<now()-interval '2 minutes'),
    'sessions',(select coalesce(jsonb_agg(x),'[]') from (select created_at, user_agent, host(ip) ip
       from auth.sessions where user_id=auth.uid() order by created_at desc limit 10) x));
end $$;

select cron.schedule('tidy','0 3 * * *',
  $$delete from cron.job_run_details where end_time<now()-interval '1 day'; delete from public.events where at<now()-interval '90 days'$$);
grant execute on function admin_member(uuid,text), admin_lockdown(bool), admin_status() to authenticated;
