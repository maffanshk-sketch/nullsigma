-- Run AFTER schema.sql, in Supabase > SQL Editor.
grant select on members,settings,invites,messages,dms,blocks,reports,removal_requests to authenticated;
grant insert(body,announcement), delete on messages to authenticated;
grant insert(recipient,ciphertext,iv) on dms to authenticated;
grant insert(blocked), delete on blocks to authenticated;
grant insert on removal_requests to authenticated;
grant update(status) on members to authenticated;
grant update(registration,paused,maintenance,slow_seconds) on settings to authenticated;
grant update(revoked) on invites to authenticated;
grant update(resolved), delete on reports to authenticated;

create function check_name(t text, u text) returns text
language plpgsql stable security definer set search_path=public,extensions as $$
begin
  if not (select registration from settings) or not exists(select 1 from invites
     where token_hash=encode(digest(t,'sha256'),'hex')
     and used_at is null and not revoked and expires_at>now()) then return 'invalid'; end if;
  if upper(u)='ADMIN' or exists(select 1 from members where username=upper(u)) then return 'taken'; end if;
  return 'ok';
end $$;
create function server_now() returns timestamptz language sql stable as $$ select now() $$;
grant execute on all functions in schema public to authenticated;
grant execute on function check_name(text,text) to anon;
