begin;

create function public.reset_admin_password(p_user uuid, p_password text)
returns void language plpgsql security definer set search_path=public as $$
begin
 if not is_platform_admin() or not has_permission('users.manage') then
  raise exception 'Sem permissão para redefinir senhas de administradores';
 end if;
 if p_user=auth.uid() then
  raise exception 'Outro administrador deve redefinir sua senha';
 end if;
 if p_password is null or length(p_password)<10 or octet_length(p_password)>72 then
  raise exception 'A senha deve ter pelo menos 10 caracteres e no máximo 72 bytes';
 end if;

 -- Lock the Auth row first, matching the native password-change trigger's lock order.
 perform 1 from auth.users where id=p_user for update;
 if not found then raise exception 'Conta indisponível'; end if;
 perform 1 from profiles p join roles r on r.id=p.role_id
 where p.id=p_user and p.active and p.deleted_at is null and r.system and r.name='Administrador'
 for update of p;
 if not found then raise exception 'Administrador indisponível'; end if;

 update auth.users set encrypted_password=extensions.crypt(p_password,extensions.gen_salt('bf',10)),
  recovery_token='', recovery_sent_at=null, updated_at=now() where id=p_user;
 -- The native trigger clears this flag on password updates, so set it after the update.
 update profiles set must_change_password=true where id=p_user;
 delete from auth.refresh_tokens where user_id::text=p_user::text;
 delete from auth.sessions where user_id=p_user;
 perform audit('user.password_reset',p_user::text);
end $$;

revoke execute on function public.reset_admin_password(uuid,text) from public,anon;
grant execute on function public.reset_admin_password(uuid,text) to authenticated;

commit;
