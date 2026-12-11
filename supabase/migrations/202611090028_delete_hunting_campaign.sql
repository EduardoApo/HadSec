begin;

create function public.delete_hunting_campaign(p_campaign uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
 if not is_platform_admin() then
  raise exception 'Apenas administradores podem excluir campanhas';
 end if;

 update operational_subjects s set archived=true, updated_at=now()
 where s.id=p_campaign and s.kind='campaign' and not s.archived
 and exists(select 1 from hunting_campaigns c where c.id=s.id);
 if not found then
  raise exception 'Campanha indisponível';
 end if;

 perform audit('hunting.campaign_deleted',p_campaign::text);
 return true;
end $$;

revoke all on function public.delete_hunting_campaign(uuid) from public,anon;
grant execute on function public.delete_hunting_campaign(uuid) to authenticated;

commit;
