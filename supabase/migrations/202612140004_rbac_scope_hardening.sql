-- Prevent residual teacher-only resource policies from bypassing scoped permissions.
-- Keep global catalog, timetable, enrolment and report permissions admin-only.
create or replace function public.admin_set_role_permissions(p_role_key text, p_permission_keys text[])
returns void language plpgsql security definer set search_path = ''
as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  if p_role_key='admin' then raise exception 'Administrator permissions are always granted and cannot be delegated'; end if;
  if not exists(select 1 from public.app_roles where role_key=p_role_key) then raise exception 'Role not found'; end if;
  if exists(
    select 1 from unnest(coalesce(p_permission_keys,array[]::text[])) p(permission_key)
    where p.permission_key in ('courses.manage','schedule.manage','enrollments.manage','reports.read')
  ) then raise exception 'Global administration permissions cannot be delegated'; end if;
  delete from public.role_permissions where role_key=p_role_key;
  insert into public.role_permissions(role_key,permission_key)
  select p_role_key,permission_key from unnest(coalesce(p_permission_keys,array[]::text[])) as p(permission_key)
  on conflict do nothing;
end;
$$;

drop policy if exists "resources_teacher_insert" on public.course_resources;
drop policy if exists "resources_teacher_delete" on public.course_resources;
create policy "resources_course_manage_insert" on public.course_resources for insert to authenticated
with check(public.has_course_permission(course_id,'resources.manage.course') and created_by=(select auth.uid()));
create policy "resources_course_manage_delete" on public.course_resources for delete to authenticated
using(public.has_course_permission(course_id,'resources.manage.course'));
