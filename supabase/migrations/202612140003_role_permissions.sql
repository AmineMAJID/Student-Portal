-- Extensible RBAC: role catalog, permission catalog and scoped course-staff assignments.
create table if not exists public.app_roles (
  role_key text primary key check (role_key ~ '^[a-z][a-z0-9_]{1,39}$'),
  label text not null check (length(label) between 1 and 80),
  description text not null default '',
  is_system boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists public.app_permissions (
  permission_key text primary key check (permission_key ~ '^[a-z][a-z0-9_.]{1,79}$'),
  label text not null,
  description text not null default '',
  category text not null
);
create table if not exists public.role_permissions (
  role_key text not null references public.app_roles(role_key) on delete cascade,
  permission_key text not null references public.app_permissions(permission_key) on delete cascade,
  granted_at timestamptz not null default now(),
  primary key(role_key, permission_key)
);
create table if not exists public.course_staff (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  staff_id uuid not null references public.profiles(id) on delete cascade,
  assigned_by uuid not null default auth.uid() references public.profiles(id),
  assigned_at timestamptz not null default now(),
  unique(course_id, staff_id)
);

insert into public.app_roles(role_key,label,description,is_system) values
 ('student','Étudiant','Accès personnel aux cours suivis, devoirs, résultats et présences.',true),
 ('teacher','Enseignant','Gestion pédagogique de ses cours attribués.',true),
 ('surveillant','Surveillant','Suivi des séances et des présences pour les cours confiés.',true),
 ('admin','Administrateur','Administration complète du portail.',true)
on conflict(role_key) do update set label=excluded.label, description=excluded.description, is_system=true;

insert into public.app_permissions(permission_key,label,description,category) values
 ('portal.dashboard','Voir le tableau de bord','Accéder au tableau de bord du portail.','Portail'),
 ('courses.read','Consulter les cours','Consulter le catalogue des cours associés.','Cours'),
 ('courses.manage','Gérer tous les cours','Créer et modifier les cours du catalogue.','Administration'),
 ('schedule.read','Consulter l’emploi du temps','Consulter les séances des cours accessibles.','Cours'),
 ('schedule.manage','Planifier les séances','Créer, modifier et gérer tous les créneaux.','Administration'),
 ('assignments.read','Consulter les devoirs','Consulter les évaluations des cours accessibles.','Évaluations'),
 ('assignments.manage.course','Gérer les devoirs du cours','Créer et modifier les évaluations de cours confiés.','Évaluations'),
 ('submissions.submit','Remettre un devoir','Déposer et remplacer ses propres remises.','Évaluations'),
 ('submissions.read.course','Consulter les remises du cours','Lire les travaux remis dans les cours confiés.','Évaluations'),
 ('grades.read.own','Consulter ses notes','Lire uniquement ses propres résultats.','Notes'),
 ('grades.read.course','Consulter les notes du cours','Lire les résultats des étudiants des cours confiés.','Notes'),
 ('grades.manage.course','Saisir les notes du cours','Attribuer et modifier les notes de cours confiés.','Notes'),
 ('attendance.read.own','Consulter ses présences','Lire uniquement ses propres présences.','Présences'),
 ('attendance.read.course','Consulter les présences du cours','Lire les présences des cours confiés.','Présences'),
 ('attendance.manage.course','Saisir les présences du cours','Enregistrer et corriger les présences des cours confiés.','Présences'),
 ('students.read.course','Voir les étudiants du cours','Consulter le profil minimal des étudiants concernés.','Étudiants'),
 ('announcements.read','Consulter les annonces','Lire les annonces de cours accessibles.','Communication'),
 ('announcements.manage.course','Gérer les annonces du cours','Publier, modifier et supprimer les annonces des cours confiés.','Communication'),
 ('resources.read','Consulter les ressources','Télécharger les ressources des cours accessibles.','Ressources'),
 ('resources.manage.course','Gérer les ressources du cours','Déposer ou retirer des ressources de cours confiés.','Ressources'),
 ('profile.edit','Modifier son profil','Modifier son nom et son département.','Compte'),
 ('enrollments.manage','Gérer les inscriptions','Inscrire et retirer des étudiants des cours.','Administration'),
 ('reports.read','Consulter les rapports','Accéder aux indicateurs et rapports du portail.','Administration')
on conflict(permission_key) do update set label=excluded.label, description=excluded.description, category=excluded.category;

insert into public.role_permissions(role_key,permission_key)
select 'student', permission_key from public.app_permissions
where permission_key in ('portal.dashboard','courses.read','schedule.read','assignments.read','submissions.submit','grades.read.own','attendance.read.own','announcements.read','resources.read','profile.edit')
on conflict do nothing;
insert into public.role_permissions(role_key,permission_key)
select 'teacher', permission_key from public.app_permissions
where permission_key in ('portal.dashboard','courses.read','schedule.read','assignments.read','submissions.submit','grades.read.own','attendance.read.own','announcements.read','resources.read','profile.edit','students.read.course','submissions.read.course','grades.read.course','assignments.manage.course','grades.manage.course','attendance.read.course','attendance.manage.course','announcements.manage.course','resources.manage.course')
on conflict do nothing;
insert into public.role_permissions(role_key,permission_key)
select 'surveillant', permission_key from public.app_permissions
where permission_key in ('portal.dashboard','courses.read','schedule.read','assignments.read','announcements.read','resources.read','students.read.course','attendance.read.course','attendance.manage.course')
on conflict do nothing;

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles drop constraint if exists profiles_role_fkey;
alter table public.profiles add constraint profiles_role_fkey foreign key(role) references public.app_roles(role_key) on update cascade on delete restrict;

create or replace function public.has_permission(p_permission text)
returns boolean language sql stable security definer set search_path = ''
as $$
  select public.is_admin() or exists (
    select 1 from public.profiles p
    join public.role_permissions rp on rp.role_key=p.role
    where p.id=(select auth.uid()) and rp.permission_key=p_permission
  )
$$;
create or replace function public.has_course_permission(p_course uuid, p_permission text)
returns boolean language sql stable security definer set search_path = ''
as $$
  select public.is_admin() or (
    public.has_permission(p_permission) and (
      public.is_teacher_of(p_course) or exists(
        select 1 from public.course_staff cs where cs.course_id=p_course and cs.staff_id=(select auth.uid())
      )
    )
  )
$$;
create or replace function public.can_access_course(p_course uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
  select public.is_admin() or (
    public.has_permission('courses.read') and (
      public.is_teacher_of(p_course) or public.is_enrolled(p_course) or exists(
        select 1 from public.course_staff cs where cs.course_id=p_course and cs.staff_id=(select auth.uid())
      )
    )
  )
$$;
create or replace function public.admin_set_role_permissions(p_role_key text, p_permission_keys text[])
returns void language plpgsql security definer set search_path = ''
as $$
begin
  if not public.is_admin() then raise exception 'Administrator access required'; end if;
  if p_role_key='admin' then raise exception 'Administrator permissions are always granted and cannot be delegated'; end if;
  if not exists(select 1 from public.app_roles where role_key=p_role_key) then raise exception 'Role not found'; end if;
  if exists(select 1 from unnest(coalesce(p_permission_keys,array[]::text[])) p(permission_key)
            where p.permission_key in ('courses.manage','schedule.manage','enrollments.manage','reports.read')) then
    raise exception 'Global administration permissions cannot be delegated';
  end if;
  delete from public.role_permissions where role_key=p_role_key;
  insert into public.role_permissions(role_key,permission_key)
  select p_role_key, permission_key from unnest(coalesce(p_permission_keys,array[]::text[])) as p(permission_key)
  on conflict do nothing;
end;
$$;
revoke all on function public.has_permission(text) from public;
revoke all on function public.has_course_permission(uuid,text) from public;
revoke all on function public.admin_set_role_permissions(text,text[]) from public;
grant execute on function public.has_permission(text), public.has_course_permission(uuid,text), public.admin_set_role_permissions(text,text[]) to authenticated;

create or replace function public.guard_role_catalog()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op='DELETE' and old.is_system then raise exception 'System roles cannot be deleted'; end if;
  if tg_op='UPDATE' and old.is_system and new.role_key is distinct from old.role_key then raise exception 'System role keys cannot be changed'; end if;
  if tg_op='DELETE' then return old; end if;
  return new;
end;
$$;
create trigger guard_role_catalog before update or delete on public.app_roles for each row execute function public.guard_role_catalog();

alter table public.app_roles enable row level security;
alter table public.app_permissions enable row level security;
alter table public.role_permissions enable row level security;
alter table public.course_staff enable row level security;
create policy "roles_read_authenticated" on public.app_roles for select to authenticated using(true);
create policy "roles_admin_manage" on public.app_roles for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "permissions_read_authenticated" on public.app_permissions for select to authenticated using(true);
create policy "role_permissions_read_authenticated" on public.role_permissions for select to authenticated using(true);
create policy "role_permissions_admin_manage" on public.role_permissions for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "course_staff_read_related" on public.course_staff for select to authenticated using(staff_id=(select auth.uid()) or public.is_admin() or public.is_teacher_of(course_id));
create policy "course_staff_admin_insert" on public.course_staff for insert to authenticated with check(public.is_admin() and assigned_by=(select auth.uid()));
create policy "course_staff_admin_delete" on public.course_staff for delete to authenticated using(public.is_admin());

grant select on public.app_roles, public.app_permissions, public.role_permissions, public.course_staff to authenticated;
grant insert, update, delete on public.app_roles, public.role_permissions to authenticated;
grant insert, delete on public.course_staff to authenticated;

-- Apply scoped permissions to existing data policies. Admin remains the immutable root authority.
drop policy if exists "profiles_read_own_admin_or_course_teacher" on public.profiles;
create policy "profiles_read_own_admin_or_course_staff" on public.profiles for select to authenticated
using (id=(select auth.uid()) or public.is_admin() or (role='student' and exists(
  select 1 from public.enrollments e where e.student_id=profiles.id and public.has_course_permission(e.course_id,'students.read.course')
)));

drop policy if exists "courses_admin_insert" on public.courses;
drop policy if exists "courses_admin_update" on public.courses;
drop policy if exists "courses_admin_delete" on public.courses;
create policy "courses_manage_insert" on public.courses for insert to authenticated with check(public.has_permission('courses.manage'));
create policy "courses_manage_update" on public.courses for update to authenticated using(public.has_permission('courses.manage')) with check(public.has_permission('courses.manage'));
create policy "courses_manage_delete" on public.courses for delete to authenticated using(public.has_permission('courses.manage'));

drop policy if exists "enrollments_read_related" on public.enrollments;
create policy "enrollments_read_related" on public.enrollments for select to authenticated using(
  student_id=(select auth.uid()) or public.is_admin() or public.has_course_permission(course_id,'students.read.course')
);
drop policy if exists "profiles_update_own_or_admin" on public.profiles;
create policy "profiles_update_own_or_admin" on public.profiles for update to authenticated using(
  id=(select auth.uid()) and public.has_permission('profile.edit') or public.is_admin()
) with check(id=(select auth.uid()) and public.has_permission('profile.edit') or public.is_admin());

drop policy if exists "enrollments_admin_insert" on public.enrollments;
drop policy if exists "enrollments_admin_delete" on public.enrollments;
create policy "enrollments_manage_insert" on public.enrollments for insert to authenticated with check(public.has_permission('enrollments.manage'));
create policy "enrollments_manage_delete" on public.enrollments for delete to authenticated using(public.has_permission('enrollments.manage'));

drop policy if exists "schedules_admin_insert" on public.schedules;
drop policy if exists "schedules_admin_update" on public.schedules;
drop policy if exists "schedules_admin_delete" on public.schedules;
create policy "schedules_manage_insert" on public.schedules for insert to authenticated with check(public.has_permission('schedule.manage'));
create policy "schedules_manage_update" on public.schedules for update to authenticated using(public.has_permission('schedule.manage')) with check(public.has_permission('schedule.manage'));
create policy "schedules_manage_delete" on public.schedules for delete to authenticated using(public.has_permission('schedule.manage'));

drop policy if exists "assignments_teacher_insert" on public.assignments;
drop policy if exists "assignments_teacher_update" on public.assignments;
drop policy if exists "assignments_teacher_delete" on public.assignments;
create policy "assignments_course_manage_insert" on public.assignments for insert to authenticated with check(public.has_course_permission(course_id,'assignments.manage.course'));
create policy "assignments_course_manage_update" on public.assignments for update to authenticated using(public.has_course_permission(course_id,'assignments.manage.course')) with check(public.has_course_permission(course_id,'assignments.manage.course'));
create policy "assignments_course_manage_delete" on public.assignments for delete to authenticated using(public.has_course_permission(course_id,'assignments.manage.course'));

drop policy if exists "submissions_read_student_teacher" on public.submissions;
create policy "submissions_read_owner_course_staff" on public.submissions for select to authenticated using(
  (student_id=(select auth.uid()) and public.has_permission('submissions.submit')) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.has_course_permission(a.course_id,'submissions.read.course'))
);
drop policy if exists "submissions_student_insert" on public.submissions;
create policy "submissions_student_insert" on public.submissions for insert to authenticated with check(
  student_id=(select auth.uid()) and public.has_permission('submissions.submit') and object_path like (select auth.uid())::text || '/%' and
  public.is_enrolled((select course_id from public.assignments where id=assignment_id))
);
drop policy if exists "submissions_student_update_or_teacher_grade" on public.submissions;
create policy "submissions_student_update_or_course_grader" on public.submissions for update to authenticated
using(student_id=(select auth.uid()) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.has_course_permission(a.course_id,'submissions.read.course')))
with check(student_id=(select auth.uid()) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.has_course_permission(a.course_id,'submissions.read.course')));

create or replace function public.protect_submission_grading()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op='UPDATE' and (new.assignment_id is distinct from old.assignment_id or new.student_id is distinct from old.student_id or new.object_path is distinct from old.object_path) then
    raise exception 'Submission identity and file path are immutable';
  end if;
  if (select auth.uid()) is not null and not public.is_admin()
     and not exists(select 1 from public.assignments a where a.id=new.assignment_id and public.has_course_permission(a.course_id,'grades.manage.course')) then
    if tg_op='INSERT' and (new.grade is not null or new.feedback<>'') then raise exception 'Only an authorized grader can grade submissions'; end if;
    if tg_op='UPDATE' and (new.grade is distinct from old.grade or new.feedback is distinct from old.feedback) then raise exception 'Only an authorized grader can grade submissions'; end if;
  end if;
  return new;
end;
$$;

drop policy if exists "grades_read_owner_teacher_admin" on public.grades;
create policy "grades_read_owner_course_staff" on public.grades for select to authenticated using(
  (student_id=(select auth.uid()) and public.has_permission('grades.read.own')) or public.is_admin() or public.has_course_permission(course_id,'grades.read.course')
);
drop policy if exists "grades_teacher_insert" on public.grades;
create policy "grades_course_manage_insert" on public.grades for insert to authenticated with check(
  public.has_course_permission(course_id,'grades.manage.course') and exists(select 1 from public.enrollments e where e.course_id=grades.course_id and e.student_id=grades.student_id)
);
drop policy if exists "grades_teacher_update" on public.grades;
create policy "grades_course_manage_update" on public.grades for update to authenticated using(public.is_admin() or public.has_course_permission(course_id,'grades.manage.course'))
with check((public.is_admin() or public.has_course_permission(course_id,'grades.manage.course')) and exists(select 1 from public.enrollments e where e.course_id=grades.course_id and e.student_id=grades.student_id));
drop policy if exists "grades_teacher_delete" on public.grades;
create policy "grades_course_manage_delete" on public.grades for delete to authenticated using(public.has_course_permission(course_id,'grades.manage.course'));

drop policy if exists "attendance_read_owner_teacher_admin" on public.attendance;
create policy "attendance_read_owner_course_staff" on public.attendance for select to authenticated using(
  (student_id=(select auth.uid()) and public.has_permission('attendance.read.own')) or public.is_admin() or public.has_course_permission(course_id,'attendance.read.course')
);
drop policy if exists "attendance_teacher_insert" on public.attendance;
create policy "attendance_course_manage_insert" on public.attendance for insert to authenticated with check(
  public.has_course_permission(course_id,'attendance.manage.course') and exists(select 1 from public.enrollments e where e.course_id=attendance.course_id and e.student_id=attendance.student_id)
);
drop policy if exists "attendance_teacher_update" on public.attendance;
create policy "attendance_course_manage_update" on public.attendance for update to authenticated using(public.is_admin() or public.has_course_permission(course_id,'attendance.manage.course'))
with check((public.is_admin() or public.has_course_permission(course_id,'attendance.manage.course')) and exists(select 1 from public.enrollments e where e.course_id=attendance.course_id and e.student_id=attendance.student_id));
drop policy if exists "attendance_teacher_delete" on public.attendance;
create policy "attendance_course_manage_delete" on public.attendance for delete to authenticated using(public.has_course_permission(course_id,'attendance.manage.course'));

drop policy if exists "announcements_teacher_insert" on public.announcements;
drop policy if exists "announcements_teacher_update" on public.announcements;
drop policy if exists "announcements_teacher_delete" on public.announcements;
create policy "announcements_course_manage_insert" on public.announcements for insert to authenticated with check(public.has_course_permission(course_id,'announcements.manage.course') and author_id=(select auth.uid()));
create policy "announcements_course_manage_update" on public.announcements for update to authenticated using(public.has_course_permission(course_id,'announcements.manage.course')) with check(public.has_course_permission(course_id,'announcements.manage.course'));
create policy "announcements_course_manage_delete" on public.announcements for delete to authenticated using(public.has_course_permission(course_id,'announcements.manage.course'));

drop policy if exists "course_resource_files_read" on storage.objects;
drop policy if exists "schedules_read_authorized" on public.schedules;
create policy "schedules_read_authorized" on public.schedules for select to authenticated using(public.has_permission('schedule.read') and public.can_access_course(course_id));
drop policy if exists "assignments_read_authorized" on public.assignments;
create policy "assignments_read_authorized" on public.assignments for select to authenticated using(public.has_permission('assignments.read') and public.can_access_course(course_id));
drop policy if exists "announcements_read_authorized" on public.announcements;
create policy "announcements_read_authorized" on public.announcements for select to authenticated using(public.has_permission('announcements.read') and public.can_access_course(course_id));
drop policy if exists "resources_read_authorized" on public.course_resources;
create policy "resources_read_authorized" on public.course_resources for select to authenticated using(public.has_permission('resources.read') and public.can_access_course(course_id));
drop policy if exists "resources_teacher_insert" on public.course_resources;
drop policy if exists "resources_teacher_delete" on public.course_resources;
create policy "resources_course_manage_insert" on public.course_resources for insert to authenticated with check(public.has_course_permission(course_id,'resources.manage.course') and created_by=(select auth.uid()));
create policy "resources_course_manage_delete" on public.course_resources for delete to authenticated using(public.has_course_permission(course_id,'resources.manage.course'));
drop policy if exists "submission_files_owner_or_course_teacher_read" on storage.objects;
create policy "submission_files_owner_or_course_teacher_read" on storage.objects for select to authenticated using(
  bucket_id='assignment-submissions' and ((public.has_permission('submissions.submit') and (storage.foldername(name))[1]=(select auth.uid())::text) or public.is_admin() or exists(select 1 from public.assignments a where a.id=((storage.foldername(name))[2])::uuid and public.has_course_permission(a.course_id,'submissions.read.course')))
);

drop policy if exists "submission_files_student_upload" on storage.objects;
create policy "submission_files_student_upload" on storage.objects for insert to authenticated with check(
  bucket_id='assignment-submissions' and public.has_permission('submissions.submit') and (storage.foldername(name))[1]=(select auth.uid())::text and
  public.is_enrolled((select course_id from public.assignments where id=((storage.foldername(name))[2])::uuid)
));
drop policy if exists "submission_files_owner_delete" on storage.objects;
create policy "submission_files_owner_delete" on storage.objects for delete to authenticated using(
  bucket_id='assignment-submissions' and ((public.has_permission('submissions.submit') and (storage.foldername(name))[1]=(select auth.uid())::text) or public.is_admin())
);
create policy "course_resource_files_read" on storage.objects for select to authenticated using(
  bucket_id='course-resources' and public.has_permission('resources.read') and public.can_access_course(((storage.foldername(name))[1])::uuid)
);
drop policy if exists "course_resource_files_teacher_upload" on storage.objects;
create policy "course_resource_files_teacher_upload" on storage.objects for insert to authenticated with check(
  bucket_id='course-resources' and public.has_course_permission(((storage.foldername(name))[1])::uuid,'resources.manage.course')
);
drop policy if exists "course_resource_files_teacher_delete" on storage.objects;
create policy "course_resource_files_teacher_delete" on storage.objects for delete to authenticated using(
  bucket_id='course-resources' and public.has_course_permission(((storage.foldername(name))[1])::uuid,'resources.manage.course')
);
