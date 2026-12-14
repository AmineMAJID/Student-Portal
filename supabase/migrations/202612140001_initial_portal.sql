-- Campus Student Portal: first-party schema, least-privilege RLS and private storage.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null,
  full_name text not null default '',
  role text not null default 'student' check (role in ('student','teacher','admin')),
  student_number text unique,
  department text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.courses (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (length(code) between 2 and 20),
  title text not null check (length(title) between 1 and 150),
  description text not null default '',
  teacher_id uuid references public.profiles(id) on delete set null,
  credits smallint not null default 0 check (credits between 0 and 60),
  room text,
  created_at timestamptz not null default now()
);
create table if not exists public.enrollments (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  student_id uuid not null references public.profiles(id) on delete cascade,
  enrolled_at timestamptz not null default now(),
  unique(course_id, student_id)
);
create table if not exists public.schedules (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  starts_at timestamptz not null,
  ends_at timestamptz not null,
  room text,
  check (ends_at > starts_at)
);
create table if not exists public.assignments (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null check (length(title) between 1 and 150),
  description text not null default '',
  kind text not null default 'Devoir' check (length(kind) <= 40),
  due_at timestamptz,
  max_points numeric(7,2) not null default 20 check (max_points > 0 and max_points <= 1000),
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now()
);
create table if not exists public.submissions (
  id uuid primary key default gen_random_uuid(),
  assignment_id uuid not null references public.assignments(id) on delete cascade,
  student_id uuid not null references public.profiles(id) on delete cascade,
  object_path text not null,
  submitted_at timestamptz not null default now(),
  grade numeric(7,2) check (grade is null or grade >= 0),
  feedback text not null default '',
  unique(assignment_id, student_id)
);
create table if not exists public.grades (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.profiles(id) on delete cascade,
  course_id uuid not null references public.courses(id) on delete cascade,
  assignment_id uuid references public.assignments(id) on delete set null,
  score numeric(7,2) not null check (score >= 0),
  max_score numeric(7,2) not null check (max_score > 0 and score <= max_score),
  feedback text not null default '',
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now(),
  unique(student_id, assignment_id)
);
create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  student_id uuid not null references public.profiles(id) on delete cascade,
  attendance_date date not null,
  status text not null check (status in ('present','absent','late')),
  recorded_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now(),
  unique(course_id, student_id, attendance_date)
);
create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  author_id uuid not null default auth.uid() references public.profiles(id),
  title text not null check (length(title) between 1 and 150),
  body text not null check (length(body) between 1 and 5000),
  created_at timestamptz not null default now()
);
create table if not exists public.course_resources (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null check (length(title) between 1 and 255),
  object_path text not null unique,
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now()
);

create index if not exists enrollments_student_idx on public.enrollments(student_id, course_id);
create index if not exists schedules_start_idx on public.schedules(starts_at);
create index if not exists assignments_due_idx on public.assignments(due_at);
create index if not exists submissions_assignment_idx on public.submissions(assignment_id, student_id);
create index if not exists grades_student_idx on public.grades(student_id, course_id);
create index if not exists attendance_student_idx on public.attendance(student_id, attendance_date desc);
create index if not exists announcements_course_idx on public.announcements(course_id, created_at desc);

create or replace function public.current_role()
returns text language sql stable security definer set search_path = ''
as $$ select role from public.profiles where id = (select auth.uid()) $$;
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select coalesce(public.current_role() = 'admin', false) $$;
create or replace function public.is_teacher_of(p_course uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.courses c where c.id = p_course and c.teacher_id = (select auth.uid())) $$;
create or replace function public.is_enrolled(p_course uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.enrollments e where e.course_id = p_course and e.student_id = (select auth.uid())) $$;
create or replace function public.can_access_course(p_course uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select public.is_admin() or public.is_teacher_of(p_course) or public.is_enrolled(p_course) $$;
revoke all on function public.current_role() from public;
revoke all on function public.is_admin() from public;
revoke all on function public.is_teacher_of(uuid) from public;
revoke all on function public.is_enrolled(uuid) from public;
revoke all on function public.can_access_course(uuid) from public;
grant execute on function public.current_role(), public.is_admin(), public.is_teacher_of(uuid), public.is_enrolled(uuid), public.can_access_course(uuid) to authenticated;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles(id,email,full_name,role)
  values(new.id, lower(new.email), left(coalesce(new.raw_user_meta_data->>'full_name',''),90), 'student')
  on conflict(id) do nothing;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created_profile on auth.users;
create trigger on_auth_user_created_profile after insert on auth.users for each row execute function public.handle_new_user();
insert into public.profiles(id,email,full_name,role)
select id, lower(email), left(coalesce(raw_user_meta_data->>'full_name',''),90), 'student' from auth.users
on conflict(id) do nothing;

create or replace function public.protect_profile_privileges()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    if new.role <> 'student' and (select auth.uid()) is not null and not public.is_admin() then
      raise exception 'New accounts must use the student role';
    end if;
    return new;
  end if;
  if new.role is distinct from old.role and (select auth.uid()) is not null and not public.is_admin() then
    raise exception 'Only an administrator can change account roles';
  end if;
  if new.student_number is distinct from old.student_number and (select auth.uid()) is not null and not public.is_admin() then
    raise exception 'Only an administrator can change student numbers';
  end if;
  if new.email is distinct from old.email and (select auth.uid()) is not null and not public.is_admin() then
    raise exception 'Account email is managed by authentication';
  end if;
  new.updated_at = now();
  return new;
end;
$$;
drop trigger if exists protect_profile_privileges on public.profiles;
create trigger protect_profile_privileges before insert or update on public.profiles for each row execute function public.protect_profile_privileges();

alter table public.profiles enable row level security;
alter table public.courses enable row level security;
alter table public.enrollments enable row level security;
alter table public.schedules enable row level security;
alter table public.assignments enable row level security;
alter table public.submissions enable row level security;
alter table public.grades enable row level security;
alter table public.attendance enable row level security;
alter table public.announcements enable row level security;
alter table public.course_resources enable row level security;

create or replace function public.protect_submission_grading()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if (select auth.uid()) is not null and not public.is_admin()
     and not exists(select 1 from public.assignments a where a.id=new.assignment_id and public.is_teacher_of(a.course_id)) then
    if new.grade is not null or new.feedback <> '' then
      raise exception 'Only the course teacher can grade submissions';
    end if;
    if tg_op = 'UPDATE' and (new.grade is distinct from old.grade or new.feedback is distinct from old.feedback or new.assignment_id is distinct from old.assignment_id or new.student_id is distinct from old.student_id) then
      raise exception 'Submission grading and ownership are protected';
    end if;
  end if;
  return new;
end;
$$;
create trigger protect_submission_grading before insert or update on public.submissions for each row execute function public.protect_submission_grading();

create policy "profiles_read_own_admin_or_course_teacher" on public.profiles for select to authenticated
using (id = (select auth.uid()) or public.is_admin() or (role = 'student' and exists(select 1 from public.enrollments e join public.courses c on c.id=e.course_id where e.student_id=profiles.id and c.teacher_id=(select auth.uid()))));
create policy "profiles_update_own_or_admin" on public.profiles for update to authenticated
using (id = (select auth.uid()) or public.is_admin()) with check (id = (select auth.uid()) or public.is_admin());

create policy "courses_read_authorized" on public.courses for select to authenticated using (public.can_access_course(id));
create policy "courses_admin_insert" on public.courses for insert to authenticated with check (public.is_admin());
create policy "courses_admin_update" on public.courses for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "courses_admin_delete" on public.courses for delete to authenticated using (public.is_admin());

create policy "enrollments_read_related" on public.enrollments for select to authenticated using (student_id=(select auth.uid()) or public.is_admin() or public.is_teacher_of(course_id));
create policy "enrollments_admin_insert" on public.enrollments for insert to authenticated with check (public.is_admin());
create policy "enrollments_admin_delete" on public.enrollments for delete to authenticated using (public.is_admin());

create policy "schedules_read_authorized" on public.schedules for select to authenticated using (public.can_access_course(course_id));
create policy "schedules_admin_insert" on public.schedules for insert to authenticated with check (public.is_admin());
create policy "schedules_admin_update" on public.schedules for update to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "schedules_admin_delete" on public.schedules for delete to authenticated using(public.is_admin());

create policy "assignments_read_authorized" on public.assignments for select to authenticated using(public.can_access_course(course_id));
create policy "assignments_teacher_insert" on public.assignments for insert to authenticated with check(public.is_admin() or public.is_teacher_of(course_id));
create policy "assignments_teacher_update" on public.assignments for update to authenticated using(public.is_admin() or public.is_teacher_of(course_id)) with check(public.is_admin() or public.is_teacher_of(course_id));
create policy "assignments_teacher_delete" on public.assignments for delete to authenticated using(public.is_admin() or public.is_teacher_of(course_id));

create policy "submissions_read_student_teacher" on public.submissions for select to authenticated using(student_id=(select auth.uid()) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.is_teacher_of(a.course_id)));
create policy "submissions_student_insert" on public.submissions for insert to authenticated with check(student_id=(select auth.uid()) and object_path like (select auth.uid())::text || '/%' and public.is_enrolled((select course_id from public.assignments where id=assignment_id)));
create policy "submissions_student_update_or_teacher_grade" on public.submissions for update to authenticated using(student_id=(select auth.uid()) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.is_teacher_of(a.course_id))) with check(student_id=(select auth.uid()) or public.is_admin() or exists(select 1 from public.assignments a where a.id=submissions.assignment_id and public.is_teacher_of(a.course_id)));

create policy "grades_read_owner_teacher_admin" on public.grades for select to authenticated using(student_id=(select auth.uid()) or public.is_admin() or public.is_teacher_of(course_id));
create policy "grades_teacher_insert" on public.grades for insert to authenticated with check((public.is_admin() or public.is_teacher_of(course_id)) and exists(select 1 from public.enrollments e where e.course_id=grades.course_id and e.student_id=grades.student_id));
create policy "grades_teacher_update" on public.grades for update to authenticated using(public.is_admin() or public.is_teacher_of(course_id)) with check(public.is_admin() or public.is_teacher_of(course_id));
create policy "grades_teacher_delete" on public.grades for delete to authenticated using(public.is_admin() or public.is_teacher_of(course_id));

create policy "attendance_read_owner_teacher_admin" on public.attendance for select to authenticated using(student_id=(select auth.uid()) or public.is_admin() or public.is_teacher_of(course_id));
create policy "attendance_teacher_insert" on public.attendance for insert to authenticated with check((public.is_admin() or public.is_teacher_of(course_id)) and exists(select 1 from public.enrollments e where e.course_id=attendance.course_id and e.student_id=attendance.student_id));
create policy "attendance_teacher_update" on public.attendance for update to authenticated using(public.is_admin() or public.is_teacher_of(course_id)) with check(public.is_admin() or public.is_teacher_of(course_id));
create policy "attendance_teacher_delete" on public.attendance for delete to authenticated using(public.is_admin() or public.is_teacher_of(course_id));

create policy "announcements_read_authorized" on public.announcements for select to authenticated using(public.can_access_course(course_id));
create policy "announcements_teacher_insert" on public.announcements for insert to authenticated with check((public.is_admin() or public.is_teacher_of(course_id)) and author_id=(select auth.uid()));
create policy "announcements_teacher_update" on public.announcements for update to authenticated using(public.is_admin() or public.is_teacher_of(course_id)) with check(public.is_admin() or public.is_teacher_of(course_id));
create policy "announcements_teacher_delete" on public.announcements for delete to authenticated using(public.is_admin() or public.is_teacher_of(course_id));

create policy "resources_read_authorized" on public.course_resources for select to authenticated using(public.can_access_course(course_id));
create policy "resources_teacher_insert" on public.course_resources for insert to authenticated with check((public.is_admin() or public.is_teacher_of(course_id)) and created_by=(select auth.uid()));
create policy "resources_teacher_delete" on public.course_resources for delete to authenticated using(public.is_admin() or public.is_teacher_of(course_id));

-- RLS is enforced at Postgres level for all application access through the public API.
grant select, update on public.profiles to authenticated;
grant select, insert, update, delete on public.courses to authenticated;
grant select, insert, delete on public.enrollments to authenticated;
grant select, insert, update, delete on public.schedules to authenticated;
grant select, insert, update, delete on public.assignments to authenticated;
grant select, insert, update on public.submissions to authenticated;
grant select, insert, update, delete on public.grades to authenticated;
grant select, insert, update, delete on public.attendance to authenticated;
grant select, insert, update, delete on public.announcements to authenticated;
grant select, insert, delete on public.course_resources to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values
 ('assignment-submissions','assignment-submissions',false,15728640,array['application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document','text/plain','application/zip','image/png','image/jpeg']),
 ('course-resources','course-resources',false,15728640,array['application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.ms-powerpoint','application/vnd.openxmlformats-officedocument.presentationml.presentation','text/plain','image/png','image/jpeg'])
on conflict(id) do update set public=false,file_size_limit=excluded.file_size_limit,allowed_mime_types=excluded.allowed_mime_types;

create policy "submission_files_student_upload" on storage.objects for insert to authenticated with check(bucket_id='assignment-submissions' and (storage.foldername(name))[1]=(select auth.uid())::text and public.is_enrolled((select course_id from public.assignments where id=((storage.foldername(name))[2])::uuid)));
create policy "submission_files_owner_or_course_teacher_read" on storage.objects for select to authenticated using(bucket_id='assignment-submissions' and ((storage.foldername(name))[1]=(select auth.uid())::text or public.is_admin() or exists(select 1 from public.assignments a where a.id=((storage.foldername(name))[2])::uuid and public.is_teacher_of(a.course_id))));
create policy "submission_files_owner_delete" on storage.objects for delete to authenticated using(bucket_id='assignment-submissions' and ((storage.foldername(name))[1]=(select auth.uid())::text or public.is_admin()));
create policy "course_resource_files_read" on storage.objects for select to authenticated using(bucket_id='course-resources' and public.can_access_course(((storage.foldername(name))[1])::uuid));
create policy "course_resource_files_teacher_upload" on storage.objects for insert to authenticated with check(bucket_id='course-resources' and (public.is_admin() or public.is_teacher_of(((storage.foldername(name))[1])::uuid)));
create policy "course_resource_files_teacher_delete" on storage.objects for delete to authenticated using(bucket_id='course-resources' and (public.is_admin() or public.is_teacher_of(((storage.foldername(name))[1])::uuid)));
