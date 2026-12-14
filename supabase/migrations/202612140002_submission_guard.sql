-- Tighten submission resubmission/grading boundaries and keep grade/attendance rows enrolled.
create or replace function public.protect_submission_grading()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'UPDATE' and (
    new.assignment_id is distinct from old.assignment_id or
    new.student_id is distinct from old.student_id or
    new.object_path is distinct from old.object_path
  ) then
    raise exception 'Submission identity and file path are immutable';
  end if;
  if (select auth.uid()) is not null and not public.is_admin()
     and not exists(select 1 from public.assignments a where a.id=new.assignment_id and public.is_teacher_of(a.course_id)) then
    if tg_op = 'INSERT' and (new.grade is not null or new.feedback <> '') then
      raise exception 'Only the course teacher can grade submissions';
    end if;
    if tg_op = 'UPDATE' and (new.grade is distinct from old.grade or new.feedback is distinct from old.feedback) then
      raise exception 'Only the course teacher can grade submissions';
    end if;
  end if;
  return new;
end;
$$;

drop policy if exists "grades_teacher_update" on public.grades;
create policy "grades_teacher_update" on public.grades for update to authenticated
using(public.is_admin() or public.is_teacher_of(course_id))
with check((public.is_admin() or public.is_teacher_of(course_id)) and exists(select 1 from public.enrollments e where e.course_id=grades.course_id and e.student_id=grades.student_id));

drop policy if exists "attendance_teacher_update" on public.attendance;
create policy "attendance_teacher_update" on public.attendance for update to authenticated
using(public.is_admin() or public.is_teacher_of(course_id))
with check((public.is_admin() or public.is_teacher_of(course_id)) and exists(select 1 from public.enrollments e where e.course_id=attendance.course_id and e.student_id=attendance.student_id));
