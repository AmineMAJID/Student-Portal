-- Notify the affected student whenever an attendance record is marked absent or corrected.
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  type text not null check (type in ('absence')),
  attendance_id uuid not null references public.attendance(id) on delete cascade,
  title text not null,
  body text not null,
  is_read boolean not null default false,
  created_at timestamptz not null default now(),
  unique(attendance_id, type)
);
create index if not exists notifications_user_created_idx on public.notifications(user_id, created_at desc);
alter table public.notifications enable row level security;
create policy "notifications_read_own" on public.notifications for select to authenticated
using (user_id=(select auth.uid()));
create policy "notifications_mark_own_read" on public.notifications for update to authenticated
using (user_id=(select auth.uid())) with check (user_id=(select auth.uid()));
grant select on public.notifications to authenticated;
grant update (is_read) on public.notifications to authenticated;

create or replace function public.notify_attendance_student()
returns trigger language plpgsql security definer set search_path = ''
as $$
declare
  v_course_title text;
  v_status_label text;
begin
  if tg_op='UPDATE' and new.status is not distinct from old.status then return new; end if;
  select c.title into v_course_title from public.courses c where c.id=new.course_id;
  if new.status='absent' then
    insert into public.notifications(user_id,type,attendance_id,title,body,is_read,created_at)
    values(new.student_id,'absence',new.id,'Absence enregistrée',
      'Vous avez été noté absent(e) au cours '||coalesce(v_course_title,'')||' le '||to_char(new.attendance_date,'DD/MM/YYYY')||'.',false,now())
    on conflict(attendance_id,type) do update set
      user_id=excluded.user_id,title=excluded.title,body=excluded.body,is_read=false,created_at=now();
  elsif tg_op='UPDATE' and old.status='absent' then
    v_status_label:=case new.status when 'present' then 'présent(e)' when 'late' then 'en retard' else new.status end;
    update public.notifications set title='Mise à jour de présence',
      body='Votre statut pour le cours '||coalesce(v_course_title,'')||' du '||to_char(new.attendance_date,'DD/MM/YYYY')||' a été modifié : '||v_status_label||'.',
      is_read=false,created_at=now()
    where attendance_id=new.id and type='absence';
  end if;
  return new;
end;
$$;
revoke all on function public.notify_attendance_student() from public;
drop trigger if exists attendance_student_notification on public.attendance;
create trigger attendance_student_notification after insert or update of status on public.attendance
for each row execute function public.notify_attendance_student();
