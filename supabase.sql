-- Production Portal for Supabase
-- Run once in Supabase Dashboard > SQL Editor.

create extension if not exists pgcrypto;

create type public.user_role as enum ('manager','supervisor','operator');
create type public.approval_state as enum ('Approved','Pending approval','Blocked');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null,
  display_name text not null default '',
  role public.user_role not null default 'operator',
  active boolean not null default false,
  scope_lines text[] not null default '{}',
  scope_shifts text[] not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.job_orders (
  id bigint generated always as identity primary key,
  jo_reference text not null unique,
  job_number text not null,
  product_description text not null,
  required_quantity integer not null check (required_quantity > 0),
  line text not null,
  status text not null default 'Open' check (status in ('Open','In progress','Pending closure','Closed','Pending reopen','Reopened')),
  close_reason text not null default '',
  reopen_reason text not null default '',
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.job_stages (
  id bigint generated always as identity primary key,
  job_order_id bigint not null references public.job_orders(id) on delete cascade,
  stage_name text not null,
  sequence integer not null check (sequence > 0),
  unique(job_order_id, sequence), unique(job_order_id, stage_name)
);

create table public.stage_assignments (
  id bigint generated always as identity primary key,
  stage_id bigint not null references public.job_stages(id) on delete cascade,
  user_id uuid not null references public.profiles(id),
  active boolean not null default true,
  reason text not null default '',
  assigned_by uuid not null references public.profiles(id),
  assigned_at timestamptz not null default now(),
  unique(stage_id,user_id)
);

create table public.production_entries (
  id bigint generated always as identity primary key,
  job_order_id bigint not null references public.job_orders(id),
  stage_id bigint not null references public.job_stages(id),
  production_date date not null check (production_date <= current_date),
  shift text not null,
  progress text not null check (progress in ('Not started','In progress','On hold','Done')),
  good_quantity integer not null default 0 check (good_quantity >= 0),
  rejected_quantity integer not null default 0 check (rejected_quantity >= 0),
  downtime_minutes integer not null default 0 check (downtime_minutes >= 0),
  notes text not null default '',
  approval_status public.approval_state not null default 'Approved',
  approval_reason text not null default '',
  sequence_warning text not null default '',
  created_by uuid not null references public.profiles(id),
  updated_by uuid not null references public.profiles(id),
  approved_by uuid references public.profiles(id),
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.audit_logs (
  id bigint generated always as identity primary key,
  action_type text not null,
  entity_type text not null,
  entity_id text,
  entity_label text not null,
  old_value text not null default '',
  new_value text not null default '',
  reason text not null default '',
  scope_line text not null default '',
  scope_shift text not null default '',
  user_id uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);

create index on public.production_entries(stage_id, approval_status);
create index on public.production_entries(production_date);
create index on public.job_orders(status);
create index on public.audit_logs(created_at desc);

create or replace function public.touch_updated_at() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
create trigger profiles_touch before update on public.profiles for each row execute function public.touch_updated_at();
create trigger jo_touch before update on public.job_orders for each row execute function public.touch_updated_at();
create trigger entries_touch before update on public.production_entries for each row execute function public.touch_updated_at();

create or replace function public.new_profile() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.profiles(id,email,display_name)
  values(new.id,coalesce(new.email,''),coalesce(new.raw_user_meta_data->>'display_name',split_part(coalesce(new.email,''),'@',1)));
  return new;
end $$;
create trigger auth_user_created after insert on auth.users for each row execute function public.new_profile();

create or replace function public.my_role() returns public.user_role language sql stable security definer set search_path=public as $$
  select role from public.profiles where id=auth.uid() and active=true
$$;
create or replace function public.is_manager() returns boolean language sql stable security definer set search_path=public as $$ select public.my_role()='manager' $$;
create or replace function public.is_supervisor() returns boolean language sql stable security definer set search_path=public as $$ select public.my_role()='supervisor' $$;
create or replace function public.is_staff() returns boolean language sql stable security definer set search_path=public as $$ select public.my_role() in ('manager','supervisor') $$;
create or replace function public.in_supervisor_scope(p_line text, p_shift text default null) returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles p where p.id=auth.uid() and p.active and p.role='supervisor' and p_line=any(p.scope_lines) and (p_shift is null or p_shift=any(p.scope_shifts)))
$$;
create or replace function public.assigned_to_stage(p_stage bigint) returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.stage_assignments a where a.stage_id=p_stage and a.user_id=auth.uid() and a.active)
$$;

-- The first registered account can claim manager. Afterwards this function refuses.
create or replace function public.claim_first_manager() returns void language plpgsql security definer set search_path=public as $$
begin
 if exists(select 1 from public.profiles where role='manager' and active) then raise exception 'A manager already exists'; end if;
 update public.profiles set role='manager',active=true where id=auth.uid();
end $$;

create or replace function public.log_action(p_action text,p_type text,p_id text,p_label text,p_old text default '',p_new text default '',p_reason text default '',p_line text default '',p_shift text default '') returns void language sql security definer set search_path=public as $$
 insert into public.audit_logs(action_type,entity_type,entity_id,entity_label,old_value,new_value,reason,scope_line,scope_shift,user_id)
 values(p_action,p_type,p_id,p_label,coalesce(p_old,''),coalesce(p_new,''),coalesce(p_reason,''),coalesce(p_line,''),coalesce(p_shift,''),auth.uid())
$$;

alter table public.profiles enable row level security;
alter table public.job_orders enable row level security;
alter table public.job_stages enable row level security;
alter table public.stage_assignments enable row level security;
alter table public.production_entries enable row level security;
alter table public.audit_logs enable row level security;

create policy profiles_self on public.profiles for select using(id=auth.uid());
create policy profiles_staff_read on public.profiles for select using(public.is_staff());
create policy profiles_manager_update on public.profiles for update using(public.is_manager()) with check(public.is_manager());

create policy jo_read on public.job_orders for select using(
 public.is_manager() or public.in_supervisor_scope(line) or exists(select 1 from public.job_stages s join public.stage_assignments a on a.stage_id=s.id where s.job_order_id=job_orders.id and a.user_id=auth.uid() and a.active)
);
create policy jo_manager_insert on public.job_orders for insert with check(public.is_manager() and created_by=auth.uid());
create policy jo_manager_update on public.job_orders for update using(public.is_manager()) with check(public.is_manager());
create policy jo_supervisor_lifecycle on public.job_orders for update using(public.in_supervisor_scope(line)) with check(public.in_supervisor_scope(line));

create policy stages_read on public.job_stages for select using(exists(select 1 from public.job_orders j where j.id=job_order_id));
create policy stages_manager_all on public.job_stages for all using(public.is_manager()) with check(public.is_manager());

create policy assignments_read on public.stage_assignments for select using(public.is_manager() or user_id=auth.uid() or exists(select 1 from public.job_stages s join public.job_orders j on j.id=s.job_order_id where s.id=stage_id and public.in_supervisor_scope(j.line)));
create policy assignments_manager_all on public.stage_assignments for all using(public.is_manager()) with check(public.is_manager());

create policy entries_read on public.production_entries for select using(
 public.is_manager() or created_by=auth.uid() or exists(select 1 from public.job_orders j where j.id=job_order_id and public.in_supervisor_scope(j.line,shift))
);
create policy entries_insert on public.production_entries for insert with check(
 created_by=auth.uid() and updated_by=auth.uid() and (public.is_manager() or exists(select 1 from public.job_orders j where j.id=job_order_id and public.in_supervisor_scope(j.line,shift)) or public.assigned_to_stage(stage_id))
);
create policy entries_staff_update on public.production_entries for update using(public.is_manager() or exists(select 1 from public.job_orders j where j.id=job_order_id and public.in_supervisor_scope(j.line,shift))) with check(public.is_manager() or exists(select 1 from public.job_orders j where j.id=job_order_id and public.in_supervisor_scope(j.line,shift)));
create policy entries_manager_delete on public.production_entries for delete using(public.is_manager());

create policy logs_read on public.audit_logs for select using(public.is_manager() or (public.is_supervisor() and public.in_supervisor_scope(scope_line,nullif(scope_shift,''))));
create policy logs_insert on public.audit_logs for insert with check(user_id=auth.uid());

revoke all on function public.claim_first_manager() from public;
grant execute on function public.claim_first_manager() to authenticated;
grant execute on function public.log_action(text,text,text,text,text,text,text,text,text) to authenticated;
