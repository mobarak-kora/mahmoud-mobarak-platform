-- نفّذ هذا الملف في SQL Editor داخل مشروع Supabase جديد.
create extension if not exists pgcrypto;
create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 email text unique, full_name text,
 grade text check (grade in ('prep1','prep2','prep3','sec1','sec2','sec3')),
 created_at timestamptz not null default now()
);
create table if not exists public.lessons (
 id uuid primary key default gen_random_uuid(), title text not null, description text,
 grade text not null check (grade in ('prep1','prep2','prep3','sec1','sec2','sec3')),
 storage_path text not null unique, created_by uuid references auth.users(id), created_at timestamptz not null default now()
);
create table if not exists public.subscriptions (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 grade text not null check (grade in ('prep1','prep2','prep3','sec1','sec2','sec3')),
 status text not null default 'active' check(status in ('active','cancelled','expired')),
 starts_at timestamptz not null default now(), expires_at timestamptz not null, created_at timestamptz not null default now()
);
create table if not exists public.access_codes (
 id uuid primary key default gen_random_uuid(), code_hash text not null unique,
 grade text not null check (grade in ('prep1','prep2','prep3','sec1','sec2','sec3')),
 expires_at timestamptz not null, used_by uuid references auth.users(id), used_at timestamptz, created_at timestamptz not null default now()
);
create or replace function public.is_platform_admin() returns boolean
language sql stable security definer set search_path=public
as $$ select exists(select 1 from auth.users u where u.id=auth.uid() and lower(u.email)='hbmalsh0@gmail.com'); $$;
alter table public.profiles enable row level security;
alter table public.lessons enable row level security;
alter table public.subscriptions enable row level security;
alter table public.access_codes enable row level security;
create policy "profile read own or admin" on public.profiles for select to authenticated using (id=auth.uid() or public.is_platform_admin());
create policy "profile insert own" on public.profiles for insert to authenticated with check (id=auth.uid());
create policy "admin updates profiles" on public.profiles for update to authenticated using (public.is_platform_admin()) with check (public.is_platform_admin());
create policy "admin manages lessons" on public.lessons for all to authenticated using (public.is_platform_admin()) with check (public.is_platform_admin());
create policy "sub read own or admin" on public.subscriptions for select to authenticated using (user_id=auth.uid() or public.is_platform_admin());
create policy "admin manages subscriptions" on public.subscriptions for all to authenticated using (public.is_platform_admin()) with check (public.is_platform_admin());
create policy "admin manages codes" on public.access_codes for all to authenticated using (public.is_platform_admin()) with check (public.is_platform_admin());
create or replace function public.create_access_code(p_code text,p_grade text,p_days integer)
returns void language plpgsql security definer set search_path=public
as $$ begin
 if not public.is_platform_admin() then raise exception 'not authorized'; end if;
 if p_days < 1 or p_days > 365 then raise exception 'invalid duration'; end if;
 if p_grade not in ('prep1','prep2','prep3','sec1','sec2','sec3') then raise exception 'invalid grade'; end if;
 insert into public.access_codes(code_hash,grade,expires_at)
 values(encode(digest(upper(trim(p_code)),'sha256'),'hex'),p_grade,now()+make_interval(days=>p_days));
end; $$;
create or replace function public.redeem_access_code(p_code text)
returns uuid language plpgsql security definer set search_path=public
as $$ declare c public.access_codes%rowtype; new_sub uuid;
begin
 if auth.uid() is null then raise exception 'login required'; end if;
 select * into c from public.access_codes where code_hash=encode(digest(upper(trim(p_code)),'sha256'),'hex') and used_by is null and expires_at>now() for update;
 if not found then raise exception 'invalid code'; end if;
 update public.access_codes set used_by=auth.uid(),used_at=now() where id=c.id;
 insert into public.subscriptions(user_id,grade,expires_at) values(auth.uid(),c.grade,now()+interval '30 days') returning id into new_sub;
 update public.profiles set grade=c.grade where id=auth.uid();
 return new_sub;
end; $$;
revoke all on function public.create_access_code(text,text,integer) from public;
grant execute on function public.create_access_code(text,text,integer) to authenticated;
revoke all on function public.redeem_access_code(text) from public;
grant execute on function public.redeem_access_code(text) to authenticated;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('lesson-videos','lesson-videos',false,524288000,array['video/mp4','video/webm','video/quicktime']) on conflict(id) do nothing;
create policy "admin uploads lesson videos" on storage.objects for insert to authenticated with check (bucket_id='lesson-videos' and public.is_platform_admin());
create policy "admin updates lesson videos" on storage.objects for update to authenticated using (bucket_id='lesson-videos' and public.is_platform_admin()) with check (bucket_id='lesson-videos' and public.is_platform_admin());
create policy "admin deletes lesson videos" on storage.objects for delete to authenticated using (bucket_id='lesson-videos' and public.is_platform_admin());
create policy "subscribed students view lesson videos" on storage.objects for select to authenticated using (
 bucket_id='lesson-videos' and exists (
  select 1 from public.lessons l join public.subscriptions s on s.grade=l.grade
  where l.storage_path=name and s.user_id=auth.uid() and s.status='active' and s.expires_at>now()
 )
);
