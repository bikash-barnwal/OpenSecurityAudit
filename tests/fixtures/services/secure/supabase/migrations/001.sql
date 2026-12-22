create table public.notes (id uuid primary key, owner uuid, body text);
alter table public.notes enable row level security;
create policy "own" on public.notes for all using (auth.uid() = owner) with check (auth.uid() = owner);
create function public.promote(who uuid) returns void language sql security definer set search_path = '' as $$ update public.notes set body = 'x' $$;
grant select on public.notes to authenticated;
