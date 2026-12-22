create table public.notes (id uuid primary key, body text); -- expect: baas.no-rls
create table public.teams (id uuid primary key, name text);
alter table public.teams enable row level security;
create policy "all" on public.teams for all using (true); -- expect: baas.open-policy
create function public.promote(who uuid) returns void language sql security definer as $$ update teams set name = 'x' $$; -- expect: baas.definer-function
grant all privileges on all tables in schema public to anon; -- expect: db.grant-all
