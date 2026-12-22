create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
grant select on table public.invoices to service_role;
create policy "legacy_select" on public.invoices for select to authenticated using (org_id = (select u.raw_user_meta_data ->> 'org_id' from auth.users u where u.id = auth.uid())::uuid and auth.role() = 'authenticated');
