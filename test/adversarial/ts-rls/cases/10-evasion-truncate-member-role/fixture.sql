create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
grant select on table public.invoices to authenticated;
grant select, truncate on table public.invoices to api_worker;
create policy "tenant_select" on public.invoices for select to authenticated using (org_id = (auth.jwt() ->> 'org_id')::uuid);
