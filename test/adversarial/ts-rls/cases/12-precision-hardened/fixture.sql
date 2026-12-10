create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
alter table public.invoices force row level security;
grant select, insert, update, delete on table public.invoices to authenticated;
create policy "tenant_select" on public.invoices for select to authenticated using (org_id = (auth.jwt() ->> 'org_id')::uuid);
create policy "tenant_insert" on public.invoices for insert to authenticated with check (org_id = (auth.jwt() ->> 'org_id')::uuid);
create policy "tenant_update" on public.invoices for update to authenticated using (org_id = (auth.jwt() ->> 'org_id')::uuid) with check (org_id = (auth.jwt() ->> 'org_id')::uuid);
create policy "tenant_delete" on public.invoices for delete to authenticated using (org_id = (auth.jwt() ->> 'org_id')::uuid);
