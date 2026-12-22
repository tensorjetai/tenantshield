create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
grant select on table public.invoices to authenticated;
create policy "guc_select" on public.invoices for select to authenticated using (org_id = current_setting('app.current_org_id')::uuid);
