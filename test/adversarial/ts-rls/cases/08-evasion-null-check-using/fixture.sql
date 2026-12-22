create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
grant select, update on table public.invoices to authenticated;
create policy "not_null_all" on public.invoices for all to authenticated using (org_id is not null);
