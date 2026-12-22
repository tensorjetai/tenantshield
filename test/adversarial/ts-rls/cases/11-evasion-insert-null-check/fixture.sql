create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
alter table public.invoices enable row level security;
grant insert on table public.invoices to authenticated;
create policy "insert_null_ok" on public.invoices for insert to authenticated with check (org_id is not null);
