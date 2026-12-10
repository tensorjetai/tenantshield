create table public.invoices (
  id uuid primary key,
  org_id uuid not null,
  project_id uuid,
  created_by uuid,
  description text not null
);
grant select on table public.invoices to authenticated;
