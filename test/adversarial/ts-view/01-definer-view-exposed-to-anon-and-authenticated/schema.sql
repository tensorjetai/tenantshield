-- Owner is the table owner (postgres in Supabase SQL editor), so the view body
-- runs with owner privileges and bypasses invoices RLS.
create view public.v_org_invoices as
  select id, org_id, amount from public.invoices;
grant usage on schema public to anon, authenticated;
grant select on public.v_org_invoices to anon, authenticated;
