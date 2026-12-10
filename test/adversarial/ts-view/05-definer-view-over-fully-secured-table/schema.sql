-- public.invoices has RLS enabled with correct per-command tenant policies
-- (see snapshot.json). The view is still a definer-privilege escape hatch.
create view public.v_org_invoices_join as
  select i.id, i.org_id, i.amount from public.invoices i;
grant select on public.v_org_invoices_join to authenticated;
