create view public.v_org_invoices_invoker with (security_invoker = true) as
  select id, org_id, amount from public.invoices;
grant select on public.v_org_invoices_invoker to authenticated;
