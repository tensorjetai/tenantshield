create view public.v_org_invoices_all as select id, org_id, amount from public.invoices;
grant select on public.v_org_invoices_all to public, anon, authenticated;
