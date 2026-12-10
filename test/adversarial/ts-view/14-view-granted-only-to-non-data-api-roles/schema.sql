create view public.v_service_invoices as select id, org_id, amount from public.invoices;
grant select on public.v_service_invoices to service_role;
