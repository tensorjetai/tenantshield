create materialized view public.v_invoice_mv_private as
  select org_id, sum(amount) as total from public.invoices group by org_id;
grant select on public.v_invoice_mv_private to service_role;
