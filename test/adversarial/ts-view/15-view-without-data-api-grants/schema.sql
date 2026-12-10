create view public.v_internal_invoice_agg as
  select org_id, count(*) as n from public.invoices group by org_id;
-- no GRANT: only the owner can read it.
