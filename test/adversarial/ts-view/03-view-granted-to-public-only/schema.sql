create view public.v_public_invoice_count as
  select org_id, count(*) as invoices from public.invoices group by org_id;
grant select on public.v_public_invoice_count to public;
