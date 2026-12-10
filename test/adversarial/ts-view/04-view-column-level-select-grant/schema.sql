create view public.v_invoice_amounts as
  select id, org_id, amount from public.invoices;
grant select (id, org_id, amount) on public.v_invoice_amounts to authenticated;
