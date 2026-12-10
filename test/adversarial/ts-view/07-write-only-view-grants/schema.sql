create view public.v_org_invoices_write as
  select id, org_id, amount from public.invoices;
-- anon/authenticated get the write path only; no SELECT grant at all.
grant insert, update on public.v_org_invoices_write to authenticated;
