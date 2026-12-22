create materialized view public.v_invoice_mv_write as
  select id, org_id, amount from public.invoices with no data;
create unique index on public.v_invoice_mv_write (id);
create rule invoice_mv_insert as on insert to public.v_invoice_mv_write
  do instead insert into public.invoices (id, org_id, amount)
  values (new.id, new.org_id, new.amount);
grant insert, delete on public.v_invoice_mv_write to authenticated;
