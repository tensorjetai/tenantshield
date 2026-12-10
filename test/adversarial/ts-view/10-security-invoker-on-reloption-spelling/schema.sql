create view public.v_org_invoices_si as select id, org_id, amount from public.invoices;
alter view public.v_org_invoices_si set (security_invoker = on);
grant select on public.v_org_invoices_si to authenticated;
-- snapshot.json records securityInvoker=false because VIEWS_QUERY compares the raw
-- reloption text against 'security_invoker=true' (packages/catalog/src/index.ts:136).
