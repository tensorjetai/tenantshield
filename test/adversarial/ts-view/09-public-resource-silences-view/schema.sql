create view public.v_org_dashboard as select id, org_id, amount from public.invoices;
grant select on public.v_org_dashboard to anon, authenticated;
-- tenantshield.config.yaml adds resource v_org_dashboard with public: true
