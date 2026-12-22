create schema reporting;
grant usage on schema reporting to authenticated;
create view reporting.v_reporting_invoices as select id, org_id, amount from public.invoices;
grant select on reporting.v_reporting_invoices to authenticated;
-- tenantshield.config.yaml leaves database.exposedSchemas unset (default ['public']).
