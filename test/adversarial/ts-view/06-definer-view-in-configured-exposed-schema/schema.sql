create schema api;
grant usage on schema api to authenticated;
create view api.v_api_invoices as select id, org_id, amount from public.invoices;
grant select on api.v_api_invoices to authenticated;
-- tenantshield.config.yaml: database.exposedSchemas: [public, api]
