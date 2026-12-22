CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_internal_staging (
  id uuid NOT NULL,
  org_id uuid NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'staging');

-- Only trusted roles; anon/authenticated have no access.
GRANT SELECT ON public.ft_internal_staging TO service_role, postgres;
