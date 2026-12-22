CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_audit_log (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  event text NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'audit_log');

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT ALL ON public.ft_audit_log TO authenticated;
