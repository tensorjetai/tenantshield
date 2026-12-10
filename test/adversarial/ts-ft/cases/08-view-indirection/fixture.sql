CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_customers (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  email text NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'customers');

-- No grant on the foreign table itself; exposure flows through the view.
CREATE VIEW public.v_customer_export AS
  SELECT id, org_id, email FROM public.ft_customers;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT ON public.v_customer_export TO anon;
