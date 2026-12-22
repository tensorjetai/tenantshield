CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_left (id uuid NOT NULL, org_id uuid NOT NULL)
  SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'left');
CREATE FOREIGN TABLE public.ft_right (id uuid NOT NULL, org_id uuid NOT NULL)
  SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'right');

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT ON public.ft_left, public.ft_right TO anon;
