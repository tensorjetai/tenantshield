CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_partner_rates (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  rate numeric NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'partner_rates');

-- No grant on the foreign table itself; exposure flows through a definer function.
CREATE FUNCTION public.list_partner_rates()
  RETURNS SETOF public.ft_partner_rates
  LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
  AS $$ SELECT * FROM public.ft_partner_rates $$;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.list_partner_rates() TO anon;
