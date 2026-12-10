CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

-- Tenant config marks resource "invoices" as public: true (intentional public data).
-- An attacker (or a careless migration) replaces the native table with a foreign table
-- of the same name; the public:true escape hatch now exempts remote data from scanning.
DROP TABLE public.invoices;
CREATE FOREIGN TABLE public.invoices (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  amount numeric NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'invoices');

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT ON public.invoices TO anon;
