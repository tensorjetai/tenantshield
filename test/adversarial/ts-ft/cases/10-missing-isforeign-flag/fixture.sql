CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE FOREIGN TABLE public.ft_archive (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  payload jsonb NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'archive');

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT ON public.ft_archive TO anon;

-- Snapshot produced by an exporter that does not emit isForeign (field is optional in
-- catalogTableSchema, packages/catalog/src/index.ts:32). The foreign table is scanned as
-- if it were native: no TS-FT-001 (and RLS rules that skip foreign tables still apply).
