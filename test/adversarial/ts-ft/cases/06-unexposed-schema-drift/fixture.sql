CREATE EXTENSION IF NOT EXISTS postgres_fdw;
CREATE SERVER billing_lb FOREIGN DATA WRAPPER postgres_fdw
  OPTIONS (host 'billing.internal', dbname 'billing');
CREATE USER MAPPING FOR CURRENT_USER SERVER billing_lb OPTIONS (user 'reader');

CREATE SCHEMA bridge;
CREATE FOREIGN TABLE bridge.ft_bridge_orders (
  id uuid NOT NULL,
  org_id uuid NOT NULL,
  amount numeric NOT NULL
) SERVER billing_lb OPTIONS (schema_name 'remote', table_name 'orders');

-- PostgREST config.toml exposes: schemas = "public, bridge"
-- Scanner config only lists:    exposedSchemas: [public]
GRANT USAGE ON SCHEMA bridge TO anon;
GRANT SELECT ON bridge.ft_bridge_orders TO anon;
