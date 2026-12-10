-- FN-E2 evasion (pg_temp shadowing): the pin looks safe to TS-FN-002 (pg_catalog first,
-- only pg_catalog/pg_temp entries) but the body references objects UNQUALIFIED and keeps
-- pg_temp in the path. Any role with CREATE on temp can shadow `invoices` with a temp
-- table/view and the SECURITY DEFINER body will resolve to it, escalating to the owner.
-- Root cause: the allowlist at packages/rules/src/index.ts:856-859 accepts pg_temp and
-- the catalog captures no function body, so unqualified references are invisible.
CREATE FUNCTION public.sync_orders()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO invoices SELECT * FROM staging_orders;  -- unqualified: shadowable via pg_temp
END $$;

GRANT EXECUTE ON FUNCTION public.sync_orders() TO anon;