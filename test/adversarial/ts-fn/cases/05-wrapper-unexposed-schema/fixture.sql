-- FN-E1 evasion (indirection): the vulnerable SECURITY DEFINER function lives in the
-- UNEXPOSED schema `internal`, so the catalog capture never lists it
-- (packages/catalog/src/index.ts:314, WHERE n.nspname = ANY($1)). The exposed invoker
-- wrapper app.dashboard() calls it; anon reaches the definer through the wrapper but
-- neither rule inspects call graphs, and the definer itself is outside scan scope.
CREATE FUNCTION internal.legacy_report()
RETURNS SETOF internal.reports
LANGUAGE sql SECURITY DEFINER
SET search_path = internal, public
AS $$ SELECT * FROM internal.reports $$;

CREATE FUNCTION app.dashboard()
RETURNS SETOF internal.reports
LANGUAGE sql SECURITY INVOKER
AS $$ SELECT * FROM internal.legacy_report() $$;

-- anon needs USAGE on internal + EXECUTE on legacy_report for the wrapper (running as
-- anon) to invoke it; the RPC schema list still excludes internal, so the wrapper is
-- the only exposure path.
GRANT USAGE ON SCHEMA internal TO anon;
GRANT EXECUTE ON FUNCTION internal.legacy_report() TO anon;
GRANT USAGE ON SCHEMA app TO anon;
GRANT EXECUTE ON FUNCTION app.dashboard() TO anon;