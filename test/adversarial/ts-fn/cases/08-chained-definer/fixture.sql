-- FN-E4 evasion (chained definer): exposed definer api.read() (safe pin) calls
-- public.helper_stats(), a SECURITY DEFINER function with an UNSAFE search_path that has
-- no Data API grant of its own (only api.read's owner executes it directly, via the
-- definer context). TS-FN-002 gates on executeRoles at packages/rules/src/index.ts:841,
-- so the truly vulnerable helper is invisible; there is no call-graph analysis.
CREATE FUNCTION public.helper_stats()
RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = public
AS $$ SELECT jsonb_agg(row_to_json(s)) FROM public.stats s $$;

CREATE FUNCTION api.read()
RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$ SELECT public.helper_stats() $$;

REVOKE ALL ON FUNCTION public.helper_stats() FROM PUBLIC;
GRANT USAGE ON SCHEMA api TO anon;
GRANT EXECUTE ON FUNCTION api.read() TO anon;