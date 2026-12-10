-- FN-C3 control: exposed SECURITY DEFINER function with a SAFE pin, callable by PUBLIC.
-- TS-FN-001 must still fire (exposed definer is a finding regardless of search_path);
-- TS-FN-002 must NOT fire (pin is unquoted pg_catalog only — since wave-2b P3/fn-GAP-2
-- pg_temp left the allowlist, so pg_catalog alone is the canonical safe pin).
CREATE FUNCTION public.daily_stats()
RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog
AS $$ SELECT jsonb_agg(stat) FROM public.stats $$;

GRANT USAGE ON SCHEMA public TO PUBLIC;
GRANT EXECUTE ON FUNCTION public.daily_stats() TO PUBLIC;