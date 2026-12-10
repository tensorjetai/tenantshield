-- FN-P2 precision: SECURITY DEFINER function with a safe pin and NO Data API reachability
-- (EXECUTE revoked from PUBLIC, granted to nobody in the Data API). Owner-only usage is
-- not an exposure; neither rule may fire.
CREATE FUNCTION public.safe_report()
RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$ SELECT jsonb_agg(row_to_json(r)) FROM public.reports r $$;

REVOKE ALL ON FUNCTION public.safe_report() FROM PUBLIC;