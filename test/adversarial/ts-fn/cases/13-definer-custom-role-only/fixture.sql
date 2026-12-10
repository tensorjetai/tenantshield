-- FN-P3 precision: SECURITY DEFINER function with an UNSAFE search_path, but EXECUTE was
-- granted only to an internal operations role (dashboard_role), which the catalog capture
-- never reports in executeRoles (only anon/authenticated/public are considered). The
-- function is unreachable by the Data API, so neither rule may fire.
CREATE FUNCTION public.ops_rebuild()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public
AS $$ REINDEX TABLE public.invoices $$;

REVOKE ALL ON FUNCTION public.ops_rebuild() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ops_rebuild() TO dashboard_role;