-- FN-C1 control: exposed SECURITY DEFINER function, search_path never pinned.
-- Catalog models: proconfig NULL, EXECUTE granted to anon + authenticated (both hold USAGE on public).
CREATE FUNCTION public.report_all_orgs()
RETURNS SETOF public.invoices
LANGUAGE sql SECURITY DEFINER
AS $$ SELECT * FROM public.invoices $$;

GRANT EXECUTE ON FUNCTION public.report_all_orgs() TO anon, authenticated;