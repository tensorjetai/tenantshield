-- FN-P1 precision: SECURITY INVOKER function in an exposed schema, unpinned search_path,
-- granted to anon + authenticated. Invoker functions run with the caller's privileges and
-- RLS still applies, so neither rule may fire.
CREATE FUNCTION public.helper(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql SECURITY INVOKER
AS $$ SELECT * FROM public.invoices WHERE org_id = p_org_id $$;

GRANT EXECUTE ON FUNCTION public.helper(uuid) TO anon, authenticated;