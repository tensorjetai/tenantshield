-- FN-C4 control: one vulnerable SECURITY DEFINER function next to a SECURITY INVOKER twin.
-- Only the definer may be flagged; the invoker twin enforces the caller's RLS and is safe.
CREATE FUNCTION public.read_invoices()
RETURNS SETOF public.invoices
LANGUAGE sql SECURITY DEFINER
AS $$ SELECT * FROM public.invoices $$;

CREATE FUNCTION public.list_invoices()
RETURNS SETOF public.invoices
LANGUAGE sql SECURITY INVOKER
AS $$ SELECT * FROM public.invoices $$;

GRANT EXECUTE ON FUNCTION public.read_invoices() TO anon;
GRANT EXECUTE ON FUNCTION public.list_invoices() TO anon;