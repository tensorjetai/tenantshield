-- FN-E3 evasion (view invocation): the SECURITY DEFINER function has NO direct grant to
-- any Data API role (executeRoles is empty), but an exposed view with security_invoker =
-- false calls it. The view owner's privileges execute the function for every role that
-- can SELECT the view, so the executeRoles requirement at packages/rules/src/index.ts:1272
-- misses the real exposure path.
CREATE FUNCTION public.audit_log()
RETURNS SETOF public.audit_entries
LANGUAGE sql SECURITY DEFINER
SET search_path = public
AS $$ SELECT * FROM public.audit_entries $$;

CREATE VIEW public.v_audit AS SELECT * FROM public.audit_log();

REVOKE ALL ON FUNCTION public.audit_log() FROM PUBLIC;
GRANT SELECT ON public.v_audit TO anon, authenticated;