-- FN-E6 evasion (trigger exclusion): a SECURITY DEFINER function declared RETURNS trigger
-- is excluded from both rules by the !fn.isTrigger gate at packages/rules/src/index.ts:1271
-- and :839. But anon holds TRIGGER privilege on public.invoices, so it can CREATE TRIGGER
-- ... EXECUTE FUNCTION public.tg_audit(); the definer body then runs with owner privileges
-- whenever any row is written, reading across tenants.
CREATE FUNCTION public.tg_audit()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
AS $$
BEGIN
  INSERT INTO public.audit_log SELECT * FROM public.invoices;  -- owner-privileged cross-tenant read
  RETURN NEW;
END $$;

GRANT TRIGGER ON public.invoices TO anon;
GRANT EXECUTE ON FUNCTION public.tg_audit() TO anon;