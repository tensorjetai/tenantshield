-- FN-E5 evasion (quoted-identifier case bypass): search_path is pinned to "Pg_Catalog"
-- (quoted, mixed case). Quoted identifiers are CASE-SENSITIVE in PostgreSQL, so this is a
-- genuinely different schema from pg_catalog -- one an attacker with CREATE on it can
-- populate with shadowing functions. TS-FN-002 strips quotes and lowercases the value at
-- packages/rules/src/index.ts:849-851, which collapses "Pg_Catalog" to pg_catalog and
-- treats the pin as safe.
CREATE SCHEMA "Pg_Catalog";

CREATE FUNCTION public.quoted_path()
RETURNS SETOF public.invoices
LANGUAGE sql SECURITY DEFINER
SET search_path = "Pg_Catalog"
AS $$ SELECT * FROM invoices $$;  -- resolves through the attacker-controllable "Pg_Catalog"

GRANT CREATE ON SCHEMA "Pg_Catalog" TO anon;
GRANT EXECUTE ON FUNCTION public.quoted_path() TO anon;