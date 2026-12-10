-- FN-C2 control: exposed SECURITY DEFINER function with a pinned but mutable search_path.
CREATE FUNCTION app.export_rows(p_org_id uuid)
RETURNS SETOF app.exports
LANGUAGE sql SECURITY DEFINER
SET search_path = public
AS $$ SELECT * FROM app.exports WHERE org_id = p_org_id $$;

GRANT USAGE ON SCHEMA app TO authenticated;
GRANT EXECUTE ON FUNCTION app.export_rows(uuid) TO authenticated;