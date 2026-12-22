-- Additive-first seeding: fixture setup COMMITs, so destructive statement
-- heads (DELETE, TRUNCATE, DROP, ALTER) would persist and are refused by the
-- runner. INSERT ... ON CONFLICT keeps this fixture idempotent and safe to
-- re-run.
insert into public.invoices (id, org_id) values
  ('aaaaaaaa-0000-4000-8000-000000000001', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'),
  ('bbbbbbbb-0000-4000-8000-000000000001', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')
on conflict (id) do update set org_id = excluded.org_id;