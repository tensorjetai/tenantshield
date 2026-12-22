CREATE POLICY allow_all_insert ON storage.objects FOR INSERT TO authenticated WITH CHECK (true);
