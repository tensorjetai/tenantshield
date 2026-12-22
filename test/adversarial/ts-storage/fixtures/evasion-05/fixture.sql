CREATE POLICY bucket_any ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'files');
CREATE POLICY strict ON storage.objects FOR SELECT TO authenticated RESTRICTIVE USING (auth.uid() IS NOT NULL AND name <> '');
