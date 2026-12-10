CREATE POLICY tenant_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'files' AND auth.uid() IS NOT NULL AND name <> '');
