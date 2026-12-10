CREATE POLICY tenant_upload ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'uploads' AND auth.uid() IS NOT NULL AND name <> '');
