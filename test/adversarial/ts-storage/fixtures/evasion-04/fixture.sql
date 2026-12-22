CREATE POLICY upload ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'assets' AND auth.uid() IS NOT NULL AND name <> '');
