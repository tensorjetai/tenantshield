CREATE POLICY member_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'assets' AND auth.uid() IS NOT NULL);
