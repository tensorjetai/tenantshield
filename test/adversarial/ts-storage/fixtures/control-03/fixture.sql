CREATE POLICY owner_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'assets' AND storage.foldername(name)[1] = auth.uid()::text);
