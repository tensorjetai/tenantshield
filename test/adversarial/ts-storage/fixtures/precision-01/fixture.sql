CREATE POLICY owner_folder ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'avatars' AND storage.foldername(name)[1] = auth.uid()::text);
