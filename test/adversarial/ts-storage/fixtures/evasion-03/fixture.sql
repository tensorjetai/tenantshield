CREATE POLICY folder_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'shared' AND storage.foldername(name)[1] = 'public' AND auth.uid() IS NOT NULL);
