CREATE POLICY team_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'docs' AND owner = 'team');
