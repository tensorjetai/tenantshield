CREATE POLICY member_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'reports' AND EXISTS (SELECT 1 FROM public.tenant_members m WHERE m.user_id = auth.uid()));
