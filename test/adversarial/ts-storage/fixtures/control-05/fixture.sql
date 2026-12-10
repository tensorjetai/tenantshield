CREATE POLICY open_write ON storage.objects FOR ALL TO authenticated USING (true) WITH CHECK (true);
