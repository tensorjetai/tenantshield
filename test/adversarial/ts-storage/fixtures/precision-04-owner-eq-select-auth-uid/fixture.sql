-- precision-04: private bucket whose SELECT policy binds the owner column to the caller
-- with the canonical Supabase shape `owner = (select auth.uid())` (identity vs column
-- reference, either operand order). isStorageIdentityBinding (packages/rules/src/index.ts)
-- must recognise this as a real binding, so the private bucket stays silent.
-- Added wave-2d R4: after precision-03 was reclassified (JWT-claim self-identity
-- tautology), no remaining precision case asserted the canonical secure binding shape.
CREATE POLICY owner_only ON storage.objects
  FOR SELECT TO authenticated
  USING (bucket_id = 'documents' AND owner = (select auth.uid()));