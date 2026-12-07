-- Allow verification by <meta name="oneaction-verify"> on the home page.
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_verification_method_check;
ALTER TABLE domains ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns', 'file', 'meta'));
