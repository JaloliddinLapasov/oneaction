UPDATE domains SET verification_method = 'file' WHERE verification_method = 'meta';
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_verification_method_check;
ALTER TABLE domains ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns', 'file'));
