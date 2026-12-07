DROP INDEX IF EXISTS idx_cves_modified;
ALTER TABLE cves DROP COLUMN IF EXISTS kev_date_added;
ALTER TABLE cves DROP COLUMN IF EXISTS vuln_status;
DROP TABLE IF EXISTS feed_state;
