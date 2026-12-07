DROP INDEX IF EXISTS uq_findings_scan_cve;
ALTER TABLE findings DROP COLUMN IF EXISTS technology_id;
ALTER TABLE scans DROP COLUMN IF EXISTS error;
DROP TABLE IF EXISTS technologies;
DROP TABLE IF EXISTS cve_affected;
