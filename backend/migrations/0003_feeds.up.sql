-- CVE feed sync bookkeeping.
CREATE TABLE IF NOT EXISTS feed_state (
    name          TEXT PRIMARY KEY,          -- 'nvd', 'cisa_kev'
    synced_until  TIMESTAMPTZ,               -- NVD: lastModified watermark of the last successful run
    last_run_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    note          TEXT
);

ALTER TABLE cves ADD COLUMN IF NOT EXISTS vuln_status TEXT;
ALTER TABLE cves ADD COLUMN IF NOT EXISTS kev_date_added DATE;
CREATE INDEX IF NOT EXISTS idx_cves_modified ON cves(modified_at);
