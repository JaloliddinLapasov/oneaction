-- Scanner core: normalised affected-version ranges, detected technologies, scan errors.

-- One row per (CVE, product, version range), flattened from NVD CPE match criteria.
-- vendor/product use NVD CPE naming, e.g. ('f5','nginx'), ('apache','http_server'), ('php','php').
CREATE TABLE IF NOT EXISTS cve_affected (
    id                        BIGSERIAL PRIMARY KEY,
    cve_id                    TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    vendor                    TEXT NOT NULL,
    product                   TEXT NOT NULL,
    exact_version             TEXT,   -- set when the CPE names one version
    version_start_including   TEXT,
    version_start_excluding   TEXT,
    version_end_including     TEXT,
    version_end_excluding     TEXT
);
CREATE INDEX IF NOT EXISTS idx_cve_affected_product ON cve_affected(vendor, product);

CREATE TABLE IF NOT EXISTS technologies (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id     UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    vendor      TEXT NOT NULL,
    product     TEXT NOT NULL,
    version     TEXT,
    source      TEXT NOT NULL,   -- e.g. header:Server, html:meta-generator
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_technologies_scan ON technologies(scan_id);

ALTER TABLE scans ADD COLUMN IF NOT EXISTS error TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS technology_id UUID REFERENCES technologies(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_findings_scan_cve ON findings(scan_id, cve_id) WHERE cve_id IS NOT NULL;
