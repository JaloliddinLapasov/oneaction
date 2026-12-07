-- ONEAction initial schema (idempotent so it is safe on a DB that docker-compose already initialised)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A domain can only be scanned once verified_at is set.
CREATE TABLE IF NOT EXISTS domains (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    verification_method TEXT NOT NULL CHECK (verification_method IN ('dns', 'file')),
    verification_token  TEXT NOT NULL,
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_id, name)
);

CREATE TABLE IF NOT EXISTS scans (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id   UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    status      TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed', 'refused')),
    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Vulnerability feed (NVD / CVE.org / CISA KEV).
CREATE TABLE IF NOT EXISTS cves (
    id            TEXT PRIMARY KEY,            -- e.g. CVE-2026-12345
    summary       TEXT,
    cvss_score    NUMERIC(3,1),
    severity      TEXT,
    cpe_matches   JSONB NOT NULL DEFAULT '[]', -- raw affected configurations from the feed
    in_cisa_kev   BOOLEAN NOT NULL DEFAULT false,
    published_at  TIMESTAMPTZ,
    modified_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS findings (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id     UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    cve_id      TEXT REFERENCES cves(id),
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    evidence    JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves(in_cisa_kev) WHERE in_cisa_kev;
