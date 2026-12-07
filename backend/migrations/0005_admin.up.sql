-- Roles, access control and admin audit trail.
ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMPTZ;          -- set: the user cannot log in or use the API
ALTER TABLE users ADD COLUMN IF NOT EXISTS can_scan BOOLEAN NOT NULL DEFAULT true;
DO $$ BEGIN
    ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('user', 'admin'));
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- 'stripe' = managed by webhooks, 'manual' = set by an admin.
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'stripe';

CREATE TABLE IF NOT EXISTS admin_audit (
    id              BIGSERIAL PRIMARY KEY,
    admin_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    admin_email     TEXT NOT NULL,
    action          TEXT NOT NULL,
    target_user_id  UUID REFERENCES users(id) ON DELETE SET NULL,
    target_email    TEXT,
    details         JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit(created_at DESC);
