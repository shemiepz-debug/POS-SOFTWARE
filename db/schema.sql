-- One row per shop. The whole shop's data (products, sales, customers, users...)
-- is kept as one JSON blob, mirroring exactly what the app already keeps in
-- localStorage. This is deliberately NOT split into many relational tables:
-- it keeps the server a thin sync layer instead of a rewrite of the app, and
-- means the same client code already written can push/pull this blob as-is.
CREATE TABLE IF NOT EXISTS shops (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  api_key       TEXT NOT NULL UNIQUE,
  data          JSONB NOT NULL DEFAULT '{}'::jsonb,
  version       BIGINT NOT NULL DEFAULT 1,
  suspended     BOOLEAN NOT NULL DEFAULT false,
  suspend_reason TEXT,
  force_update  BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_synced_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS super_admins (
  id                     SERIAL PRIMARY KEY,
  email                  TEXT NOT NULL UNIQUE,
  password_hash          TEXT NOT NULL,
  credentials_customized BOOLEAN NOT NULL DEFAULT false,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE super_admins ADD COLUMN IF NOT EXISTS credentials_customized BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS admin_audit_log (
  id            SERIAL PRIMARY KEY,
  admin_email   TEXT NOT NULL,
  action        TEXT NOT NULL,
  shop_id       TEXT,
  details       TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS email_report_logs (
  id            SERIAL PRIMARY KEY,
  shop_id       TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
  report_type   TEXT NOT NULL,
  period_key    TEXT NOT NULL,
  recipients    TEXT NOT NULL,
  subject       TEXT NOT NULL,
  status        TEXT NOT NULL,
  error_message TEXT,
  sent_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
