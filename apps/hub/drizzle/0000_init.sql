CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY,
  email text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  prefix text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  scopes text[] NOT NULL DEFAULT ARRAY['read','ingest','write']::text[],
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS targets (
  id uuid PRIMARY KEY,
  slug text NOT NULL UNIQUE,
  name text NOT NULL,
  kind text NOT NULL DEFAULT 'other' CHECK (kind IN ('repo','web','api','host','network','mobile','other')),
  external_ref text,
  description text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS labels (
  id uuid PRIMARY KEY,
  name text NOT NULL UNIQUE,
  color text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS target_labels (
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  label_id uuid NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
  PRIMARY KEY (target_id, label_id)
);

CREATE TABLE IF NOT EXISTS campaigns (
  id uuid PRIMARY KEY,
  slug text NOT NULL UNIQUE,
  name text NOT NULL,
  description text,
  is_default boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS campaigns_single_default_idx
  ON campaigns (is_default) WHERE is_default;

CREATE TABLE IF NOT EXISTS runs (
  id uuid PRIMARY KEY,
  tool text NOT NULL,
  tool_version text,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  external_id text NOT NULL,
  source_ref text,
  status text NOT NULL DEFAULT 'complete' CHECK (status IN ('complete','partial','failed')),
  started_at timestamptz,
  completed_at timestamptz,
  scope jsonb,
  summary jsonb,
  metadata jsonb,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tool, target_id, campaign_id, external_id)
);

CREATE INDEX IF NOT EXISTS runs_target_idx ON runs (target_id, campaign_id);
CREATE INDEX IF NOT EXISTS runs_created_idx ON runs (created_at DESC);

CREATE TABLE IF NOT EXISTS findings (
  id uuid PRIMARY KEY,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  tool text NOT NULL,
  identity_hash text NOT NULL,
  source_fingerprint text,
  source_id text,
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  root_cause text,
  intended_behavior text,
  impact text,
  category text,
  cwe text[] NOT NULL DEFAULT '{}',
  severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('critical','high','medium','low','info')),
  confidence text,
  status text NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','confirmed','in_progress','fixed','resolved','false_positive','risk_accepted','duplicate','ignored')),
  status_source text NOT NULL DEFAULT 'ingest' CHECK (status_source IN ('ingest','hub')),
  verification_status text NOT NULL DEFAULT 'not_assessed'
    CHECK (verification_status IN ('not_assessed','unverified','verified','blocked','failed')),
  verification_source text NOT NULL DEFAULT 'ingest' CHECK (verification_source IN ('ingest','hub')),
  detection_state text NOT NULL DEFAULT 'detected' CHECK (detection_state IN ('detected','not_detected')),
  not_detected_since timestamptz,
  first_seen_run_id uuid REFERENCES runs(id) ON DELETE SET NULL,
  last_seen_run_id uuid REFERENCES runs(id) ON DELETE SET NULL,
  last_seen_at timestamptz,
  location jsonb,
  assets jsonb,
  evidence jsonb,
  execution jsonb,
  remediation jsonb,
  conditions jsonb,
  severity_detail jsonb,
  source_verdict text,
  source_metadata jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (target_id, campaign_id, identity_hash)
);

CREATE INDEX IF NOT EXISTS findings_scope_idx ON findings (target_id, campaign_id, status);
CREATE INDEX IF NOT EXISTS findings_severity_idx ON findings (severity);
CREATE INDEX IF NOT EXISTS findings_verification_idx ON findings (verification_status);
CREATE INDEX IF NOT EXISTS findings_tool_idx ON findings (tool);
CREATE INDEX IF NOT EXISTS findings_last_seen_idx ON findings (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS findings_search_idx
  ON findings USING gin ((title || ' ' || coalesce(description, '')) gin_trgm_ops);

CREATE TABLE IF NOT EXISTS finding_occurrences (
  id uuid PRIMARY KEY,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  source_id text NOT NULL,
  detected boolean NOT NULL DEFAULT true,
  raw jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, source_id)
);

CREATE INDEX IF NOT EXISTS occurrences_finding_idx ON finding_occurrences (finding_id);

CREATE TABLE IF NOT EXISTS finding_events (
  id uuid PRIMARY KEY,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  kind text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('user','token','system')),
  actor_id text,
  actor_label text,
  from_status text,
  to_status text,
  from_verification text,
  to_verification text,
  note text,
  metadata jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS events_finding_idx ON finding_events (finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS finding_verifications (
  id uuid PRIMARY KEY,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  run_id uuid REFERENCES runs(id) ON DELETE SET NULL,
  result text NOT NULL CHECK (result IN ('verified','failed','blocked')),
  method text NOT NULL,
  note text,
  evidence jsonb,
  actor_type text NOT NULL CHECK (actor_type IN ('user','token','system')),
  actor_id text,
  actor_label text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS verifications_finding_idx ON finding_verifications (finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS finding_links (
  id uuid PRIMARY KEY,
  finding_a_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  finding_b_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  kind text NOT NULL DEFAULT 'probable_duplicate' CHECK (kind IN ('probable_duplicate','manual')),
  state text NOT NULL DEFAULT 'suggested' CHECK (state IN ('suggested','accepted','dismissed')),
  score double precision NOT NULL DEFAULT 0,
  reasons jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  decided_by text,
  CHECK (finding_a_id <> finding_b_id),
  UNIQUE (finding_a_id, finding_b_id)
);

CREATE INDEX IF NOT EXISTS links_a_idx ON finding_links (finding_a_id);
CREATE INDEX IF NOT EXISTS links_b_idx ON finding_links (finding_b_id);

CREATE TABLE IF NOT EXISTS app_settings (
  key text PRIMARY KEY,
  value jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
